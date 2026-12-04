use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{Arc, RwLock},
};
use tenrai_mining::{
    MiningTemplate, TenQContext, TenQContextError, fresh_extranonce,
    stratum::{JobNotice, RejectReason},
};
use tenrai_primitives::{Hash384, params::mining::SESSION_JOBS, sha384_domain_hash};
use tenrai_traidag::{RewardLock, WorkBody, WorkHeader};

const BRIDGE_JOB_DOMAIN: &[u8] = b"TRAI_STRATUM_JOB_V1";
const MAX_SEEN_SHARES: usize = 4_096;

pub(crate) type SharedTenQContext = Arc<RwLock<TenQContext>>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ContextState {
    Current,
    Stale,
    Busy,
}

#[derive(Debug)]
pub(crate) enum JobEvaluationError {
    Busy,
    Stale,
    Invalid,
}

#[derive(Clone)]
pub(crate) struct Job {
    id: Hash384,
    template: MiningTemplate,
    hasher: SharedTenQContext,
    network: &'static str,
}

#[derive(Clone)]
struct AssignedJob {
    job: Job,
    share_target: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum JobInsertError {
    Duplicate,
    Expired,
    Stale,
    Busy,
}

/// One connection's open jobs, oldest first, and the nonces already submitted for them.
pub(crate) struct JobBook {
    jobs: BTreeMap<Hash384, AssignedJob>,
    order: VecDeque<Hash384>,
    seen: BTreeSet<(Hash384, [u8; 32])>,
    current_registration_height: Option<u64>,
    next_issue: u64,
}

impl Job {
    pub(crate) fn new(
        template: MiningTemplate,
        hasher: SharedTenQContext,
        network: &'static str,
    ) -> Self {
        Self {
            id: template.job_id(),
            template,
            hasher,
            network,
        }
    }

    /// Reissues the same work to one miner with a distinct header and job ID.
    pub(crate) fn for_miner(
        &self,
        payout: RewardLock,
        tag: &str,
        issue: u64,
    ) -> anyhow::Result<Self> {
        let template = self.template.with_payout(payout, fresh_extranonce(tag)?)?;
        let header_id = template.header().block_id();
        let issue = issue.to_be_bytes();
        let id = sha384_domain_hash(
            BRIDGE_JOB_DOMAIN,
            &[
                self.template.job_id().as_bytes(),
                header_id.as_bytes(),
                &issue,
            ],
        );
        Ok(Self {
            id,
            template,
            hasher: self.hasher.clone(),
            network: self.network,
        })
    }

    pub(crate) const fn id(&self) -> Hash384 {
        self.id
    }

    pub(crate) const fn template_id(&self) -> Hash384 {
        self.template.job_id()
    }

    /// Whether a session may mine this job after it found its last block on the template
    /// `spent_empty`: a template without transactions gives a session one block.
    pub(crate) fn open_after(&self, spent_empty: Option<Hash384>) -> bool {
        spent_empty != Some(self.template_id())
    }

    pub(crate) const fn target(&self) -> [u8; 32] {
        self.template.target()
    }

    pub(crate) const fn anchor_height(&self) -> u64 {
        self.template.registration_height() - 1
    }

    pub(crate) const fn registration_height(&self) -> u64 {
        self.template.registration_height()
    }

    pub(crate) const fn registration_window_end(&self) -> u64 {
        self.template.registration_window_end()
    }

    pub(crate) fn body(&self) -> &WorkBody {
        self.template.body()
    }

    pub(crate) fn same_work(&self, other: &Self) -> bool {
        self.template.same_work(&other.template)
    }

    pub(crate) fn notice(&self, share_target: [u8; 32]) -> JobNotice {
        JobNotice {
            job_id: self.id().to_hex(),
            header: hex::encode(self.template.header().encode()),
            target: hex::encode(self.target()),
            share_target: hex::encode(share_target),
            registration_height: self.registration_height(),
            network: self.network.to_owned(),
            clean: true,
            // Use one block per job even when the template is empty.
            single_block: true,
        }
    }

    pub(crate) fn evaluate(
        &self,
        nonce: [u8; 32],
    ) -> Result<(WorkHeader, [u8; 32]), JobEvaluationError> {
        let header = self.template.candidate_header(nonce);
        let hasher = self
            .hasher
            .try_read()
            .map_err(|_| JobEvaluationError::Busy)?;
        let value = match hasher.value_prepared(&self.template, &header) {
            Ok(value) => value,
            Err(TenQContextError::Setup) => return Err(JobEvaluationError::Stale),
            Err(_) => return Err(JobEvaluationError::Invalid),
        };
        Ok((header, value))
    }

    fn context_state(&self) -> ContextState {
        let expected = match tenrai_mining::epoch_for_height(self.template.registration_height()) {
            Ok(epoch) => epoch,
            Err(_) => return ContextState::Stale,
        };
        match self.hasher.try_read() {
            Ok(hasher) if hasher.epoch() == Some(expected) => ContextState::Current,
            Ok(_) => ContextState::Stale,
            Err(_) => ContextState::Busy,
        }
    }
}

impl JobBook {
    pub(crate) fn new() -> Self {
        Self {
            jobs: BTreeMap::new(),
            order: VecDeque::new(),
            seen: BTreeSet::new(),
            current_registration_height: None,
            next_issue: 1,
        }
    }

    pub(crate) fn next_issue(&mut self) -> Option<u64> {
        let issue = self.next_issue;
        self.next_issue = self.next_issue.checked_add(1)?;
        Some(issue)
    }

    /// Keeps the newest jobs whose registration window is still open.
    pub(crate) fn insert(
        &mut self,
        job: Job,
        share_target: [u8; 32],
    ) -> Result<(), JobInsertError> {
        self.advance_registration_height(job.registration_height());
        let current = self
            .current_registration_height
            .unwrap_or(job.registration_height());

        if job.registration_window_end() < current {
            return Err(JobInsertError::Expired);
        }
        match job.context_state() {
            ContextState::Current => {}
            ContextState::Stale => return Err(JobInsertError::Stale),
            ContextState::Busy => return Err(JobInsertError::Busy),
        }
        if self.jobs.contains_key(&job.id()) {
            return Err(JobInsertError::Duplicate);
        }
        while self.jobs.len() >= SESSION_JOBS {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.remove(oldest);
        }
        self.order.push_back(job.id());
        self.jobs
            .insert(job.id(), AssignedJob { job, share_target });
        Ok(())
    }

    fn remove(&mut self, id: Hash384) {
        if self.jobs.remove(&id).is_some() {
            self.seen.retain(|(job_id, _)| *job_id != id);
        }
    }

    fn forget_removed(&mut self) {
        let jobs = &self.jobs;
        self.order.retain(|id| jobs.contains_key(id));
        self.seen.retain(|(id, _)| jobs.contains_key(id));
    }

    pub(crate) fn advance_registration_height(&mut self, height: u64) {
        let current = self
            .current_registration_height
            .map_or(height, |previous| previous.max(height));
        self.current_registration_height = Some(current);
        self.prune_expired(current);
    }

    pub(crate) fn contains(&self, id: Hash384) -> bool {
        self.jobs
            .get(&id)
            .is_some_and(|assigned| !matches!(assigned.job.context_state(), ContextState::Stale))
    }

    /// A submitted block cannot use the same assigned body again.
    pub(crate) fn retire_template(&mut self, template_id: Hash384) {
        self.jobs
            .retain(|_, assigned| assigned.job.template_id() != template_id);
        self.forget_removed();
    }

    /// Reserves one share before its expensive TenQ verification.
    pub(crate) fn claim(
        &mut self,
        id: Hash384,
        nonce: [u8; 32],
    ) -> Result<(Job, [u8; 32]), RejectReason> {
        let assigned = self.jobs.get(&id).cloned().ok_or(RejectReason::StaleJob)?;
        match assigned.job.context_state() {
            ContextState::Current => {}
            ContextState::Stale => {
                self.remove(id);
                self.order.retain(|job_id| *job_id != id);
                return Err(RejectReason::StaleJob);
            }
            ContextState::Busy => return Err(RejectReason::RateLimited),
        }
        if self
            .current_registration_height
            .is_some_and(|height| assigned.job.registration_window_end() < height)
        {
            return Err(RejectReason::StaleJob);
        }

        let key = (id, nonce);
        if self.seen.contains(&key) {
            return Err(RejectReason::Duplicate);
        }
        if self.seen.len() >= MAX_SEEN_SHARES {
            return Err(RejectReason::RateLimited);
        }
        self.seen.insert(key);
        Ok((assigned.job, assigned.share_target))
    }

    pub(crate) fn release(&mut self, id: Hash384, nonce: [u8; 32]) {
        self.seen.remove(&(id, nonce));
    }

    fn prune_expired(&mut self, current_registration_height: u64) {
        let open = self.jobs.len();
        self.jobs.retain(|_, assigned| {
            assigned.job.registration_window_end() >= current_registration_height
        });
        if self.jobs.len() != open {
            self.forget_removed();
        }
    }
}

#[cfg(test)]
#[path = "tests/jobs.rs"]
mod tests;
