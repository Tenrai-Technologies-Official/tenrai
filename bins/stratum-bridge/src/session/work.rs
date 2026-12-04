use super::Session;
use crate::jobs::Job;
use anyhow::{Result, anyhow};
use std::time::Instant;
use tenrai_mining::stratum::{ServerMessage, difficulty_of, target_for};
use tenrai_primitives::{Hash384, params::mining::WORK_REFRESH};
use tokio::io::{AsyncRead, AsyncWrite};

pub(super) struct PreparedWork {
    job: Job,
    requested_at: Instant,
}

impl PreparedWork {
    fn is_current(&self, height: u64) -> bool {
        self.job.registration_height() == height && self.requested_at.elapsed() < WORK_REFRESH
    }

    fn carries_new_transactions(&self, current: &Job) -> bool {
        let transactions = self.job.body().transactions();
        !transactions.is_empty()
            && transactions.iter().all(|tx| {
                current
                    .body()
                    .transactions()
                    .iter()
                    .all(|other| tx.body() != other.body())
            })
    }
}

impl<S> Session<'_, S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    pub(super) fn request_work(&mut self) {
        if !self.ready() || self.pending_work.is_some() {
            return;
        }
        if self.work.as_ref().is_some_and(|job| {
            !job.body().transactions().is_empty() && self.work_since.elapsed() < WORK_REFRESH
        }) {
            return;
        }
        match self.bridge.templates.request() {
            Ok(request) => self.pending_work = Some(request),
            Err(error) => tracing::debug!("{} is waiting for work: {error:#}", self.peer),
        }
    }

    pub(super) async fn assign_work(&mut self, work: Result<Job, String>) -> Result<()> {
        self.pending_work = None;
        let pending_successor = self.pending_successor.take();
        self.refresh_expiry();
        let work = match work {
            Ok(work) => work,
            Err(error) => {
                tracing::debug!("{} is waiting for work: {error}", self.peer);
                return Ok(());
            }
        };
        if !work.open_after(self.spent_empty) {
            return Ok(());
        }
        let now = Instant::now();
        if let Some((parent, requested_at)) = pending_successor
            && let Some(current) = &self.work
            && current.template_id() == parent
            && self.work_since.elapsed() < WORK_REFRESH
        {
            let prepared = PreparedWork {
                job: work,
                requested_at,
            };
            if prepared.carries_new_transactions(current)
                && prepared.is_current(self.bridge.templates.registration_height())
            {
                self.successor = Some(prepared);
            }
            return Ok(());
        }
        if work.body().transactions().is_empty()
            && self.work_since.elapsed() < WORK_REFRESH
            && self
                .work
                .as_ref()
                .is_some_and(|current| current.same_work(&work))
        {
            return Ok(());
        }
        self.activate(work, now).await
    }

    fn request_successor(&mut self) {
        if !self.found_block || self.pending_work.is_some() || self.successor.is_some() {
            return;
        }
        let Some(work) = &self.work else { return };
        if work.body().transactions().is_empty()
            || work.registration_height() != self.bridge.templates.registration_height()
        {
            return;
        }
        let started = Instant::now();
        if let Ok(request) = self.bridge.templates.request() {
            self.pending_work = Some(request);
            self.pending_successor = Some((work.template_id(), started));
        }
    }

    async fn activate(&mut self, work: Job, fetched_at: Instant) -> Result<()> {
        if let Some(id) = self.issue(&work).await? {
            self.work = Some(work);
            self.work_since = fetched_at;
            self.current_job_id = Some(id);
            self.successor = None;
            self.request_successor();
        }
        Ok(())
    }

    pub(super) async fn tick(&mut self) -> Result<()> {
        if !self.ready() {
            return Ok(());
        }
        self.refresh_expiry();
        if self.vardiff.retarget(Instant::now()).is_some() {
            self.notify_current().await?;
        }
        self.request_work();
        Ok(())
    }

    async fn issue(&mut self, work: &Job) -> Result<Option<Hash384>> {
        let Some(miner) = &self.miner else {
            return Ok(None);
        };
        let payout = miner.payout;
        self.vardiff.set_ceiling(&difficulty_of(&work.target()));
        let tag = self.bridge.tag.as_deref().unwrap_or(&self.tag);
        let issue = self
            .jobs
            .next_issue()
            .ok_or_else(|| anyhow!("Stratum job sequence exhausted"))?;
        let job = work.for_miner(payout, tag, issue)?;
        let share_target = target_for(self.vardiff.difficulty()).max(job.target());
        let notice = job.notice(share_target);
        let job_id = job.id();
        if let Err(error) = self.jobs.insert(job, share_target) {
            tracing::debug!("{} work was not issued: {error:?}", self.peer);
            return Ok(None);
        }
        if let Some(miner) = &self.miner {
            self.bridge.stats.difficulty(
                &miner.login,
                self.vardiff.difficulty(),
                self.vardiff.is_fixed(),
            );
        }
        self.send(ServerMessage::SetTarget(hex::encode(share_target)))
            .await?;
        self.send(ServerMessage::Notify(notice)).await?;
        Ok(Some(job_id))
    }

    /// Reissues the current template with the session's new share target.
    pub(super) async fn notify_current(&mut self) -> Result<()> {
        self.refresh_expiry();
        let Some(work) = self.work.clone() else {
            return Ok(());
        };
        if let Some(id) = self.issue(&work).await? {
            self.current_job_id = Some(id);
        }
        Ok(())
    }

    pub(super) fn refresh_expiry(&mut self) {
        let height = self.bridge.templates.registration_height();
        self.jobs.advance_registration_height(height);
        if self
            .successor
            .as_ref()
            .is_some_and(|work| !work.is_current(height))
        {
            self.successor = None;
        }
        if self
            .current_job_id
            .is_some_and(|id| !self.jobs.contains(id))
        {
            self.current_job_id = None;
            self.work = None;
        }
    }

    pub(super) async fn replace_work(&mut self) -> Result<()> {
        self.refresh_expiry();
        if let Some(prepared) = self.successor.take() {
            self.activate(prepared.job, prepared.requested_at).await?;
            if self.work.is_some() {
                return Ok(());
            }
        }
        if let Some(work) = self
            .pending_work
            .as_mut()
            .and_then(|request| request.try_ready())
        {
            self.assign_work(work).await?;
            if self.work.is_some() {
                return Ok(());
            }
        }
        self.request_work();
        let Some(filler) = self.bridge.templates.filler() else {
            return Ok(());
        };
        if !filler.open_after(self.spent_empty) {
            return Ok(());
        }
        self.activate(filler, Instant::now()).await
    }

    pub(super) fn retire_current(&mut self, template_id: Hash384) {
        self.jobs.retire_template(template_id);
        if self
            .work
            .as_ref()
            .is_some_and(|work| work.template_id() == template_id)
        {
            self.current_job_id = None;
            self.work = None;
        }
    }
}
