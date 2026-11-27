use super::Session;
use crate::jobs::Job;
use anyhow::{Result, anyhow};
use std::time::Instant;
use tenrai_mining::stratum::{ServerMessage, difficulty_of, target_for};
use tenrai_primitives::{Hash384, params::mining::WORK_REFRESH};
use tokio::io::{AsyncRead, AsyncWrite};

impl<S> Session<'_, S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    /// Asks for a template when the session has none or its template no longer holds its transactions.
    pub(super) fn request_work(&mut self) {
        if !self.ready() || self.pending_work.is_some() {
            return;
        }
        if self.work.is_some() && self.work_since.elapsed() < WORK_REFRESH {
            return;
        }
        match self.bridge.templates.request() {
            Ok(request) => self.pending_work = Some(request),
            Err(error) => tracing::debug!("{} is waiting for work: {error:#}", self.peer),
        }
    }

    pub(super) async fn assign_work(&mut self, work: Result<Job, String>) -> Result<()> {
        self.pending_work = None;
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
        if let Some(id) = self.issue(&work).await? {
            self.work = Some(work);
            self.work_since = Instant::now();
            self.current_job_id = Some(id);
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
        self.jobs
            .advance_registration_height(self.bridge.templates.registration_height());
        if self
            .current_job_id
            .is_some_and(|id| !self.jobs.contains(id))
        {
            self.current_job_id = None;
            self.work = None;
        }
    }

    /// The shared empty template until the next one arrives, so the miner never keeps hashing a
    /// body that already carries a block. A session that found a block on that very filler waits
    /// for its own next template instead.
    pub(super) async fn fill(&mut self) -> Result<()> {
        if self.work.is_some() {
            return Ok(());
        }
        let Some(filler) = self.bridge.templates.filler() else {
            return Ok(());
        };
        if !filler.open_after(self.spent_empty) {
            return Ok(());
        }
        if let Some(id) = self.issue(&filler).await? {
            self.work = Some(filler);
            self.work_since = Instant::now();
            self.current_job_id = Some(id);
        }
        Ok(())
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
