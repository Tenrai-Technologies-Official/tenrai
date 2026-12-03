use super::{
    ExtensionSupport, JOB_MAX_AGE, JobStatus, MAX_STANDBY_WINDOW, SUBMITS_PER_SECOND, Session,
    Solution, Wire,
};
use anyhow::{Context, Result};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};

const COLLECT_FOR: Duration = Duration::from_millis(5);

pub(super) struct BatchCollection {
    pub(super) head: u64,
    pub(super) deadline: Instant,
}

impl Session<'_> {
    pub(super) fn start_batch(&mut self, solution: &Solution) {
        if !self.standby_batch
            || self.standby_support != ExtensionSupport::Enabled
            || self.batch.is_some()
            || !self.promoted.is_empty()
            || !self.held.is_empty()
            || !solution.block
        {
            return;
        }
        let Some(job) = self.recent.back().filter(|job| {
            job.serial == solution.serial
                && job.id == solution.job_id
                && job.single_block
                && job.burst_remaining.is_none()
                && job.status == JobStatus::Active
        }) else {
            return;
        };
        let now = Instant::now();
        let deadline = (now + COLLECT_FOR).min(job.received + JOB_MAX_AGE);
        if deadline > now
            && self.standby.front().is_some_and(|next| {
                next.batchable && next.replaces == job.id && next.received.elapsed() < JOB_MAX_AGE
            })
        {
            self.batch = Some(BatchCollection {
                head: solution.serial,
                deadline,
            });
        }
    }

    pub(super) fn batch_ready(&self, batch: &BatchCollection) -> bool {
        let count = self.batch_prefix(batch.head, MAX_STANDBY_WINDOW).len();
        count == 0
            || count == MAX_STANDBY_WINDOW
            || batch.deadline <= Instant::now()
            || !self
                .promoted
                .get(count - 1)
                .is_some_and(|next| next.batchable)
    }

    pub(super) fn resume_batch(&mut self, head: u64) -> bool {
        if !self.standby_batch
            || self.standby_support != ExtensionSupport::Enabled
            || self.batch_prefix(head, 2).len() != 2
        {
            return false;
        }
        self.batch = Some(BatchCollection {
            head,
            deadline: Instant::now(),
        });
        true
    }

    fn batch_prefix(&self, head: u64, limit: usize) -> Vec<u64> {
        let queued = |serial| {
            self.recent.iter().any(|job| {
                job.serial == serial
                    && job.status == JobStatus::QueuedBlock
                    && job.received.elapsed() < JOB_MAX_AGE
            }) && self
                .held
                .iter()
                .any(|find| find.serial == serial && find.block)
        };
        let mut serials = Vec::new();
        if limit == 0 || !queued(head) {
            return serials;
        }
        serials.push(head);
        let mut predecessor = head;
        for job in self.promoted.iter().take(limit - 1) {
            if !job.batchable || job.predecessor != predecessor || !queued(job.serial) {
                break;
            }
            serials.push(job.serial);
            predecessor = job.serial;
        }
        serials
    }

    pub(super) async fn flush_batch<S>(
        &mut self,
        wire: &mut Wire<S>,
        allow_batch: bool,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let Some(batch) = self.batch.take() else {
            return Ok(());
        };
        if !allow_batch {
            return self.flush_confirmed(wire, false).await;
        }
        self.prune_sent(Instant::now());
        let limit = SUBMITS_PER_SECOND.saturating_sub(self.sent.len());
        let serials = self.batch_prefix(batch.head, limit.min(MAX_STANDBY_WINDOW));
        if serials.len() < 2 {
            return self.flush_confirmed(wire, false).await;
        }

        let first = self.next_id;
        let mut submits = Vec::with_capacity(serials.len());
        for serial in serials {
            let position = self
                .held
                .iter()
                .position(|find| find.serial == serial && find.block)
                .context("queued block was removed before submission")?;
            let solution = self.held.remove(position).context("missing queued block")?;
            self.recent
                .iter_mut()
                .find(|job| job.serial == serial)
                .context("missing job for queued block")?
                .status = JobStatus::Active;
            submits.push(
                self.submit(solution)
                    .context("queued block could not be submitted")?,
            );
        }
        wire.submit_batch(submits).await?;
        for id in first..self.next_id {
            self.trace_submission(id);
        }
        Ok(())
    }
}
