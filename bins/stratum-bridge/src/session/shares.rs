use super::Session;
use crate::{
    candidates::CandidateEnqueue,
    jobs::{Job, JobEvaluationError},
    stats::Share,
};
use anyhow::{Result, bail};
use serde_json::Value;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tenrai_mining::{
    nonce,
    stratum::{RejectReason, ServerMessage, ShareDifficulty, difficulty_of},
};
use tenrai_primitives::Hash384;
use tenrai_traidag::WorkHeader;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::timeout,
};

const VERIFY_WAIT: Duration = Duration::from_secs(2);

struct Accepted {
    share_difficulty: Option<ShareDifficulty>,
    block: Option<(Job, WorkHeader)>,
}

impl<S> Session<'_, S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    pub(super) async fn submit(&mut self, id: Value, job_id: &str, nonce: &str) -> Result<()> {
        let (checked, retargeted) = self.check(job_id, nonce).await;
        let Some(miner) = &self.miner else {
            return Ok(());
        };
        let (login, address, worker) = (
            miner.login.clone(),
            miner.address.clone(),
            miner.worker.clone(),
        );
        match checked {
            Ok(accepted) => {
                let mut replace_work = false;
                if let Some((job, header)) = accepted.block {
                    let template_id = job.template_id();
                    // Enforce the one-block limit even for empty templates.
                    let empty = job.body().transactions().is_empty();
                    match self
                        .bridge
                        .candidates
                        .enqueue(&login, &address, &worker, job, header)
                    {
                        CandidateEnqueue::Queued => {
                            self.found_block = true;
                            replace_work = self
                                .work
                                .as_ref()
                                .is_some_and(|work| work.template_id() == template_id);
                            self.retire_current(template_id);
                            if empty {
                                self.spent_empty = Some(template_id);
                            }
                        }
                        CandidateEnqueue::Duplicate => {}
                        CandidateEnqueue::Closed => {
                            self.bridge
                                .stats
                                .share(&login, self.protocol, Share::Limited);
                            tracing::warn!(
                                "block from {worker} dropped: the candidate queue failed"
                            );
                            return self
                                .send(ServerMessage::reject(id, RejectReason::RateLimited))
                                .await;
                        }
                    }
                }
                if let Some(difficulty) = accepted.share_difficulty {
                    self.bridge
                        .stats
                        .share(&login, self.protocol, Share::Valid(difficulty));
                }
                self.send(ServerMessage::reply(id, Value::Bool(true)))
                    .await?;
                if replace_work {
                    self.replace_work().await?;
                }
            }
            Err(reason) => {
                let share = match reason {
                    RejectReason::StaleJob => Share::Stale,
                    RejectReason::RateLimited => Share::Limited,
                    _ => Share::Invalid,
                };
                self.bridge.stats.share(&login, self.protocol, share);
                tracing::debug!("share from {worker} rejected: {}", reason.message());
                if !matches!(reason, RejectReason::StaleJob | RejectReason::RateLimited)
                    && let Some(ban) = self.judge(false)
                {
                    self.send(ServerMessage::reject(id, RejectReason::Banned))
                        .await?;
                    bail!("banned: {ban}");
                }
                self.send(ServerMessage::reject(id, reason)).await?;
            }
        }
        if retargeted {
            self.notify_current().await?;
        }
        Ok(())
    }

    /// Returns the outcome and whether the share moved the session's difficulty.
    async fn check(&mut self, job_id: &str, nonce: &str) -> (Result<Accepted, RejectReason>, bool) {
        self.refresh_expiry();
        let Some(nonce) = parse_nonce(nonce, &self.prefix) else {
            return (Err(RejectReason::Malformed), false);
        };
        let Ok(job_id) = Hash384::from_hex(job_id) else {
            return (Err(RejectReason::StaleJob), false);
        };
        let (job, share_target) = match self.jobs.claim(job_id, nonce) {
            Ok(claimed) => claimed,
            Err(reason) => return (Err(reason), false),
        };
        let received = Instant::now();
        let verified = self.verify(job, share_target, nonce).await;
        let mut retargeted = false;
        match &verified {
            Ok(accepted) => {
                self.judge(true);
                if let Some(difficulty) = &accepted.share_difficulty {
                    retargeted = self.vardiff.record(received, difficulty).is_some();
                }
            }
            Err(RejectReason::RateLimited | RejectReason::StaleJob) => {
                self.jobs.release(job_id, nonce);
            }
            Err(_) => {}
        }
        (verified, retargeted)
    }

    async fn verify(
        &mut self,
        job: Job,
        share_target: [u8; 32],
        nonce: [u8; 32],
    ) -> Result<Accepted, RejectReason> {
        let shared = !self.proven;
        if !self.take_budget(shared) {
            return Err(RejectReason::RateLimited);
        }
        let permit = match timeout(
            VERIFY_WAIT,
            Arc::clone(&self.bridge.verification).acquire_owned(),
        )
        .await
        {
            Ok(Ok(permit)) => permit,
            _ => {
                self.refund_budget(shared);
                return Err(RejectReason::RateLimited);
            }
        };
        if self
            .bridge
            .vardiff
            .limit_share_checks(share_target, job.target())
            && !self
                .bridge
                .admission
                .take_check(self.peer.ip(), &mut self.checks)
        {
            self.refund_budget(shared);
            return Err(RejectReason::RateLimited);
        }
        let evaluated = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let started = Instant::now();
            let evaluated = job.evaluate(nonce);
            let took = started.elapsed();
            evaluated.map(|(header, value)| (job, header, value, took))
        })
        .await;
        let (job, header, value, took) = match evaluated {
            Ok(Ok(evaluated)) => evaluated,
            Ok(Err(JobEvaluationError::Busy)) => {
                self.refund_budget(shared);
                return Err(RejectReason::RateLimited);
            }
            Ok(Err(JobEvaluationError::Stale)) => {
                self.refund_budget(shared);
                return Err(RejectReason::StaleJob);
            }
            Ok(Err(JobEvaluationError::Invalid)) | Err(_) => {
                self.proven = false;
                return Err(RejectReason::Malformed);
            }
        };
        self.bridge.verification_budget.checked(took);
        let is_share = value <= share_target;
        let is_block = value <= job.target();
        if !is_share && !is_block {
            self.proven = false;
            return Err(RejectReason::LowDifficulty);
        }
        self.refund_budget(shared);
        self.proven = true;
        Ok(Accepted {
            share_difficulty: is_share.then(|| difficulty_of(&share_target)),
            block: is_block.then_some((job, header)),
        })
    }

    /// Takes one unverified-share token from the session, or none. The budgets per address and for
    /// the whole bridge are for sessions that have not shown work, so a flood of guesses cannot use
    /// them up for the miners whose shares hold.
    fn take_budget(&mut self, shared: bool) -> bool {
        let ip = self.peer.ip();
        if !self.shares.allow() {
            return false;
        }
        if !shared {
            return true;
        }
        if !self.bridge.admission.take_verification(ip) {
            self.shares.refund();
            return false;
        }
        if !self.bridge.verification_budget.take() {
            self.shares.refund();
            self.bridge.admission.refund_verification(ip);
            return false;
        }
        true
    }

    fn refund_budget(&mut self, shared: bool) {
        self.shares.refund();
        if shared {
            self.bridge.admission.refund_verification(self.peer.ip());
            self.bridge.verification_budget.refund();
        }
    }

    /// Returns the reason when this share gets the address banned.
    fn judge(&mut self, valid: bool) -> Option<String> {
        let policy = self.bridge.bans.policy()?;
        let reason = self.judge.record(valid, policy)?;
        self.bridge
            .bans
            .ban(self.peer.ip(), &reason)
            .then_some(reason)
    }
}

fn parse_nonce(text: &str, prefix: &[u8]) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let nonce: [u8; 32] = hex::decode(text).ok()?.try_into().ok()?;
    nonce::has_prefix(&nonce, prefix).then_some(nonce)
}
