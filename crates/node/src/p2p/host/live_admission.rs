//! Verify relayed blocks off-lock and retry admission when the engine is busy.

use super::*;
use crate::block_trace::{self, Steps};
use crate::chain::engine::LiveWorkEvidence;
use crate::chain::work_pool::{CheckedLiveWork, FailedLiveCheck, LiveCheck, WorkPoolError};
use std::collections::BTreeMap;
use std::sync::PoisonError;
use tenrai_traidag::AnchorIndexError;
use tenrai_traidag_storage::FinalizedAnchorStoreError;

/// Anchors whose check is kept; blocks build on the newest few.
const KEPT_CHECKS: usize = 8;

/// What blocks of each anchor were last checked against, by work reference.
#[derive(Default)]
pub(super) struct KeptChecks(Mutex<BTreeMap<Hash384, LiveCheck>>);

impl KeptChecks {
    fn keep(&self, check: &LiveCheck) {
        let mut kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        kept.insert(check.anchor().work_ref(), check.clone());
        while kept.len() > KEPT_CHECKS {
            let oldest = kept
                .iter()
                .min_by_key(|(_, check)| check.anchor().finalized_height())
                .map(|(work_ref, _)| *work_ref);
            if let Some(work_ref) = oldest {
                kept.remove(&work_ref);
            }
        }
    }

    fn get(&self, work_ref: Hash384) -> Option<LiveCheck> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&work_ref)
            .cloned()
    }
}

/// What a block is checked against.
enum LiveContext {
    /// Read at the head, with the height the block would be taken at.
    Head(u64, LiveCheck),
    /// Kept from an earlier read, while the engine is held.
    Kept(LiveCheck),
    /// Its anchor has to be restored or its epoch cache prepared under the exclusive lock first.
    Unprepared,
}

/// A read that met a cut install writing the store.
fn store_busy(error: &CutEngineError) -> bool {
    matches!(
        error,
        CutEngineError::FinalizedState(FinalizedStateStoreError::Busy)
            | CutEngineError::Chain(ChainStoreError::FinalizedState(
                FinalizedStateStoreError::Busy
            ))
            | CutEngineError::FinalizedAnchor(FinalizedAnchorStoreError::State(
                FinalizedStateStoreError::Busy
            ))
    )
}

impl NodeHost {
    /// Admits a block a peer sent.
    pub(crate) fn try_submit_live_raw(&self, raw: RawWorkPayload) -> LiveWorkAdmission {
        if let Err(error) = self.require_optional_ingress() {
            return LiveWorkAdmission::Rejected(error);
        }
        let mut steps = Steps::start(|| raw.header.block_id());
        block_trace::add(&mut steps, "kind", "raw");
        if self.served.holds_work(&raw.header.block_id()) {
            return LiveWorkAdmission::Rejected(
                CutEngineError::Pool(WorkPoolError::Duplicate).into(),
            );
        }
        self.check_live(raw, steps)
    }

    /// Takes up a block that found the engine busy after its check.
    pub(super) fn try_submit_checked(&self, checked: CheckedLiveWork) -> LiveWorkAdmission {
        if let Err(error) = self.require_optional_ingress() {
            return LiveWorkAdmission::Rejected(error);
        }
        let mut steps = Steps::start(|| checked.block_id());
        block_trace::add(&mut steps, "kind", "checked");
        self.take_checked(checked, steps)
    }

    /// Rebuild compact work and check proof of work before asking for missing transactions.
    pub(super) fn try_submit_compact(&self, compact: CompactWork) -> LiveWorkAdmission {
        if let Err(error) = self.require_optional_ingress() {
            return LiveWorkAdmission::Rejected(error);
        }
        let mut steps = Steps::start(|| compact.header.block_id());
        block_trace::add(&mut steps, "kind", "compact");
        let candidates = compact
            .transactions
            .iter()
            .map(|listed| {
                self.served
                    .transaction(&listed.transaction_id)
                    .map(|transaction| transaction.as_ref().clone())
            })
            .collect::<Vec<_>>();
        block_trace::mark(&mut steps, "lookup", false);
        let limits = self.chain.rules().widest().execution_rules().work_body();
        let rebuilt = compact.with_candidates(candidates).rebuild(limits);
        block_trace::mark(&mut steps, "rebuild", false);
        let partial = match rebuilt {
            Ok(Rebuilt::Work(raw)) => {
                drop(steps);
                return self.try_submit_live_raw(raw);
            }
            Ok(Rebuilt::Missing(partial)) => partial,
            Err(error) => return LiveWorkAdmission::Rejected(error.into()),
        };
        block_trace::add(&mut steps, "missing", partial.missing().len());
        self.check_partial_header(partial, steps)
    }

    /// Retry a failed cached check against the current head before rejecting the block.
    fn check_live(&self, mut raw: RawWorkPayload, mut steps: Option<Steps>) -> LiveWorkAdmission {
        let deadline = Instant::now() + LIVE_WORK_ENGINE_WAIT;
        let mut may_keep = true;
        loop {
            let context = self.live_context(&raw.header, deadline, may_keep);
            block_trace::mark(&mut steps, "context", true);
            let (height, check) = match context {
                Ok(LiveContext::Head(height, check)) => (Some(height), check),
                Ok(LiveContext::Kept(check)) => {
                    block_trace::add(&mut steps, "kept", "yes");
                    (None, check)
                }
                Ok(LiveContext::Unprepared) => return self.try_submit_live_raw_locked(raw, steps),
                Err(HostError::Busy) => return LiveWorkAdmission::Busy(raw.into()),
                Err(error) => return LiveWorkAdmission::Rejected(error),
            };
            let checked = check.check(raw.header, raw.body);
            block_trace::mark(&mut steps, "verify", false);
            let failed = match checked {
                Ok(checked) => return self.take_checked(checked, steps),
                Err(failed) => *failed,
            };
            let Some(height) = height else {
                raw = RawWorkPayload {
                    header: failed.header,
                    body: failed.body,
                };
                may_keep = false;
                continue;
            };
            return self.turn_down(height, failed);
        }
    }

    /// A block that failed its check at the head; the pool remembers it when the failure is the
    /// block's own.
    fn turn_down(&self, height: u64, failed: FailedLiveCheck) -> LiveWorkAdmission {
        if failed.remember {
            let block_id = failed.header.block_id();
            let _ = self.try_write(|engine| engine.reject_raw_work(height, block_id));
        }
        LiveWorkAdmission::Rejected(failed.error.into())
    }

    /// Use the current context or a cached anchor while the engine is busy.
    fn live_context(
        &self,
        header: &WorkHeader,
        deadline: Instant,
        may_keep: bool,
    ) -> Result<LiveContext, HostError> {
        let mut first = true;
        loop {
            let read = if first {
                self.try_read(|engine| engine.live_check(header))
            } else {
                self.read_by(deadline, |engine| engine.live_check(header))
            };
            match read {
                Ok(Ok(Some((height, check)))) => {
                    self.kept_checks.keep(&check);
                    return Ok(LiveContext::Head(height, check));
                }
                Ok(Ok(None)) => return Ok(LiveContext::Unprepared),
                Ok(Err(error)) if !store_busy(&error) => return Err(error.into()),
                Ok(Err(_)) | Err(HostError::Busy) => {}
                Err(error) => return Err(error),
            }
            if may_keep && let Some(check) = self.kept_checks.get(header.work_ref()) {
                return Ok(LiveContext::Kept(check));
            }
            if self.installing() || Instant::now() >= deadline {
                return Err(HostError::Busy);
            }
            if !first {
                std::thread::sleep(LOCK_POLL);
            }
            first = false;
        }
    }

    /// Authorize off-lock, then commit against the same head.
    fn take_checked(
        &self,
        checked: CheckedLiveWork,
        mut steps: Option<Steps>,
    ) -> LiveWorkAdmission {
        let prepared = self.prepare_checked(&checked);
        block_trace::mark(&mut steps, "prepare", true);
        let prepared = match prepared {
            Ok(Some(prepared)) => prepared,
            Ok(None) => {
                let (header, body) = checked.into_parts();
                return self.try_submit_live_raw_locked(RawWorkPayload { header, body }, steps);
            }
            Err(HostError::Busy) => return LiveWorkAdmission::Busy(checked.into()),
            Err(error) => return LiveWorkAdmission::Rejected(error),
        };
        let authorized = self.try_authorize_live_raw(prepared);
        block_trace::mark(&mut steps, "authorize", false);
        let authorized = match authorized {
            Ok(authorized) => authorized,
            Err(HostError::Busy) => return LiveWorkAdmission::Busy(checked.into()),
            Err(error) => return LiveWorkAdmission::Rejected(error),
        };
        let committed = self
            .optional_write_before_install(Instant::now() + LIVE_WORK_ENGINE_WAIT, |engine| {
                engine.commit_live_work(authorized)
            });
        block_trace::mark(&mut steps, "commit", true);
        let result = match committed {
            Ok(Err(CutEngineError::LiveWorkAdmissionStale)) | Err(HostError::Busy) => {
                return LiveWorkAdmission::Busy(checked.into());
            }
            Ok(result) => result,
            Err(error) => return LiveWorkAdmission::Rejected(error),
        };
        drop(steps);
        let (header, body) = checked.into_parts();
        match self.finish_live_work(RawWorkPayload { header, body }, result) {
            Ok(acceptance) => LiveWorkAdmission::Accepted(acceptance),
            Err(error) => LiveWorkAdmission::Rejected(error),
        }
    }

    /// Prepare against the current head and yield to cut installation.
    fn prepare_checked(
        &self,
        checked: &CheckedLiveWork,
    ) -> Result<Option<PreparedRawWorkAdmission>, HostError> {
        let deadline = Instant::now() + LIVE_WORK_ENGINE_WAIT;
        loop {
            let prepared = match LiveWorkEvidence::read(&self.chain, checked.header()) {
                Ok(evidence) => self.optional_write_before_install(deadline, |engine| {
                    engine.prepare_checked_live_work(checked, evidence)
                })?,
                Err(error) => Err(error),
            };
            match prepared {
                Err(error)
                    if store_busy(&error)
                        || matches!(error, CutEngineError::LiveWorkAdmissionStale) =>
                {
                    if self.installing() || Instant::now() >= deadline {
                        return Err(HostError::Busy);
                    }
                    std::thread::sleep(LOCK_POLL);
                }
                result => return result.map_err(HostError::from),
            }
        }
    }

    /// Verify the header before fetching the rest of a partial block.
    fn check_partial_header(
        &self,
        partial: PartialWork,
        mut steps: Option<Steps>,
    ) -> LiveWorkAdmission {
        let deadline = Instant::now() + LIVE_WORK_ENGINE_WAIT;
        let mut may_keep = true;
        loop {
            let context = self.live_context(partial.header(), deadline, may_keep);
            block_trace::mark(&mut steps, "context", true);
            let (at_head, check) = match context {
                Ok(LiveContext::Head(_, check)) => (true, check),
                Ok(LiveContext::Kept(check)) => {
                    block_trace::add(&mut steps, "kept", "yes");
                    (false, check)
                }
                Ok(LiveContext::Unprepared) => return self.prepare_partial_header(partial, steps),
                Err(HostError::Busy) => {
                    return LiveWorkAdmission::Busy(LiveWork::Compact(partial.into_compact()));
                }
                Err(error) => return LiveWorkAdmission::Rejected(error),
            };
            let verified = check.verify_header(partial.header());
            block_trace::mark(&mut steps, "pow", false);
            match verified {
                Ok(()) => return LiveWorkAdmission::Incomplete(Box::new(partial)),
                Err(_) if !at_head => may_keep = false,
                Err(error) => {
                    return LiveWorkAdmission::Rejected(WorkPoolError::TenQ(error).into());
                }
            }
        }
    }

    /// Restore a cold anchor and verify the header after releasing the lock.
    fn prepare_partial_header(
        &self,
        partial: PartialWork,
        mut steps: Option<Steps>,
    ) -> LiveWorkAdmission {
        let prepared = self.write_by(Instant::now() + LIVE_WORK_ENGINE_WAIT, |engine| {
            engine.prepare_live_header(partial.header())
        });
        block_trace::mark(&mut steps, "header", true);
        match prepared {
            Ok(Ok((cache, anchor))) => {
                let verified = cache.verify(partial.header(), anchor);
                block_trace::mark(&mut steps, "pow", false);
                match verified {
                    Ok(_) => LiveWorkAdmission::Incomplete(Box::new(partial)),
                    Err(error) => LiveWorkAdmission::Rejected(WorkPoolError::TenQ(error).into()),
                }
            }
            // An unknown anchor leaves the proof of work unchecked, so nothing is fetched yet.
            Ok(Err(CutEngineError::Pool(WorkPoolError::Anchor(
                AnchorIndexError::UnknownWorkReference,
            )))) => LiveWorkAdmission::Early(LiveWork::Compact(partial.into_compact())),
            Ok(Err(error)) => LiveWorkAdmission::Rejected(error.into()),
            Err(HostError::Busy) => {
                LiveWorkAdmission::Busy(LiveWork::Compact(partial.into_compact()))
            }
            Err(error) => LiveWorkAdmission::Rejected(error),
        }
    }
}
