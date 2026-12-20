use super::*;
use crate::rocks::{
    archive_checkpoint::ARCHIVE_VERIFICATION_CHECKPOINT_KEY, finalized_state::StateNodeScanReader,
};
use std::time::{Duration, Instant};
use tenrai_traidag::settlement::WorkIndexCache;
use tenrai_traidag::{
    FinalizedHead, SettlementError, SettlementLimits, SettlementState, SettlementStateRecord,
};

#[cfg(test)]
mod tests;

const MAX_LIVE: usize = 65_536;
const MAX_PENDING: usize = 524_288;
const DELETE_LIMIT: usize = 2_048;
const SCAN_LIMIT: usize = 1_024;
const SCAN_TIME: Duration = Duration::from_millis(100);
const MAX_OBSERVATIONS: usize = 16;

mod legacy;

#[derive(Default)]
struct Stats {
    reported: Option<Instant>,
    resets: u64,
    read: u64,
    retired: u64,
    legacy: u64,
}

#[derive(Default)]
pub(super) struct History {
    last: Option<FinalizedHead>,
    swept: bool,
    legacy: legacy::Legacy,
    stats: Stats,
    cache: WorkIndexCache,
    since: u64,
    live: BTreeSet<Hash384>,
    retired: BTreeSet<(u64, Hash384)>,
    absent: BTreeMap<Hash384, u64>,
    protected: BTreeMap<u64, BTreeSet<Hash384>>,
}

impl History {
    fn report(&mut self) {
        let last = self.stats.reported.get_or_insert_with(Instant::now);
        if last.elapsed() < Duration::from_secs(3600) {
            return;
        }
        *last = Instant::now();
        tracing::info!(
            since = self.since,
            height = self.last.map_or(0, |h| h.height()),
            pending = self.retired.len(),
            retired = self.stats.retired,
            legacy = self.stats.legacy,
            scanned = self.stats.read,
            scan_percent = self.legacy.position(),
            resets = self.stats.resets,
            "work index cleanup"
        );
    }

    fn next_height(&self, head: u64, floor: u64) -> u64 {
        self.last
            .and_then(|last| last.height().checked_add(1))
            .filter(|&next| next >= floor && next <= head)
            .unwrap_or(head)
    }

    fn observe(&mut self, head: FinalizedHead, live: BTreeSet<Hash384>) {
        let height = head.height();
        if self
            .last
            .is_none_or(|prev| prev.height().checked_add(1) != Some(height))
            || self.absent.len() + self.live.len() > MAX_PENDING
        {
            self.stats.resets += u64::from(self.last.is_some());
            self.legacy = legacy::Legacy::default();
            self.since = height;
            self.retired.clear();
            self.absent.clear();
        } else {
            for id in live.difference(&self.live) {
                if let Some(at) = self.absent.remove(id) {
                    self.retired.remove(&(at, *id));
                }
            }
            for &id in self.live.difference(&live) {
                self.retired.insert((height, id));
                self.absent.insert(id, height);
            }
        }
        self.live = live;
        self.last = Some(head);
        self.swept = false;
    }

    fn protected(&self, id: &Hash384) -> bool {
        self.live.contains(id) || self.protected.values().any(|ids| ids.contains(id))
    }

    fn candidates(&self, floor: u64) -> Vec<(u64, Hash384)> {
        self.retired
            .iter()
            .take_while(|(at, _)| *at <= floor)
            .take(DELETE_LIMIT - self.legacy.candidates().len())
            .copied()
            .collect()
    }

    fn finish(&mut self, retired: &[(u64, Hash384)]) {
        for &(at, id) in retired {
            self.retired.remove(&(at, id));
            self.absent.remove(&id);
        }
    }
}

impl TraiDagStore {
    fn work_nodes_at(
        &self,
        state: StateCommitment,
        rules: RuleSchedule,
        cache: &mut WorkIndexCache,
    ) -> Result<BTreeSet<Hash384>, StateHistoryError> {
        let root = state.settlement_root();
        let bytes = self
            .get_value(schema::CF_STATE_VALUE, root.as_bytes())?
            .ok_or(FinalizedStateStoreError::SettlementStateMissing)?;
        let record =
            SettlementStateRecord::from_bytes(&bytes).map_err(FinalizedStateStoreError::from)?;
        if record.commitment() != root {
            return Err(FinalizedStateStoreError::SettlementStateRootMismatch.into());
        }
        let limits = SettlementLimits::from_profile(rules.at(state.height()))
            .map_err(SettlementError::from)
            .map_err(FinalizedStateStoreError::from)?;
        let settlement =
            SettlementState::from_record(limits, record).map_err(FinalizedStateStoreError::from)?;
        let reader = StateNodeScanReader {
            store: self,
            view: None,
            paced: true,
            stop: None,
        };
        Ok(settlement
            .work_index_nodes_cached(&reader, MAX_LIVE, cache)
            .map_err(FinalizedStateStoreError::from)?)
    }

    fn protect_snapshot_work(
        &self,
        history: &mut History,
        rules: RuleSchedule,
    ) -> Result<(), StateHistoryError> {
        let marker = self
            .recovered_snapshot_marker()
            .map_err(|_| StoreError::Corrupt)?
            .map(|marker| FinalizedHead::decode_record(&marker.head_record()))
            .transpose()
            .map_err(|_| StoreError::Corrupt)?;
        if let Some(marker) = marker {
            let height = marker.height();
            if height == 0 || history.protected.contains_key(&height) {
                return Ok(());
            }
            let state = self
                .cut_state_at(height)
                .map_err(|_| StoreError::Corrupt)?
                .ok_or(StoreError::Corrupt)?;
            if state.height() != height || marker.state_root() != state.root() {
                return Err(StoreError::Corrupt.into());
            }
            history.protected.insert(
                height,
                self.work_nodes_at(state, rules, &mut WorkIndexCache::default())?,
            );
        }
        Ok(())
    }

    fn observe_work_window(
        &self,
        history: &mut History,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        current: DecodedFinalizedHeadRecord,
        floor: u64,
    ) -> Result<bool, StateHistoryError> {
        let head = current.into_head();
        if history.last == Some(head) {
            return Ok(true);
        }
        if self.checked_head_with(genesis, rules, &ReadOptions::default())? != head {
            return Ok(false);
        }
        let start = Instant::now();
        for _ in 0..MAX_OBSERVATIONS {
            if self.walks_stopped() || self.cut_store_busy() {
                return Ok(false);
            }
            let height = history.next_height(head.height(), floor);
            let (at, state) = if height == head.height() {
                (
                    head,
                    self.predecessor_state(current)
                        .map_err(|_| StoreError::Corrupt)?,
                )
            } else {
                let (resolved, _) = self
                    .resolve_indexed_finalized_state_candidate_record(genesis, rules, height)
                    .map_err(FinalizedStateStoreError::from)?;
                (resolved.head(), resolved.state())
            };
            let live = self.work_nodes_at(state, rules, &mut history.cache)?;
            history.observe(at, live);
            if at == head {
                return Ok(true);
            }
            if start.elapsed() >= SCAN_TIME {
                break;
            }
        }
        Ok(false)
    }

    pub fn sweep_work_indexes(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        admitted: impl Fn() -> bool,
    ) -> Result<bool, StateHistoryError> {
        let Ok(mut history) = self.state_history.work.try_lock() else {
            return Ok(false);
        };
        history.report();
        if !admitted() || self.walks_stopped() || self.cut_store_busy() {
            return Ok(false);
        }
        if !self.state_history.lock()?.recent {
            return Ok(true);
        }
        let current = self
            .read_finalized_head_record()
            .map_err(FinalizedStateStoreError::from)?;
        if history.last == Some(current.into_head()) && history.swept {
            return Ok(true);
        }
        let floor = self.stored_state_floor()?;
        if !self.observe_work_window(&mut history, genesis, rules, current, floor)? {
            return Ok(false);
        }
        if floor == 0
            || floor < history.since
            || floor > current.height()
            || self.state_history.export_hold()?.is_some()
            || self.retention_provider_floor_cap()? == Some(0)
        {
            return Ok(true);
        }
        if self.walks_take_turns() || !admitted() || self.walks_stopped() {
            return Ok(false);
        }
        self.protect_snapshot_work(&mut history, rules)?;
        self.reclaim_work_indexes(&mut history, current, floor, admitted)
    }

    fn reclaim_work_indexes(
        &self,
        history: &mut History,
        current: DecodedFinalizedHeadRecord,
        floor: u64,
        admitted: impl Fn() -> bool,
    ) -> Result<bool, StateHistoryError> {
        let retired = history.candidates(floor);
        let scan = if self.walk_steps_back() {
            Ok(())
        } else {
            self.scan_old_work_nodes(history, DELETE_LIMIT - retired.len())
        };
        let committed = self.commit_work_cleanup(history, current, floor, &retired, admitted)?;
        scan?;
        Ok(committed)
    }

    fn commit_work_cleanup(
        &self,
        history: &mut History,
        current: DecodedFinalizedHeadRecord,
        floor: u64,
        retired: &[(u64, Hash384)],
        admitted: impl Fn() -> bool,
    ) -> Result<bool, StateHistoryError> {
        let mut expired: Vec<_> = retired
            .iter()
            .map(|(_, id)| *id)
            .filter(|id| !history.protected(id))
            .collect();
        let retired_count;
        {
            let bounds = self.state_history.lock()?;
            if !bounds.recent || bounds.export_hold.is_some() || bounds.floor < floor {
                return Ok(false);
            }
            expired.retain(|id| !bounds.genesis.contains(id));
            retired_count = expired.len();
            expired.extend(history.legacy.candidates().iter().copied().filter(|id| {
                !bounds.genesis.contains(id)
                    && !history.protected(id)
                    && !history.absent.contains_key(id)
            }));
        }
        let mut batch = WriteBatch::default();
        history.legacy.stage(self, &mut batch)?;
        if !expired.is_empty() {
            self.stage_expiry(&mut batch, &expired, &[], &[])?;
            batch.delete_cf(
                &self.cf(schema::CF_META)?,
                ARCHIVE_VERIFICATION_CHECKPOINT_KEY,
            );
        }
        if !admitted() || self.walks_stopped() || self.walks_take_turns() {
            return Ok(false);
        }
        let Ok(export) = self.state_history.holding.try_lock() else {
            return Ok(false);
        };
        let Some(guard) = self
            .try_history_retirement_lock()
            .map_err(|_| StateHistoryError::LockPoisoned)?
        else {
            return Ok(false);
        };
        if self
            .read_finalized_head_record()
            .map_err(FinalizedStateStoreError::from)?
            != current
        {
            return Ok(false);
        }
        let Ok(bounds) = self.state_history.bounds.try_lock() else {
            return Ok(false);
        };
        if !bounds.recent || bounds.floor < floor || bounds.export_hold.is_some() {
            return Ok(false);
        }
        drop(bounds);
        let written = if batch.is_empty() {
            Ok(true)
        } else {
            self.write_logged_unless_slowed(batch)
        };
        if !expired.is_empty() && !matches!(written, Ok(false)) {
            self.state_history.note_node_deletions();
            self.nodes().forget(&expired);
        }
        drop(guard);
        drop(export);
        if !written? {
            return Ok(false);
        }
        history.stats.retired += retired_count as u64;
        history.stats.legacy += (expired.len() - retired_count) as u64;
        history.legacy.finish();
        history.finish(retired);
        history.swept = true;
        Ok(true)
    }
}
