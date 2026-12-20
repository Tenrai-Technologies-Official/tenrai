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
const MAX_PENDING: usize = 262_144;
const DELETE_LIMIT: usize = 768;
const SCAN_LIMIT: usize = 256;
const SCAN_TIME: Duration = Duration::from_millis(15);
const SCAN_AFTER: &[u8] = b"work-index-scan-after/v1";

#[derive(Default)]
pub(super) struct History {
    last: Option<FinalizedHead>,
    swept: bool,
    cache: WorkIndexCache,
    since: u64,
    live: BTreeSet<Hash384>,
    retired: BTreeSet<(u64, Hash384)>,
    absent: BTreeMap<Hash384, u64>,
    protected: BTreeMap<u64, BTreeSet<Hash384>>,
}

impl History {
    fn observe(&mut self, head: FinalizedHead, live: BTreeSet<Hash384>) {
        let height = head.height();
        if self
            .last
            .is_none_or(|prev| prev.height().checked_add(1) != Some(height))
            || self.absent.len() + self.live.len() > MAX_PENDING
        {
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
            .take(DELETE_LIMIT)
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

    fn protect_work_checkpoints(
        &self,
        history: &mut History,
        rules: RuleSchedule,
        kept: Option<u64>,
    ) -> Result<(), StateHistoryError> {
        let marker = self
            .recovered_snapshot_marker()
            .map_err(|_| StoreError::Corrupt)?
            .map(|marker| FinalizedHead::decode_record(&marker.head_record()))
            .transpose()
            .map_err(|_| StoreError::Corrupt)?;
        for height in [kept, marker.map(|m| m.height())].into_iter().flatten() {
            if height == 0 || history.protected.contains_key(&height) {
                continue;
            }
            let state = self
                .cut_state_at(height)
                .map_err(|_| StoreError::Corrupt)?
                .ok_or(StoreError::Corrupt)?;
            if state.height() != height
                || marker.is_some_and(|m| m.height() == height && m.state_root() != state.root())
            {
                return Err(StoreError::Corrupt.into());
            }
            history.protected.insert(
                height,
                self.work_nodes_at(state, rules, &mut WorkIndexCache::default())?,
            );
        }
        Ok(())
    }

    fn scan_old_work_nodes(
        &self,
        history: &History,
        expired: &mut Vec<Hash384>,
        batch: &mut WriteBatch,
    ) -> Result<(), StoreError> {
        let meta = self.cf(schema::CF_META)?;
        let after = self.db.get_cf(&meta, SCAN_AFTER)?;
        let nodes = self.cf(schema::CF_STATE_NODE)?;
        let mut reads = ReadOptions::default();
        reads.fill_cache(false);
        let mode = after.as_deref().map_or(IteratorMode::Start, |key| {
            IteratorMode::From(key, Direction::Forward)
        });
        let _turn = self.walk_turn_for(SCAN_LIMIT);
        let start = Instant::now();
        let mut rows = self.db.iterator_cf_opt(&nodes, reads, mode);
        let mut last = None;
        for _ in 0..SCAN_LIMIT {
            if expired.len() == DELETE_LIMIT
                || self.cut_store_busy()
                || start.elapsed() >= SCAN_TIME
            {
                break;
            }
            let Some(row) = rows.next() else {
                batch.delete_cf(&meta, SCAN_AFTER);
                return Ok(());
            };
            let (key, stored) = row?;
            if after.as_deref() == Some(key.as_ref()) {
                continue;
            }
            let id = Hash384(key.as_ref().try_into().map_err(|_| StoreError::Corrupt)?);
            last = Some(id);
            if history.absent.contains_key(&id) || history.protected(&id) {
                continue;
            }
            let bytes = self
                .unmask_value(schema::CF_STATE_NODE, &key, Some(stored.into_vec()))?
                .ok_or(StoreError::Corrupt)?;
            if SettlementState::is_work_index_node(id, &bytes) {
                expired.push(id);
            }
        }
        if let Some(id) = last {
            batch.put_cf(&meta, SCAN_AFTER, id.as_bytes());
        }
        Ok(())
    }

    pub fn sweep_work_indexes(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        kept: Option<u64>,
        admitted: impl Fn() -> bool,
    ) -> Result<bool, StateHistoryError> {
        let Ok(mut history) = self.state_history.work.try_lock() else {
            return Ok(false);
        };
        if !admitted() || self.walks_stopped() || self.cut_store_busy() {
            return Ok(false);
        }
        {
            let bounds = self.state_history.lock()?;
            if !bounds.recent || bounds.export_hold.is_some() {
                return Ok(true);
            }
        }
        let current = self
            .read_finalized_head_record()
            .map_err(FinalizedStateStoreError::from)?;
        let head = current.into_head();
        if history.last == Some(head) && history.swept {
            return Ok(true);
        }
        if history.last != Some(head) {
            if self.checked_head_with(genesis, rules, &ReadOptions::default())? != head {
                return Ok(false);
            }
            let state = self
                .predecessor_state(current)
                .map_err(|_| StoreError::Corrupt)?;
            let live = self.work_nodes_at(state, rules, &mut history.cache)?;
            history.observe(head, live);
        }
        let floor = self.stored_state_floor()?;
        if floor == 0
            || floor < history.since
            || floor > head.height()
            || self.retention_provider_floor_cap()? == Some(0)
        {
            return Ok(true);
        }
        if self.walks_take_turns() || self.walk_steps_back() || !admitted() {
            return Ok(false);
        }
        self.protect_work_checkpoints(&mut history, rules, kept)?;
        let retired = history.candidates(floor);
        let mut expired: Vec<_> = retired
            .iter()
            .map(|(_, id)| *id)
            .filter(|id| !history.protected(id))
            .collect();
        let mut batch = WriteBatch::default();
        if expired.len() < DELETE_LIMIT {
            self.scan_old_work_nodes(&history, &mut expired, &mut batch)?;
        }
        {
            let bounds = self.state_history.lock()?;
            if !bounds.recent || bounds.export_hold.is_some() || bounds.floor < floor {
                return Ok(false);
            }
            expired.retain(|id| !bounds.genesis.contains(id));
        }
        if !expired.is_empty() {
            self.stage_expiry(&mut batch, &expired, &[], &[])?;
            batch.delete_cf(
                &self.cf(schema::CF_META)?,
                ARCHIVE_VERIFICATION_CHECKPOINT_KEY,
            );
        }
        if !admitted() || self.walks_stopped() || self.walks_take_turns() || self.walk_steps_back()
        {
            return Ok(false);
        }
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
        let written = self.write_logged_unless_slowed(batch);
        if !expired.is_empty() && !matches!(written, Ok(false)) {
            self.state_history.note_node_deletions();
            self.nodes().forget(&expired);
        }
        drop(guard);
        if !written? {
            return Ok(false);
        }
        history.finish(&retired);
        history.swept = true;
        Ok(true)
    }
}
