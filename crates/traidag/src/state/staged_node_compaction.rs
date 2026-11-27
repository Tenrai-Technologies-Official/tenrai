use crate::ordered_index::{OrderedIndex, OrderedIndexError};
use crate::patricia::{Key, MapError, MapValue, StateMap};
use crate::{
    AttendanceError, AttendanceState, BlockStatus, BlockStatusError, EpochState, EpochStateError,
    KeyRegistry, KeyRegistryError, PosState, PosStateError, RuleSchedule, SettlementError,
    SettlementState, UtxoMap, UtxoMapError,
};
use std::collections::{BTreeMap, BTreeSet};
use tenrai_primitives::Hash384;
use thiserror::Error;

/// Final authenticated roots whose staged nodes are safe to persist.
pub(crate) struct FinalStateNodeRoots<'a> {
    pub(crate) rules: RuleSchedule,
    pub(crate) utxos: &'a UtxoMap,
    pub(crate) key_registry: &'a KeyRegistry,
    pub(crate) attendance: &'a AttendanceState,
    pub(crate) stakes: &'a PosState,
    pub(crate) block_status: &'a BlockStatus,
    pub(crate) settlement: &'a SettlementState,
    pub(crate) epoch_state: &'a EpochState,
}

#[derive(Debug, Error)]
pub enum StagedNodeCompactionError {
    #[error(transparent)]
    Utxo(#[from] UtxoMapError),
    #[error(transparent)]
    KeyRegistry(#[from] KeyRegistryError),
    #[error(transparent)]
    Attendance(#[from] AttendanceError),
    #[error(transparent)]
    Pos(#[from] PosStateError),
    #[error(transparent)]
    BlockStatus(#[from] BlockStatusError),
    #[error(transparent)]
    Settlement(#[from] SettlementError),
    #[error(transparent)]
    EpochState(#[from] EpochStateError),
}

/// Retains the staged closure of the final typed state roots.
pub(crate) fn compact_final_state_nodes(
    staged: BTreeMap<Hash384, Vec<u8>>,
    roots: FinalStateNodeRoots<'_>,
) -> Result<Vec<(Hash384, Vec<u8>)>, StagedNodeCompactionError> {
    let mut compactor = StagedNodeCompactor::new(staged);
    roots.utxos.collect_closure_nodes(&mut compactor)?;
    roots.key_registry.collect_closure_nodes(&mut compactor)?;
    roots.attendance.collect_closure_nodes(&mut compactor)?;
    roots.stakes.collect_closure_nodes(&mut compactor)?;
    roots.block_status.collect_closure_nodes(&mut compactor)?;
    roots.settlement.collect_closure_nodes(&mut compactor)?;
    roots
        .epoch_state
        .collect_closure_nodes(roots.rules, &mut compactor)?;
    Ok(compactor.finish())
}

/// Shared collector for content-addressed state staged during one cut.
pub(crate) struct StagedNodeCompactor {
    staged: BTreeMap<Hash384, Vec<u8>>,
    reachable: BTreeSet<Hash384>,
}

/// Retains the authenticated state closure needed by a consumer.
pub(crate) trait StateNodeClosureSink {
    /// Retains a map whose leaves the caller reads, so one of a size that fits in memory.
    fn retain_state_map(&mut self, map: &StateMap) -> Result<Vec<(Key, MapValue)>, MapError>;

    /// Retains a map of any size; nothing of it comes back.
    fn retain_state_map_nodes(&mut self, map: &StateMap) -> Result<(), MapError> {
        self.retain_state_map(map).map(|_| ())
    }

    fn retain_ordered_index(&mut self, index: &OrderedIndex) -> Result<(), OrderedIndexError>;
}

impl StagedNodeCompactor {
    pub(crate) fn new(staged: BTreeMap<Hash384, Vec<u8>>) -> Self {
        Self {
            staged,
            reachable: BTreeSet::new(),
        }
    }

    fn finish(mut self) -> Vec<(Hash384, Vec<u8>)> {
        self.staged.retain(|id, _| self.reachable.contains(id));
        self.staged.into_iter().collect()
    }
}

impl StateNodeClosureSink for StagedNodeCompactor {
    fn retain_state_map(&mut self, map: &StateMap) -> Result<Vec<(Key, MapValue)>, MapError> {
        let closure = map.staged_node_closure(&self.staged)?;
        self.reachable.extend(closure.nodes);
        Ok(closure.leaves)
    }

    fn retain_ordered_index(&mut self, index: &OrderedIndex) -> Result<(), OrderedIndexError> {
        self.reachable
            .extend(index.staged_node_closure(&self.staged)?);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
