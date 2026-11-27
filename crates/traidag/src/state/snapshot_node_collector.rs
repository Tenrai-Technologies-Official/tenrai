use super::StateNodeClosureSink;
use crate::tsp2::chain::Tsp2CommittedValues;
use crate::{
    AttendanceError, AttendanceState, BlockStatusError, EpochState, EpochStateError,
    KeyRegistryError, PosState, PosStateError, RuleSchedule, SettlementError, SettlementLimits,
    SettlementLimitsError, SettlementState, SettlementStateRecord, SnapshotNamespace,
    SnapshotStateNodeError, SnapshotStateNodeLimits, StateCommitment, UtxoMapError,
    ordered_index::{
        OrderedIndex, OrderedIndexError, OrderedIndexNodeReader, OrderedIndexValidationLimits,
        OrderedIndexWalkError,
    },
    patricia::{
        MapError, MapValue, NodeReader, StateMap, WalkError, WalkLimits,
        maps::{BLOCK_STATUS_MAP, KEY_REGISTRY_MAP, UTXO_MAP},
    },
};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    convert::Infallible,
};
use tenrai_primitives::Hash384;
use thiserror::Error;

/// Failures while collecting the exact authenticated node closure for a snapshot.
#[derive(Debug, Error)]
pub enum SnapshotStateNodeCollectionError {
    #[error("snapshot settlement record does not match the committed state root")]
    SettlementRoot,
    #[error(transparent)]
    Nodes(#[from] SnapshotStateNodeError),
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
    SettlementLimits(#[from] SettlementLimitsError),
    #[error(transparent)]
    Settlement(#[from] SettlementError),
    #[error(transparent)]
    Epoch(#[from] EpochStateError),
    #[error(transparent)]
    Private(#[from] MapError),
}

/// Receives the snapshot's reachable nodes during traversal.
/// A disk-backed output keeps only the current tree paths in the collector's memory.
pub trait SnapshotNodeOutput {
    /// Whether this node was written, or is below a node an unfinished walk has written.
    fn holds_node(&self, id: Hash384) -> Result<bool, MapError>;

    fn write_node(&mut self, id: Hash384, bytes: &[u8]) -> Result<(), MapError>;
}

impl SnapshotNodeOutput for BTreeMap<Hash384, Vec<u8>> {
    fn holds_node(&self, id: Hash384) -> Result<bool, MapError> {
        Ok(self.contains_key(&id))
    }

    fn write_node(&mut self, id: Hash384, bytes: &[u8]) -> Result<(), MapError> {
        self.insert(id, bytes.to_vec());
        Ok(())
    }
}

/// A node source beside a snapshot: it names the nodes a walk of an anchor state need not enter,
/// those of the snapshot's closure and those an earlier anchor's walk went through.
pub trait AnchorClosureSource: NodeReader + OrderedIndexNodeReader {
    fn closure_known(&self, id: Hash384) -> Result<bool, MapError>;

    fn closure_walked(&self, id: Hash384);
}

/// The map a namespace carries in the order of its walk, at the root this state holds it at;
/// `None` for every other namespace, and for the private maps where no private rules run.
pub fn snapshot_walked_map(
    namespace: SnapshotNamespace,
    state: StateCommitment,
    private: Option<&Tsp2CommittedValues>,
) -> Option<StateMap> {
    let [nullifiers, recipients] = match private {
        Some(private) => private.map_roots().map(Some),
        None => [None, None],
    };
    match namespace {
        SnapshotNamespace::Utxo => Some(StateMap::from_root(UTXO_MAP, state.utxo().root())),
        SnapshotNamespace::BlockStatus => Some(StateMap::from_root(
            BLOCK_STATUS_MAP,
            state.block_status_root(),
        )),
        SnapshotNamespace::KeyRegistry => Some(StateMap::from_root(
            KEY_REGISTRY_MAP,
            state.key_registry_root(),
        )),
        SnapshotNamespace::PrivateNullifiers => {
            nullifiers.map(|(config, root)| StateMap::from_root(config, root))
        }
        SnapshotNamespace::PrivateRecipients => {
            recipients.map(|(config, root)| StateMap::from_root(config, root))
        }
        _ => None,
    }
}

/// Collect snapshot nodes outside the walked maps. The settlement record anchors
/// nested maps absent from `StateCommitment`.
pub fn collect_finalized_snapshot_nodes<R>(
    rules: RuleSchedule,
    state: StateCommitment,
    settlement_record: SettlementStateRecord,
    reader: &R,
    limits: SnapshotStateNodeLimits,
) -> Result<BTreeMap<Hash384, Vec<u8>>, SnapshotStateNodeCollectionError>
where
    R: NodeReader + OrderedIndexNodeReader,
{
    let mut nodes = BTreeMap::new();
    write_finalized_snapshot_nodes(rules, state, settlement_record, reader, limits, &mut nodes)?;
    Ok(crate::SnapshotStateNodes::new(nodes, limits)?.into_nodes())
}

/// Writes the nodes of one finalized state that do not travel as walked maps to `output`, each
/// node once.
pub fn write_finalized_snapshot_nodes<R, O>(
    rules: RuleSchedule,
    state: StateCommitment,
    settlement_record: SettlementStateRecord,
    reader: &R,
    limits: SnapshotStateNodeLimits,
    output: &mut O,
) -> Result<(), SnapshotStateNodeCollectionError>
where
    R: NodeReader + OrderedIndexNodeReader,
    O: SnapshotNodeOutput,
{
    let settlement = SettlementState::from_record(
        SettlementLimits::from_profile(rules.at(state.height()))?,
        settlement_record,
    )?;
    if settlement.root() != state.settlement_root() {
        return Err(SnapshotStateNodeCollectionError::SettlementRoot);
    }

    let attendance = AttendanceState::from_root(state.attendance_root());
    let stakes = PosState::from_roots(
        state.validator_registry_root(),
        state.stake_state_root(),
        state.pending_exit_root(),
    )?;
    let epoch_state = EpochState::from_root(state.epoch_state_root());
    let mut collector = SnapshotNodeCollector::new(reader, limits, output);

    attendance.collect_closure_nodes(&mut collector)?;
    stakes.collect_closure_nodes(&mut collector)?;
    settlement.collect_closure_nodes(&mut collector)?;
    epoch_state.collect_closure_nodes(rules, &mut collector)?;
    Ok(())
}

/// Validates the stake maps work is authorized against at one anchor. What `reader` knows whole
/// is not entered, so the work follows what differs from the snapshot, not its size. The outputs
/// and keys of an anchor are rebuilt from the anchor changes instead, see
/// [`crate::anchor_changes`].
pub fn validate_anchor_stake_nodes<R>(
    state: StateCommitment,
    reader: &R,
    limits: SnapshotStateNodeLimits,
) -> Result<(), SnapshotStateNodeCollectionError>
where
    R: AnchorClosureSource,
{
    let stakes = PosState::from_roots(
        state.validator_registry_root(),
        state.stake_state_root(),
        state.pending_exit_root(),
    )?;
    let mut validator = SnapshotNodeValidator::new(reader, limits);
    stakes.collect_closure_nodes(&mut validator)?;
    Ok(())
}

struct SnapshotNodeCollector<'a, R, O> {
    reader: &'a R,
    limits: SnapshotStateNodeLimits,
    output: &'a mut O,
    node_count: usize,
    total_bytes: usize,
}

impl<'a, R, O: SnapshotNodeOutput> SnapshotNodeCollector<'a, R, O> {
    fn new(reader: &'a R, limits: SnapshotStateNodeLimits, output: &'a mut O) -> Self {
        Self {
            reader,
            limits,
            output,
            node_count: 0,
            total_bytes: 0,
        }
    }

    /// Writes a node the output does not hold yet.
    fn write_new_node(&mut self, id: Hash384, bytes: &[u8]) -> Result<(), MapError> {
        if bytes.is_empty() {
            return Err(MapError::MalformedNode);
        }
        if self.node_count == self.limits.max_nodes() {
            return Err(MapError::ValidationLimit);
        }
        self.total_bytes = self
            .total_bytes
            .checked_add(bytes.len())
            .ok_or(MapError::NodeTooLarge)?;
        if self.total_bytes > self.limits.max_total_bytes() {
            return Err(MapError::NodeTooLarge);
        }
        self.output.write_node(id, bytes)?;
        self.node_count += 1;
        Ok(())
    }

    fn insert_index_node(&mut self, id: Hash384, bytes: &[u8]) -> Result<(), OrderedIndexError> {
        let written = match self.output.holds_node(id) {
            Ok(true) => Ok(()),
            Ok(false) => self.write_new_node(id, bytes),
            Err(error) => Err(error),
        };
        written.map_err(|error| match error {
            MapError::ValidationLimit => OrderedIndexError::ValidationLimit,
            MapError::NodeTooLarge => OrderedIndexError::NodeTooLarge,
            other => OrderedIndexError::Reader(other.to_string()),
        })
    }

    fn map_limits(&self) -> WalkLimits {
        WalkLimits::new(self.limits.max_nodes(), self.limits.max_nodes())
    }

    fn index_limits(&self) -> OrderedIndexValidationLimits {
        OrderedIndexValidationLimits {
            max_nodes: self
                .limits
                .max_nodes()
                .min(crate::ordered_index::ORDERED_INDEX_MAX_VALIDATION_NODES),
        }
    }
}

impl<R, O> StateNodeClosureSink for SnapshotNodeCollector<'_, R, O>
where
    R: NodeReader + OrderedIndexNodeReader,
    O: SnapshotNodeOutput,
{
    fn retain_state_map(&mut self, map: &StateMap) -> Result<Vec<([u8; 48], MapValue)>, MapError> {
        self.retain_state_map_nodes(map)?;
        map_leaves(map, self.reader, self.map_limits())
    }

    fn retain_state_map_nodes(&mut self, map: &StateMap) -> Result<(), MapError> {
        let reader = self.reader;
        let limits = self.map_limits();
        let collector = RefCell::new(self);
        map.visit_unknown_nodes(
            reader,
            limits,
            |id| collector.borrow().output.holds_node(id),
            |id, bytes| collector.borrow_mut().write_new_node(id, &bytes),
        )
        .map_err(|error| match error {
            WalkError::Map(error) | WalkError::Visitor(error) => error,
        })?;
        Ok(())
    }

    fn retain_ordered_index(&mut self, index: &OrderedIndex) -> Result<(), OrderedIndexError> {
        let reader = self.reader;
        let limits = self.index_limits();
        index
            .visit_reachable_nodes(reader, limits, |id, bytes| {
                self.insert_index_node(id, &bytes)
            })
            .map_err(|error| match error {
                OrderedIndexWalkError::Index(error) | OrderedIndexWalkError::Visitor(error) => {
                    error
                }
            })
    }
}

fn map_leaves<R: NodeReader>(
    map: &StateMap,
    reader: &R,
    limits: WalkLimits,
) -> Result<Vec<([u8; 48], MapValue)>, MapError> {
    let mut leaves = Vec::new();
    match map.visit_leaves(reader, limits, |key, value| {
        leaves.push((key, value.clone()));
        Ok::<(), Infallible>(())
    }) {
        Ok(_) => Ok(leaves),
        Err(WalkError::Map(error)) => Err(error),
        Err(WalkError::Visitor(never)) => match never {},
    }
}

/// Walks an anchor's closure beside a snapshot, keeping only the ids it walked itself.
struct SnapshotNodeValidator<'a, R> {
    reader: &'a R,
    limits: SnapshotStateNodeLimits,
    nodes: BTreeSet<Hash384>,
    total_bytes: usize,
}

impl<'a, R> SnapshotNodeValidator<'a, R> {
    fn new(reader: &'a R, limits: SnapshotStateNodeLimits) -> Self {
        Self {
            reader,
            limits,
            nodes: BTreeSet::new(),
            total_bytes: 0,
        }
    }

    fn retain_node(&mut self, id: Hash384, bytes: &[u8]) -> Result<(), MapError> {
        if bytes.is_empty() {
            return Err(MapError::MalformedNode);
        }
        if !self.nodes.insert(id) {
            return Ok(());
        }
        if self.nodes.len() > self.limits.max_nodes() {
            return Err(MapError::ValidationLimit);
        }
        self.total_bytes = self
            .total_bytes
            .checked_add(bytes.len())
            .ok_or(MapError::NodeTooLarge)?;
        if self.total_bytes > self.limits.max_total_bytes() {
            return Err(MapError::NodeTooLarge);
        }
        Ok(())
    }

    fn map_limits(&self) -> WalkLimits {
        WalkLimits::new(self.limits.max_nodes(), self.limits.max_nodes())
    }

    fn index_limits(&self) -> OrderedIndexValidationLimits {
        OrderedIndexValidationLimits {
            max_nodes: self
                .limits
                .max_nodes()
                .min(crate::ordered_index::ORDERED_INDEX_MAX_VALIDATION_NODES),
        }
    }
}

impl<R> StateNodeClosureSink for SnapshotNodeValidator<'_, R>
where
    R: AnchorClosureSource,
{
    fn retain_state_map(&mut self, map: &StateMap) -> Result<Vec<([u8; 48], MapValue)>, MapError> {
        let reader = self.reader;
        let limits = self.map_limits();
        map.visit_reachable_nodes(reader, limits, |id, bytes| self.retain_node(id, &bytes))
            .map_err(|error| match error {
                WalkError::Map(error) | WalkError::Visitor(error) => error,
            })?;
        map_leaves(map, reader, limits)
    }

    fn retain_state_map_nodes(&mut self, map: &StateMap) -> Result<(), MapError> {
        let reader = self.reader;
        let limits = self.map_limits();
        let validator = RefCell::new(self);
        map.visit_unknown_nodes(
            reader,
            limits,
            |id| reader.closure_known(id),
            |id, bytes| {
                reader.closure_walked(id);
                validator.borrow_mut().retain_node(id, &bytes)
            },
        )
        .map_err(|error| match error {
            WalkError::Map(error) | WalkError::Visitor(error) => error,
        })?;
        Ok(())
    }

    fn retain_ordered_index(&mut self, index: &OrderedIndex) -> Result<(), OrderedIndexError> {
        let reader = self.reader;
        let limits = self.index_limits();
        index
            .visit_reachable_nodes(reader, limits, |id, bytes| {
                self.retain_node(id, &bytes).map_err(|error| match error {
                    MapError::ValidationLimit => OrderedIndexError::ValidationLimit,
                    MapError::NodeTooLarge => OrderedIndexError::NodeTooLarge,
                    other => OrderedIndexError::Reader(other.to_string()),
                })
            })
            .map_err(|error| match error {
                OrderedIndexWalkError::Index(error) | OrderedIndexWalkError::Visitor(error) => {
                    error
                }
            })
    }
}
