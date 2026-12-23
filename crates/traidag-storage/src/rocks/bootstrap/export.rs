use super::bootstrap_recovery::anchor_heights_below;
use super::bootstrap_stake_sources::{
    StakeReadState, StakeSourceError, read_exit_checkpoint, read_stake_source, stake_read_states,
};
use super::{
    BootstrapContinuationModelError, BootstrapRetainedWork, ExportedSnapshotArtifact,
    FinalizedStateLocator, FinalizedStateStoreError, FinalizedStateView, HistoryError,
    StateHistoryError, StateNodeReader, TraiDagStore,
};
use crate::{AvailableWorkRecord, RetainedWork};
use crate::{BootstrapMetadataAdmissionError, BootstrapMetadataReservation};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
};
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    AnchorClosureSource, AvailabilityQueueEntry, BootstrapContinuation, BootstrapContinuationError,
    BootstrapContinuationLimits, BootstrapContinuationRecord, BootstrapContinuationRecordKind,
    EpochSnapshotOrigin, EpochState, EpochStateError, GenesisDescriptor, RuleSchedule,
    SnapshotFrameVisitError, SnapshotNamespace, SnapshotStateNodeCollectionError,
    SnapshotStateNodeError, SnapshotStateNodeLimits, ValidatedSnapshotPayload,
    ordered_index::{OrderedIndexError, OrderedIndexNodeReader},
    patricia::{MapError, NodeReader},
    tsp2::chain::tsp2_anchor_floor,
    validate_anchor_stake_nodes, visit_segment_frames,
};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum BootstrapContinuationExportError {
    #[error("snapshot scratch I/O: {0}")]
    Scratch(#[from] std::io::Error),
    #[error("bootstrap metadata admission: {0}")]
    MetadataAdmission(#[from] BootstrapMetadataAdmissionError),
    #[error("bootstrap continuation has no retained certified cut at height {height}")]
    CutMissing { height: u64 },
    #[error("bootstrap continuation has no registration record for live block {block_id}")]
    RegistrationMissing { block_id: Hash384 },
    #[error("bootstrap continuation registration does not contain live block {block_id}")]
    RegistrationMismatch { block_id: Hash384 },
    #[error("bootstrap continuation has no retained work for live block {block_id}")]
    RetainedWorkMissing { block_id: Hash384 },
    #[error("bootstrap continuation has no available work for live block {block_id}")]
    AvailableWorkMissing { block_id: Hash384 },
    #[error("availability history of live block {block_id} does not rebuild its work: {source}")]
    AvailableWorkHistory {
        block_id: Hash384,
        source: Box<crate::AvailableWorkRecordError>,
    },
    #[error("bootstrap continuation has conflicting bytes for one {kind:?} record")]
    RecordConflict {
        kind: BootstrapContinuationRecordKind,
    },
    #[error("snapshot artifact state-node count exceeds the local limit")]
    SnapshotNodeIndexLimit,
    #[error("the cut at height {height} does not hold the source state its stake pool records")]
    StakeSourceMismatch { height: u64 },
    #[error("a stake payout reading height {height} needs a committee the snapshot does not hold")]
    StakeSourceCommittee { height: u64 },
    #[error(transparent)]
    StakeSource(#[from] StakeSourceError),
    #[error(transparent)]
    SnapshotFrame(#[from] tenrai_traidag::SnapshotFrameError),
    #[error(transparent)]
    SnapshotNode(#[from] SnapshotStateNodeError),
    #[error(transparent)]
    State(#[from] FinalizedStateStoreError),
    #[error(transparent)]
    History(#[from] HistoryError),
    #[error(transparent)]
    StateHistory(#[from] StateHistoryError),
    #[error(transparent)]
    Epoch(#[from] EpochStateError),
    #[error(transparent)]
    StateNodes(#[from] SnapshotStateNodeCollectionError),
    #[error(transparent)]
    Continuation(#[from] BootstrapContinuationError),
    #[error(transparent)]
    Model(#[from] BootstrapContinuationModelError),
    #[error(transparent)]
    Registration(#[from] crate::CutRegistrationRecordError),
    #[error(transparent)]
    RetainedWork(#[from] crate::RetainedWorkError),
}

/// Keeps export memory charged while the generated continuation remains alive.
#[derive(Debug)]
pub struct AdmittedBootstrapContinuation {
    inner: BootstrapContinuation,
    _admission: BootstrapMetadataReservation,
}

impl std::ops::Deref for AdmittedBootstrapContinuation {
    type Target = BootstrapContinuation;
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl TraiDagStore {
    /// Exports the exact continuation needed beside a sealed snapshot artifact.
    pub fn export_bootstrap_continuation_for_artifact(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        artifact: &ExportedSnapshotArtifact,
        state_node_limits: SnapshotStateNodeLimits,
        limits: BootstrapContinuationLimits,
    ) -> Result<AdmittedBootstrapContinuation, BootstrapContinuationExportError> {
        let snapshot_node_ids = snapshot_node_ids_from_artifact(artifact, state_node_limits)?;
        self.export_bootstrap_continuation_with_snapshot_nodes(
            genesis,
            rules,
            artifact.locator(),
            &snapshot_node_ids,
            state_node_limits,
            limits,
            None,
        )
    }

    /// Exports a continuation for a verified in-memory snapshot payload.
    pub fn export_bootstrap_continuation_for_payload(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        locator: FinalizedStateLocator,
        payload: &ValidatedSnapshotPayload,
        state_node_limits: SnapshotStateNodeLimits,
        limits: BootstrapContinuationLimits,
    ) -> Result<AdmittedBootstrapContinuation, BootstrapContinuationExportError> {
        self.export_bootstrap_continuation_with_snapshot_nodes(
            genesis,
            rules,
            locator,
            payload.state_nodes(),
            state_node_limits,
            limits,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn export_bootstrap_continuation_with_snapshot_nodes<M>(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        locator: FinalizedStateLocator,
        snapshot_nodes: &M,
        state_node_limits: SnapshotStateNodeLimits,
        limits: BootstrapContinuationLimits,
        scratch: Option<(&std::path::Path, &std::sync::atomic::AtomicBool)>,
    ) -> Result<AdmittedBootstrapContinuation, BootstrapContinuationExportError>
    where
        M: SnapshotNodeMembership + ?Sized,
    {
        let finalized = self.finalized_state_at(genesis, rules, locator)?;
        let state = finalized.state();
        let mut records = ContinuationRecords::new(limits, state_node_limits)?;
        if let Some((dir, _)) = scratch {
            records.directory = Some(dir.to_owned());
        }
        include_anchor(
            self,
            genesis,
            rules,
            state,
            state.height(),
            snapshot_nodes,
            &mut records,
        )?;
        // Export the cuts whose committed roots authenticate the anchor changes.
        for height in self.anchor_change_floor_of(genesis, rules, locator)?..state.height() {
            if scratch.is_some_and(|(_, stop)| stop.load(std::sync::atomic::Ordering::Acquire)) {
                return Err(std::io::Error::from(std::io::ErrorKind::Interrupted).into());
            }
            include_cut(self, genesis, rules, height, &mut records)?;
        }

        let snapshots = EpochState::from_root(state.epoch_state_root())
            .snapshots_for_finalized_height(rules, &finalized.state_nodes(), state.height())?;
        let committees = snapshots
            .iter()
            .map(|snapshot| snapshot.committee_members_root())
            .collect::<BTreeSet<_>>();
        for snapshot in snapshots {
            if let EpochSnapshotOrigin::Finalized { height, .. } = snapshot.origin() {
                include_cut(self, genesis, rules, height, &mut records)?;
            }
        }
        for height in anchor_heights_below(rules, state.height()) {
            include_anchor(
                self,
                genesis,
                rules,
                state,
                height,
                snapshot_nodes,
                &mut records,
            )?;
        }

        for entry in finalized.registration_queue()?.entries() {
            let registered = entry.registered();
            include_anchor(
                self,
                genesis,
                rules,
                state,
                registered.anchor_height(),
                snapshot_nodes,
                &mut records,
            )?;
            include_live_registration(self, genesis, rules, *entry, &mut records)?;
        }
        for entry in finalized.availability_queue()?.entries() {
            let descriptor = entry.descriptor();
            include_anchor(
                self,
                genesis,
                rules,
                state,
                descriptor.anchor_height(),
                snapshot_nodes,
                &mut records,
            )?;
            let block_id = descriptor.block_id();
            let work = self.snapshot_available_work(rules, *entry)?;
            records.insert(
                BootstrapContinuationRecordKind::AvailableWork,
                block_id,
                work.encode(),
            )?;
        }

        let settlement = finalized.settlement_record()?;
        for read in stake_read_states(rules, state, settlement, &finalized.state_nodes())? {
            if scratch.is_some_and(|(_, stop)| stop.load(std::sync::atomic::Ordering::Acquire)) {
                return Err(std::io::Error::from(std::io::ErrorKind::Interrupted).into());
            }
            include_stake_read(
                self,
                genesis,
                rules,
                state,
                read,
                &committees,
                snapshot_nodes,
                &mut records,
            )?;
        }
        include_private_anchors(self, genesis, rules, &finalized, &mut records)?;

        records.finish()
    }
}

impl TraiDagStore {
    /// The work of an availability entry as the snapshot's cut held it: the live record while
    /// the entry still waits, otherwise the same record made again from the availability history,
    /// since a later cut that selects or retires the block deletes the live one.
    pub(in crate::rocks) fn snapshot_available_work(
        &self,
        rules: RuleSchedule,
        entry: AvailabilityQueueEntry,
    ) -> Result<AvailableWorkRecord, BootstrapContinuationExportError> {
        let block_id = entry.descriptor().block_id();
        if let Some(work) = self.available_work_record(rules, block_id)?
            && work.entry() == entry
        {
            return Ok(work);
        }
        let (header, body) = self
            .historical_available_work(rules, block_id)?
            .ok_or(BootstrapContinuationExportError::AvailableWorkMissing { block_id })?;
        AvailableWorkRecord::new(entry, header, body, rules).map_err(|source| {
            BootstrapContinuationExportError::AvailableWorkHistory {
                block_id,
                source: Box::new(source),
            }
        })
    }
}

/// Adds the cuts below the snapshot a later statement may anchor to, with the private values they
/// commit that the snapshot does not hold.
fn include_private_anchors(
    store: &TraiDagStore,
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    finalized: &FinalizedStateView<'_>,
    records: &mut ContinuationRecords,
) -> Result<(), BootstrapContinuationExportError> {
    let head = finalized.state().height();
    let Some(floor) = tsp2_anchor_floor(rules, head) else {
        return Ok(());
    };
    let held: BTreeSet<Hash384> = finalized
        .tsp2_values()?
        .iter()
        .flat_map(|values| values.values())
        .map(|(root, _)| root)
        .collect();
    // Genesis commits the disabled compute root even when private rules are active.
    // The trusted genesis descriptor has no certified private state to export.
    for height in floor.max(1)..head {
        let candidate = match store.tsp2_anchor_row(height)? {
            Some(candidate) => candidate,
            None => store
                .raw_certified_cut_at(genesis, rules, height)?
                .ok_or(BootstrapContinuationExportError::CutMissing { height })?
                .candidate(),
        };
        records.insert(
            BootstrapContinuationRecordKind::PrivateAnchor,
            candidate.id(),
            candidate.encode(),
        )?;
        for (root, bytes) in store
            .tsp2_committed_values(candidate.state().compute_root())?
            .values()
        {
            if !held.contains(&root) {
                records.insert(BootstrapContinuationRecordKind::PrivateValue, root, bytes)?;
            }
        }
    }
    Ok(())
}

/// Adds a state from before the snapshot that a stake payout reads: its cut, the nodes the payout
/// reads there that the snapshot lacks, and for an exit checkpoint its settlement record.
#[allow(clippy::too_many_arguments)]
fn include_stake_read<M>(
    store: &TraiDagStore,
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    snapshot_state: tenrai_traidag::StateCommitment,
    read: StakeReadState,
    committees: &BTreeSet<Hash384>,
    snapshot_nodes: &M,
    records: &mut ContinuationRecords,
) -> Result<(), BootstrapContinuationExportError>
where
    M: SnapshotNodeMembership + ?Sized,
{
    let height = read.height();
    include_cut(store, genesis, rules, height, records)?;
    let locator = locator_at(store, genesis, rules, height)?;
    let historical = store.finalized_stake_state_at(genesis, rules, locator)?;
    let state = historical.state();
    if let StakeReadState::Source { state_root, .. } = read
        && state.root() != state_root
    {
        return Err(BootstrapContinuationExportError::StakeSourceMismatch { height });
    }
    let settlement = match read {
        StakeReadState::ExitCheckpoint { .. } => Some(historical.settlement_record()?),
        StakeReadState::Source { .. } => None,
    };
    let reader = AnchorDeltaNodeReader::new(historical.state_nodes(), snapshot_nodes, records);
    let result = match (read, settlement) {
        (StakeReadState::ExitCheckpoint { interval, .. }, Some(record)) => {
            read_exit_checkpoint(rules, state, record, &reader, interval).map(|()| Vec::new())
        }
        _ => read_stake_source(rules, state, &reader),
    };
    if let Some(error) = reader.take_error() {
        return Err(error);
    }
    drop(reader);
    if result?.iter().any(|root| !committees.contains(root)) {
        return Err(BootstrapContinuationExportError::StakeSourceCommittee { height });
    }
    if let Some(record) = settlement
        && state.settlement_root() != snapshot_state.settlement_root()
    {
        records.insert(
            BootstrapContinuationRecordKind::SettlementState,
            state.settlement_root(),
            record.to_bytes().to_vec(),
        )?;
    }
    Ok(())
}

fn snapshot_node_ids_from_artifact(
    artifact: &ExportedSnapshotArtifact,
    limits: SnapshotStateNodeLimits,
) -> Result<BTreeSet<Hash384>, BootstrapContinuationExportError> {
    let mut ids = BTreeSet::new();
    let mut total_bytes = 0_usize;
    for segment in artifact.segments() {
        // Rebuild anchor outputs and keys from the deltas.
        let namespace = segment.namespace();
        if namespace != SnapshotNamespace::StateNodes {
            continue;
        }
        visit_segment_frames(namespace, segment.bytes(), |_, id, bytes| {
            if !ids.insert(id) {
                return Ok(());
            }
            if ids.len() > limits.max_nodes() {
                return Err(BootstrapContinuationExportError::SnapshotNodeIndexLimit);
            }
            total_bytes = total_bytes
                .checked_add(bytes.len())
                .ok_or(SnapshotStateNodeError::ByteOverflow)?;
            if total_bytes > limits.max_total_bytes() {
                return Err(SnapshotStateNodeError::ByteLimit.into());
            }
            Ok(())
        })
        .map_err(|error| match error {
            SnapshotFrameVisitError::Frame(error) => error.into(),
            SnapshotFrameVisitError::Visitor(error) => error,
        })?;
    }
    Ok(ids)
}

pub(super) trait SnapshotNodeMembership {
    fn contains_snapshot_node(&self, id: &Hash384) -> Result<bool, MapError>;
}

impl SnapshotNodeMembership for BTreeSet<Hash384> {
    fn contains_snapshot_node(&self, id: &Hash384) -> Result<bool, MapError> {
        Ok(self.contains(id))
    }
}

impl SnapshotNodeMembership for BTreeMap<Hash384, Vec<u8>> {
    fn contains_snapshot_node(&self, id: &Hash384) -> Result<bool, MapError> {
        Ok(self.contains_key(id))
    }
}

fn include_anchor<M>(
    store: &TraiDagStore,
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    snapshot_state: tenrai_traidag::StateCommitment,
    height: u64,
    snapshot_nodes: &M,
    records: &mut ContinuationRecords,
) -> Result<(), BootstrapContinuationExportError>
where
    M: SnapshotNodeMembership + ?Sized,
{
    if height == 0 && snapshot_state.height() != 0 {
        return Ok(());
    }
    include_cut(store, genesis, rules, height, records)?;
    // Export stake state for old work anchors. Anchor deltas restore their
    // outputs and registered keys.
    let anchor_state = if height == snapshot_state.height() {
        snapshot_state
    } else {
        store
            .raw_certified_cut_at(genesis, rules, height)?
            .ok_or(BootstrapContinuationExportError::CutMissing { height })?
            .candidate()
            .state()
    };
    let daa = store.load_daa_record(rules, anchor_state)?;
    records.insert(
        BootstrapContinuationRecordKind::DaaState,
        daa.commitment(),
        daa.as_bytes().to_vec(),
    )?;
    if anchor_state == snapshot_state {
        return Ok(());
    }

    let state_node_limits = records.state_node_limits;
    let reader = AnchorDeltaNodeReader::new(store.state_node_reader(), snapshot_nodes, records);
    let result = validate_anchor_stake_nodes(anchor_state, &reader, state_node_limits);
    if let Some(error) = reader.take_error() {
        return Err(error);
    }
    result?;
    Ok(())
}

fn include_cut(
    store: &TraiDagStore,
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    height: u64,
    records: &mut ContinuationRecords,
) -> Result<(), BootstrapContinuationExportError> {
    if height == 0 {
        return Ok(());
    }
    let record = store
        .raw_certified_cut_at(genesis, rules, height)?
        .ok_or(BootstrapContinuationExportError::CutMissing { height })?;
    records.insert(
        BootstrapContinuationRecordKind::CertifiedCut,
        record.cut_id(),
        record.encode(),
    )
}

struct AnchorDeltaNodeReader<'state, 'snapshot, 'records, M: ?Sized> {
    reader: StateNodeReader<'state>,
    snapshot_nodes: &'snapshot M,
    records: RefCell<&'records mut ContinuationRecords>,
    error: RefCell<Option<BootstrapContinuationExportError>>,
}

impl<'state, 'snapshot, 'records, M> AnchorDeltaNodeReader<'state, 'snapshot, 'records, M>
where
    M: SnapshotNodeMembership + ?Sized,
{
    fn new(
        reader: StateNodeReader<'state>,
        snapshot_nodes: &'snapshot M,
        records: &'records mut ContinuationRecords,
    ) -> Self {
        Self {
            reader,
            snapshot_nodes,
            records: RefCell::new(records),
            error: RefCell::new(None),
        }
    }

    fn record(&self, id: Hash384, node: &Option<Vec<u8>>) -> Result<(), MapError> {
        let Some(bytes) = node else {
            return Ok(());
        };
        if self.snapshot_nodes.contains_snapshot_node(&id)? {
            return Ok(());
        }
        let result = self.records.borrow_mut().insert_copy(
            BootstrapContinuationRecordKind::StateNode,
            id,
            bytes,
        );
        if let Err(error) = result {
            *self.error.borrow_mut() = Some(error);
            return Err(MapError::Reader(
                "bootstrap continuation state-node budget".to_owned(),
            ));
        }
        Ok(())
    }

    fn take_error(&self) -> Option<BootstrapContinuationExportError> {
        self.error.borrow_mut().take()
    }
}

impl<M: SnapshotNodeMembership + ?Sized> AnchorClosureSource
    for AnchorDeltaNodeReader<'_, '_, '_, M>
{
    fn closure_known(&self, id: Hash384) -> Result<bool, MapError> {
        if self.error.borrow().is_some() {
            return Err(MapError::Reader(
                "bootstrap continuation memory budget".to_owned(),
            ));
        }
        if self.records.borrow().walked.contains(&id) {
            return Ok(true);
        }
        self.snapshot_nodes.contains_snapshot_node(&id)
    }

    fn closure_walked(&self, id: Hash384) {
        if let Err(error) = self.records.borrow_mut().mark_walked(id) {
            *self.error.borrow_mut() = Some(error);
        }
    }
}

impl<M: SnapshotNodeMembership + ?Sized> NodeReader for AnchorDeltaNodeReader<'_, '_, '_, M> {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        let node = NodeReader::read_node(&self.reader, id)?;
        self.record(id, &node)?;
        Ok(node)
    }
}

impl<M: SnapshotNodeMembership + ?Sized> OrderedIndexNodeReader
    for AnchorDeltaNodeReader<'_, '_, '_, M>
{
    fn read_ordered_index_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, OrderedIndexError> {
        let node = OrderedIndexNodeReader::read_ordered_index_node(&self.reader, id)?;
        self.record(id, &node)
            .map_err(|error| OrderedIndexError::Reader(error.to_string()))?;
        Ok(node)
    }
}

fn include_live_registration(
    store: &TraiDagStore,
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    entry: tenrai_traidag::QueueEntry,
    records: &mut ContinuationRecords,
) -> Result<(), BootstrapContinuationExportError> {
    let registered = entry.registered();
    let block_id = registered.block_id();
    let registration_height = entry.registration_height();
    include_cut(store, genesis, rules, registration_height, records)?;
    let cut = store
        .raw_certified_cut_at(genesis, rules, registration_height)?
        .ok_or(BootstrapContinuationExportError::CutMissing {
            height: registration_height,
        })?;
    let raw = store
        .raw_registration_record(cut.cut_id())?
        .ok_or(BootstrapContinuationExportError::RegistrationMissing { block_id })?;
    let limits = rules
        .at(registration_height)
        .admission()
        .registration_limits();
    let registration = crate::CutRegistrationRecord::decode(&raw, limits, limits.blocks)?;
    if registration.finalized_height() != registration_height
        || registration.finalized_cut_id() != cut.cut_id()
        || !registration.entries().contains(&entry)
    {
        return Err(BootstrapContinuationExportError::RegistrationMismatch { block_id });
    }
    records.insert(
        BootstrapContinuationRecordKind::Registration,
        cut.cut_id(),
        registration.encode(),
    )?;

    let (header, body, retained_height) = store
        .retained_work(rules, block_id)?
        .ok_or(BootstrapContinuationExportError::RetainedWorkMissing { block_id })?;
    if retained_height != registration_height {
        return Err(BootstrapContinuationExportError::RetainedWorkMissing { block_id });
    }
    let retained = RetainedWork::new(&header, &body, retained_height, rules)?;
    let work = BootstrapRetainedWork::from_retained_work(&retained, rules)?;
    records.insert(
        BootstrapContinuationRecordKind::RetainedWork,
        block_id,
        work.encode(),
    )
}

fn locator_at(
    store: &TraiDagStore,
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    height: u64,
) -> Result<FinalizedStateLocator, BootstrapContinuationExportError> {
    if height == 0 {
        let head = genesis.finalized_head();
        return Ok(FinalizedStateLocator::new(
            0,
            head.cut_id(),
            head.state_root(),
        ));
    }
    store
        .finalized_locator_at(genesis, rules, height)?
        .ok_or(BootstrapContinuationExportError::CutMissing { height })
}

struct ContinuationRecords {
    limits: BootstrapContinuationLimits,
    state_node_limits: SnapshotStateNodeLimits,
    records: BTreeMap<(BootstrapContinuationRecordKind, Hash384), BootstrapContinuationRecord>,
    directory: Option<std::path::PathBuf>,
    scratch: Option<std::sync::Arc<crate::bootstrap_package::spool::Scratch>>,
    spilled: u64,
    cut_payload: u64,
    encoded_bytes: u64,
    state_node_count: usize,
    state_node_bytes: usize,
    /// Nodes an anchor's walk went through: the next anchor need not enter them again.
    walked: BTreeSet<Hash384>,
    admission: BootstrapMetadataReservation,
}

impl ContinuationRecords {
    fn new(
        limits: BootstrapContinuationLimits,
        state_node_limits: SnapshotStateNodeLimits,
    ) -> Result<Self, BootstrapContinuationExportError> {
        Ok(Self {
            limits,
            state_node_limits,
            records: BTreeMap::new(),
            directory: None,
            scratch: None,
            spilled: 0,
            cut_payload: 0,
            encoded_bytes: BootstrapContinuation::initial_encoded_bytes(),
            state_node_count: 0,
            state_node_bytes: 0,
            walked: BTreeSet::new(),
            admission: BootstrapMetadataReservation::try_reserve(32 * 1024 * 1024)?,
        })
    }

    fn insert(
        &mut self,
        kind: BootstrapContinuationRecordKind,
        key: Hash384,
        value: Vec<u8>,
    ) -> Result<(), BootstrapContinuationExportError> {
        if let Some(existing) = self.records.get(&(kind, key)) {
            return (existing.value()?.as_ref() == value)
                .then_some(())
                .ok_or(BootstrapContinuationExportError::RecordConflict { kind });
        }
        self.admit_new_record(kind, value.len())?;
        let mut record = BootstrapContinuationRecord::new(kind, key.as_bytes().to_vec(), value);
        if kind == BootstrapContinuationRecordKind::CertifiedCut
            && self.encoded_bytes > crate::ContinuationBlob::MEMORY_LIMIT
            && let Some(dir) = &self.directory
        {
            if self.scratch.is_none() {
                self.scratch = Some(std::sync::Arc::new(
                    crate::bootstrap_package::spool::Scratch::new(dir)?,
                ));
            }
            let scratch = self.scratch.as_ref().unwrap();
            let offset = scratch.append(&record.value()?)?;
            self.spilled += record.value_len() as u64;
            record = record.store_cut(scratch.clone(), offset)?;
        }
        self.records.insert((kind, key), record);
        Ok(())
    }

    fn insert_copy(
        &mut self,
        kind: BootstrapContinuationRecordKind,
        key: Hash384,
        value: &[u8],
    ) -> Result<(), BootstrapContinuationExportError> {
        if let Some(existing) = self.records.get(&(kind, key)) {
            return (existing.value()?.as_ref() == value)
                .then_some(())
                .ok_or(BootstrapContinuationExportError::RecordConflict { kind });
        }
        self.admit_new_record(kind, value.len())?;
        self.records.insert(
            (kind, key),
            BootstrapContinuationRecord::new(kind, key.as_bytes().to_vec(), value.to_vec()),
        );
        Ok(())
    }

    fn admit_new_record(
        &mut self,
        kind: BootstrapContinuationRecordKind,
        value_len: usize,
    ) -> Result<(), BootstrapContinuationExportError> {
        let record_count = u32::try_from(self.records.len())
            .map_err(|_| BootstrapContinuationError::RecordLimit)?;
        let next_encoded = self.limits.admit_append(
            record_count,
            self.encoded_bytes,
            std::mem::size_of::<Hash384>(),
            value_len,
        )?;
        let cut_payload = if kind == BootstrapContinuationRecordKind::CertifiedCut {
            self.cut_payload + value_len as u64
        } else {
            self.cut_payload
        };
        if next_encoded - cut_payload > crate::ContinuationBlob::METADATA_LIMIT {
            return Err(BootstrapContinuationError::ByteLimit.into());
        }
        self.ensure_memory(next_encoded, self.records.len() + 1, self.walked.len())?;
        if kind == BootstrapContinuationRecordKind::StateNode {
            if self.state_node_count == self.state_node_limits.max_nodes() {
                return Err(SnapshotStateNodeError::NodeLimit.into());
            }
            let next_node_bytes = self
                .state_node_bytes
                .checked_add(value_len)
                .ok_or(SnapshotStateNodeError::ByteOverflow)?;
            if next_node_bytes > self.state_node_limits.max_total_bytes() {
                return Err(SnapshotStateNodeError::ByteLimit.into());
            }
            self.state_node_count += 1;
            self.state_node_bytes = next_node_bytes;
        }
        self.cut_payload = cut_payload;
        self.encoded_bytes = next_encoded;
        Ok(())
    }

    fn ensure_memory(
        &mut self,
        bytes: u64,
        records: usize,
        walked: usize,
    ) -> Result<(), BootstrapContinuationExportError> {
        let needed = continuation_memory(bytes - self.spilled, records, walked)?;
        if needed > self.admission.bytes() {
            let next = needed
                .div_ceil(4 * 1024 * 1024)
                .checked_mul(4 * 1024 * 1024)
                .ok_or(BootstrapMetadataAdmissionError::Overflow)?;
            self.admission.resize(next)?;
        }
        Ok(())
    }
    fn mark_walked(&mut self, id: Hash384) -> Result<(), BootstrapContinuationExportError> {
        if self.walked.contains(&id) {
            return Ok(());
        }
        self.ensure_memory(
            self.encoded_bytes,
            self.records.len(),
            self.walked.len() + 1,
        )?;
        self.walked.insert(id);
        Ok(())
    }

    fn finish(self) -> Result<AdmittedBootstrapContinuation, BootstrapContinuationExportError> {
        let records = self.records.into_values().collect();
        Ok(AdmittedBootstrapContinuation {
            inner: BootstrapContinuation::new(records, self.limits)?,
            _admission: self.admission,
        })
    }
}

fn continuation_memory(
    bytes: u64,
    records: usize,
    walked: usize,
) -> Result<u64, BootstrapMetadataAdmissionError> {
    bytes
        .checked_mul(2)
        .and_then(|bytes| bytes.checked_add((records as u64).checked_mul(512)?))
        .and_then(|bytes| bytes.checked_add((walked as u64).checked_mul(128)?))
        .and_then(|bytes| bytes.checked_add(32 * 1024 * 1024))
        .ok_or(BootstrapMetadataAdmissionError::Overflow)
}

#[cfg(test)]
#[path = "../tests/snapshots/bootstrap_export.rs"]
mod tests;
