use super::super::{
    FinalizedStateStoreError, META_CHAIN_ID, META_GENESIS_HASH, META_PARAMS_HASH, META_SCHEMA,
    StoreError, TraiDagStore, archive_checkpoint::ARCHIVE_VERIFICATION_CHECKPOINT_KEY, schema,
};
use super::{FINALIZED_HEAD_KEY, GENESIS_HEAD_KEY, GenesisBootstrapError};
use crate::{ArchiveVerificationCheckpoint, ArchiveVerificationCheckpointError};
use rocksdb::WriteBatch;
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    path::Path,
};
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    AttendanceError, AttendanceState, AvailabilityQueue, BlockStatus, BlockStatusError,
    DaaControllerStateRecord, EmissionAccountingRecord, EmissionAccountingRecordError,
    EmissionStateRecord, EmissionStateRecordError, EpochSnapshot, EpochSnapshotError, EpochState,
    EpochStateError, GenesisDescriptor, GenesisStateBundle, GenesisStateBundleError, KeyRegistry,
    KeyRegistryError, PosState, PosStateError, ProposerPriorityError, ProposerPriorityState,
    RegistrationQueue, RuleSchedule, SettlementError, SettlementLimits, SettlementState,
    SettlementStateRecord, SettlementStateRecordError, StateCommitment, UtxoMap, UtxoMapError,
    disabled_compute_root,
    ordered_index::{OrderedIndexError, OrderedIndexNodeReader},
    patricia::{MAX_VALUE_BYTES, MapError, NodeReader, ValidationLimits},
};
use thiserror::Error;

/// The largest encoded compact-map node accepted during height-zero installation.
pub const MAX_GENESIS_STATE_NODE_BYTES: usize = MAX_VALUE_BYTES as usize + 69;
pub const MAX_GENESIS_STATE_NODES: usize = 524_288;
pub const MAX_GENESIS_STATE_BYTES: usize = 256 * 1024 * 1024;

/// Bounded authenticated-map nodes required by the height-zero state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GenesisStateNodes {
    nodes: BTreeMap<Hash384, Vec<u8>>,
    total_bytes: usize,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum GenesisStateNodesError {
    #[error("genesis state contains too many authenticated-map nodes")]
    NodeLimit,
    #[error("a genesis authenticated-map node is empty or exceeds the encoding limit")]
    NodeBytes,
    #[error("genesis authenticated-map nodes exceed the total byte limit")]
    TotalBytes,
    #[error("genesis authenticated-map nodes repeat a content address")]
    DuplicateNode,
}

impl GenesisStateNodes {
    pub fn new(
        nodes: impl IntoIterator<Item = (Hash384, Vec<u8>)>,
    ) -> Result<Self, GenesisStateNodesError> {
        let mut canonical = BTreeMap::new();
        let mut total_bytes = 0_usize;
        for (id, bytes) in nodes {
            if bytes.is_empty() || bytes.len() > MAX_GENESIS_STATE_NODE_BYTES {
                return Err(GenesisStateNodesError::NodeBytes);
            }
            if canonical.contains_key(&id) {
                return Err(GenesisStateNodesError::DuplicateNode);
            }
            if canonical.len() >= MAX_GENESIS_STATE_NODES {
                return Err(GenesisStateNodesError::NodeLimit);
            }
            total_bytes = total_bytes
                .checked_add(bytes.len())
                .filter(|total| *total <= MAX_GENESIS_STATE_BYTES)
                .ok_or(GenesisStateNodesError::TotalBytes)?;
            canonical.insert(id, bytes);
        }
        Ok(Self {
            nodes: canonical,
            total_bytes,
        })
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    fn ids(&self) -> impl Iterator<Item = Hash384> + '_ {
        self.nodes.keys().copied()
    }
}

#[derive(Debug, Error)]
pub enum GenesisStateBootstrapError {
    #[error("the genesis bundle is invalid: {0}")]
    Bundle(#[from] GenesisStateBundleError),
    #[error("the supplied genesis authenticated-map nodes are invalid: {0}")]
    Nodes(#[from] GenesisStateNodesError),
    #[error("the genesis installer lock was poisoned")]
    InstallLockPoisoned,
    #[error("the durable genesis head is already initialized")]
    AlreadyInitialized,
    #[error("the genesis registration queue must be empty")]
    QueueRoot,
    #[error("the genesis availability queue must be empty")]
    AvailabilityQueueRoot,
    #[error("the genesis key registry must use the canonical empty root")]
    KeyRegistryRoot,
    #[error("the genesis attendance state must use the canonical empty root")]
    AttendanceRoot,
    #[error("the genesis block-status map must use the canonical empty root")]
    BlockStatusRoot,
    #[error("the genesis settlement state must use the canonical empty root")]
    SettlementRoot,
    #[error("the genesis proposer-priority state must use the canonical epoch-zero root")]
    ProposerPriorityRoot,
    #[error("the genesis compute root must use the canonical disabled root")]
    ComputeRoot,
    #[error("the UTXO map does not match the committed height-zero value root")]
    UtxoCommitment,
    #[error("height-zero UTXO and stake principal arithmetic overflowed")]
    SupplyOverflow,
    #[error("height-zero UTXO and stake principal do not match the developer allocation")]
    SupplyMismatch,
    #[error("the validator and stake maps do not derive the committed epoch-zero snapshot")]
    EpochSnapshot,
    #[error("the epoch-state map does not contain the committed epoch-zero snapshot")]
    EpochStateSnapshot,
    #[error("canonical epoch-state nodes conflict with supplied genesis nodes")]
    EpochNodeConflict,
    #[error("the complete height-zero authenticated state exceeds the node limit")]
    StateNodeLimit,
    #[error("the complete height-zero authenticated state exceeds the byte limit")]
    StateNodeBytes,
    #[error("a supplied genesis node is not reachable from the committed height-zero state")]
    DisconnectedStateNode,
    #[error("the height-zero cut index is missing")]
    CutHeightMissing,
    #[error("the height-zero cut index does not match the immutable genesis head")]
    CutHeightMismatch,
    #[error("the height-zero state commitment is missing")]
    StateMissing,
    #[error("the durable height-zero state commitment differs from the genesis bundle")]
    StateMismatch,
    #[error("the height-zero DAA controller state is missing")]
    DaaStateMissing,
    #[error("the durable height-zero DAA controller state differs from the genesis bundle")]
    DaaStateMismatch,
    #[error("the height-zero emission state is missing")]
    EmissionStateMissing,
    #[error("the height-zero emission state differs from the genesis bundle")]
    EmissionStateMismatch,
    #[error("the height-zero emission-accounting record is missing")]
    EmissionAccountingMissing,
    #[error("the height-zero emission-accounting record differs from the genesis bundle")]
    EmissionAccountingMismatch,
    #[error("the height-zero settlement state is missing")]
    SettlementStateMissing,
    #[error("the height-zero settlement state differs from the genesis bundle")]
    SettlementStateMismatch,
    #[error("the height-zero proposer-priority state is missing")]
    ProposerPriorityStateMissing,
    #[error("the height-zero proposer-priority state differs from the genesis bundle")]
    ProposerPriorityStateMismatch,
    #[error(transparent)]
    Head(#[from] GenesisBootstrapError),
    #[error(transparent)]
    Storage(#[from] StoreError),
    #[error(transparent)]
    Rocks(#[from] rocksdb::Error),
    #[error("the stored current finalized state is invalid: {0}")]
    CurrentFinalizedState(#[from] FinalizedStateStoreError),
    #[error("the genesis archive checkpoint is invalid: {0}")]
    ArchiveCheckpoint(#[from] ArchiveVerificationCheckpointError),
    #[error("the genesis finalized head is malformed: {0}")]
    HeadRecord(#[from] tenrai_traidag::FinalizedHeadRecordError),
    #[error("the height-zero UTXO state is invalid: {0}")]
    Utxo(#[from] UtxoMapError),
    #[error("the height-zero stake state is invalid: {0}")]
    Pos(#[from] PosStateError),
    #[error("the height-zero key registry is invalid: {0}")]
    KeyRegistry(#[from] KeyRegistryError),
    #[error("the height-zero attendance state is invalid: {0}")]
    Attendance(#[from] AttendanceError),
    #[error("the height-zero block-status map is invalid: {0}")]
    BlockStatus(#[from] BlockStatusError),
    #[error("the height-zero settlement state is invalid: {0}")]
    Settlement(#[from] SettlementError),
    #[error("the height-zero settlement-state record is invalid: {0}")]
    SettlementRecord(#[from] SettlementStateRecordError),
    #[error("the height-zero proposer-priority state is invalid: {0}")]
    ProposerPriority(#[from] ProposerPriorityError),
    #[error("the height-zero epoch state is invalid: {0}")]
    EpochState(#[from] EpochStateError),
    #[error("the height-zero epoch snapshot is invalid: {0}")]
    Snapshot(#[from] EpochSnapshotError),
    #[error(transparent)]
    CommitteeMembers(#[from] crate::CommitteeMembersStoreError),
    #[error("the durable height-zero committee membership differs from the genesis bundle")]
    CommitteeMembersMismatch,
    #[error("the height-zero emission state is invalid: {0}")]
    Emission(#[from] EmissionStateRecordError),
    #[error("the height-zero emission-accounting record is invalid: {0}")]
    EmissionAccounting(#[from] EmissionAccountingRecordError),
}

struct PreparedGenesisState {
    descriptor: GenesisDescriptor,
    state: StateCommitment,
    daa_state: DaaControllerStateRecord,
    emission_state: EmissionStateRecord,
    emission_accounting: EmissionAccountingRecord,
    settlement_state: SettlementStateRecord,
    proposer_priority_state: ProposerPriorityState,
    nodes: BTreeMap<Hash384, Vec<u8>>,
}

impl PreparedGenesisState {
    fn new(
        rules: RuleSchedule,
        bundle: &GenesisStateBundle,
        supplied_nodes: &GenesisStateNodes,
    ) -> Result<Self, GenesisStateBootstrapError> {
        let state = bundle.resolved_state(rules.genesis())?.state();
        let settlement = ensure_supported_roots(rules, bundle, state)?;
        let nodes = canonical_nodes(bundle, supplied_nodes)?;
        let reader = GenesisNodeReader::new(&nodes);
        validate_committed_state(rules, bundle, state, &reader)?;

        let expected: BTreeSet<_> = nodes.keys().copied().collect();
        if reader.visited() != expected {
            return Err(GenesisStateBootstrapError::DisconnectedStateNode);
        }

        Ok(Self {
            descriptor: bundle.descriptor(),
            state,
            daa_state: bundle.daa_state(),
            emission_state: bundle.emission_state(),
            emission_accounting: bundle.emission_accounting(),
            settlement_state: settlement.record(),
            proposer_priority_state: bundle.proposer_priority_state().clone(),
            nodes,
        })
    }
}

impl TraiDagStore {
    /// Opens a store only when its height-zero state matches the supplied bundle.
    pub fn open_with_genesis_state(
        path: impl AsRef<Path>,
        rules: RuleSchedule,
        bundle: &GenesisStateBundle,
        nodes: &GenesisStateNodes,
    ) -> Result<Self, GenesisStateBootstrapError> {
        Self::open_with_genesis_state_with_mask(path, rules, bundle, nodes, None)
    }

    /// Opens a locally masked store only when its height-zero state matches the bundle.
    pub fn open_with_genesis_state_masked(
        path: impl AsRef<Path>,
        rules: RuleSchedule,
        bundle: &GenesisStateBundle,
        nodes: &GenesisStateNodes,
        mask_key: [u8; 32],
    ) -> Result<Self, GenesisStateBootstrapError> {
        Self::open_with_genesis_state_with_mask(path, rules, bundle, nodes, Some(mask_key))
    }

    fn open_with_genesis_state_with_mask(
        path: impl AsRef<Path>,
        rules: RuleSchedule,
        bundle: &GenesisStateBundle,
        nodes: &GenesisStateNodes,
        mask_key: Option<[u8; 32]>,
    ) -> Result<Self, GenesisStateBootstrapError> {
        let identity =
            crate::StoreIdentity::from_genesis(bundle.descriptor()).map_err(StoreError::from)?;
        let (mut store, _) = match mask_key {
            Some(mask_key) => Self::open_with_identity_masked(path, identity, mask_key)?,
            None => Self::open_with_identity(path, identity)?,
        };
        store.private_from = rules.private_transfers_from();

        match store.initialize_genesis_state(rules, bundle, nodes) {
            Ok(()) => {}
            Err(GenesisStateBootstrapError::Head(GenesisBootstrapError::AlreadyInitialized))
            | Err(GenesisStateBootstrapError::AlreadyInitialized) => {
                store.verify_genesis_state_inner(rules, bundle, true)?;
            }
            Err(error) => return Err(error),
        };
        store.keep_genesis_state(nodes.ids());
        // A verified conflict halts finality and installation.
        // Allow reopening a valid halted store to export its evidence.
        match store.finalized_state(bundle.descriptor(), rules) {
            Ok(_) | Err(FinalizedStateStoreError::FinalityHalted) => {}
            Err(error) => return Err(error.into()),
        }
        Ok(store)
    }

    /// Opens a fresh slot beside its private snapshot-node sink.
    pub fn open_with_genesis_state_from_snapshot_staging(
        path: impl AsRef<Path>,
        rules: RuleSchedule,
        bundle: &GenesisStateBundle,
        nodes: &GenesisStateNodes,
    ) -> Result<Self, GenesisStateBootstrapError> {
        Self::open_with_genesis_state_from_snapshot_staging_with_mask(
            path, rules, bundle, nodes, None,
        )
    }

    /// Opens a fresh locally masked recovery slot beside its private snapshot-node sink.
    pub fn open_with_genesis_state_from_snapshot_staging_masked(
        path: impl AsRef<Path>,
        rules: RuleSchedule,
        bundle: &GenesisStateBundle,
        nodes: &GenesisStateNodes,
        mask_key: [u8; 32],
    ) -> Result<Self, GenesisStateBootstrapError> {
        Self::open_with_genesis_state_from_snapshot_staging_with_mask(
            path,
            rules,
            bundle,
            nodes,
            Some(mask_key),
        )
    }

    fn open_with_genesis_state_from_snapshot_staging_with_mask(
        path: impl AsRef<Path>,
        rules: RuleSchedule,
        bundle: &GenesisStateBundle,
        nodes: &GenesisStateNodes,
        mask_key: Option<[u8; 32]>,
    ) -> Result<Self, GenesisStateBootstrapError> {
        let identity =
            crate::StoreIdentity::from_genesis(bundle.descriptor()).map_err(StoreError::from)?;
        let mut store = match mask_key {
            Some(mask_key) => {
                Self::open_from_snapshot_staging_with_identity_masked(path, identity, mask_key)?
            }
            None => Self::open_from_snapshot_staging_with_identity(path, identity)?,
        };
        store.private_from = rules.private_transfers_from();
        store.initialize_genesis_state(rules, bundle, nodes)?;
        store.keep_genesis_state(nodes.ids());
        Ok(store)
    }

    /// Persists a complete, validated height-zero state in one synchronous batch.
    pub fn initialize_genesis_state(
        &self,
        rules: RuleSchedule,
        bundle: &GenesisStateBundle,
        nodes: &GenesisStateNodes,
    ) -> Result<(), GenesisStateBootstrapError> {
        let prepared = PreparedGenesisState::new(rules, bundle, nodes)?;
        let _guard = self
            .install_lock
            .lock()
            .map_err(|_| GenesisStateBootstrapError::InstallLockPoisoned)?;

        let mut batch = WriteBatch::default();
        self.append_identity_if_needed(&mut batch)?;
        self.append_local_mask_metadata(&mut batch)?;
        match self.assert_genesis_slot_empty() {
            Ok(()) => {}
            Err(GenesisBootstrapError::AlreadyInitialized) => {
                return Err(GenesisStateBootstrapError::AlreadyInitialized);
            }
            Err(error) => return Err(error.into()),
        }

        let meta = self.cf(schema::CF_META)?;
        let cut_height = self.cf(schema::CF_CUT_HEIGHT)?;
        let cut_state = self.cf(schema::CF_CUT_STATE)?;
        let daa_state = self.cf(schema::CF_DAA_STATE)?;
        let emission_state = self.cf(schema::CF_EMISSION_STATE)?;
        let cut_id = prepared.descriptor.finalized_head().cut_id();
        let archive_checkpoint = ArchiveVerificationCheckpoint::new(
            self.identity,
            tenrai_traidag::FinalizedHead::decode_record(prepared.descriptor.head_record())?,
        )?;

        batch.put_cf(&meta, GENESIS_HEAD_KEY, prepared.descriptor.head_record());
        batch.put_cf(&cut_height, 0_u64.to_be_bytes(), cut_id.as_bytes());
        batch.put_cf(&cut_state, cut_id.as_bytes(), prepared.state.encode());
        batch.put_cf(
            &daa_state,
            prepared.daa_state.commitment().as_bytes(),
            prepared.daa_state.as_bytes(),
        );
        batch.put_cf(
            &emission_state,
            prepared.emission_state.commitment().as_bytes(),
            prepared.emission_state.as_bytes(),
        );
        self.put_value(
            &mut batch,
            schema::CF_STATE_VALUE,
            prepared.emission_accounting.commitment().as_bytes(),
            prepared.emission_accounting.as_bytes(),
        )?;
        self.put_value(
            &mut batch,
            schema::CF_STATE_VALUE,
            prepared.settlement_state.commitment().as_bytes(),
            &prepared.settlement_state.to_bytes(),
        )?;
        self.put_value(
            &mut batch,
            schema::CF_STATE_VALUE,
            prepared.proposer_priority_state.root().as_bytes(),
            &prepared.proposer_priority_state.to_bytes(),
        )?;
        for (id, bytes) in &prepared.nodes {
            self.put_value(&mut batch, schema::CF_STATE_NODE, id.as_bytes(), bytes)?;
        }
        self.stage_committee_members(&mut batch, bundle.committee_members())?;
        batch.put_cf(&meta, FINALIZED_HEAD_KEY, prepared.descriptor.head_record());
        batch.put_cf(
            &meta,
            ARCHIVE_VERIFICATION_CHECKPOINT_KEY,
            archive_checkpoint.encode(),
        );
        self.write_sync(batch)?;
        Ok(())
    }

    /// Checks the immutable height-zero records and their authenticated map roots.
    pub fn verify_genesis_state(
        &self,
        rules: RuleSchedule,
        bundle: &GenesisStateBundle,
    ) -> Result<(), GenesisStateBootstrapError> {
        self.verify_genesis_state_inner(rules, bundle, false)
    }

    fn verify_genesis_state_inner(
        &self,
        rules: RuleSchedule,
        bundle: &GenesisStateBundle,
        restore_missing_priority: bool,
    ) -> Result<(), GenesisStateBootstrapError> {
        let state = bundle.resolved_state(rules.genesis())?.state();
        let settlement = ensure_supported_roots(rules, bundle, state)?;
        self.assert_genesis_descriptor(bundle.descriptor())?;

        let cut_id = bundle.descriptor().finalized_head().cut_id();
        let height_index = self
            .db
            .get_cf(&self.cf(schema::CF_CUT_HEIGHT)?, 0_u64.to_be_bytes())?
            .ok_or(GenesisStateBootstrapError::CutHeightMissing)?;
        if height_index.as_slice() != cut_id.as_bytes() {
            return Err(GenesisStateBootstrapError::CutHeightMismatch);
        }

        let durable_state = self
            .db
            .get_cf(&self.cf(schema::CF_CUT_STATE)?, cut_id.as_bytes())?
            .ok_or(GenesisStateBootstrapError::StateMissing)?;
        let state_bytes = state.encode();
        if durable_state.as_slice() != &state_bytes[..] {
            return Err(GenesisStateBootstrapError::StateMismatch);
        }

        let daa_state = bundle.daa_state();
        let durable_daa = self
            .db
            .get_cf(
                &self.cf(schema::CF_DAA_STATE)?,
                daa_state.commitment().as_bytes(),
            )?
            .ok_or(GenesisStateBootstrapError::DaaStateMissing)?;
        if durable_daa.as_slice() != &daa_state.as_bytes()[..] {
            return Err(GenesisStateBootstrapError::DaaStateMismatch);
        }

        let emission_state = bundle.emission_state();
        emission_state.state(rules.genesis().emission())?;
        emission_state.require_height(0)?;
        let durable_emission = self
            .db
            .get_cf(
                &self.cf(schema::CF_EMISSION_STATE)?,
                emission_state.commitment().as_bytes(),
            )?
            .ok_or(GenesisStateBootstrapError::EmissionStateMissing)?;
        let durable_emission = EmissionStateRecord::from_bytes(&durable_emission)?;
        if durable_emission != emission_state {
            return Err(GenesisStateBootstrapError::EmissionStateMismatch);
        }
        durable_emission.state(rules.genesis().emission())?;
        durable_emission.require_height(0)?;

        let expected_accounting = bundle.emission_accounting();
        let durable_accounting = self
            .get_value(
                schema::CF_STATE_VALUE,
                expected_accounting.commitment().as_bytes(),
            )?
            .ok_or(GenesisStateBootstrapError::EmissionAccountingMissing)?;
        let durable_accounting = EmissionAccountingRecord::from_bytes(&durable_accounting)?;
        if durable_accounting != expected_accounting
            || durable_accounting.commitment() != state.emission_accounting_root()
        {
            return Err(GenesisStateBootstrapError::EmissionAccountingMismatch);
        }
        durable_accounting.accounting(rules.genesis().emission(), rules.chain_id())?;

        let expected_settlement = settlement.record();
        let durable_settlement = self
            .get_value(
                schema::CF_STATE_VALUE,
                expected_settlement.commitment().as_bytes(),
            )?
            .ok_or(GenesisStateBootstrapError::SettlementStateMissing)?;
        let durable_settlement = SettlementStateRecord::from_bytes(&durable_settlement)?;
        if durable_settlement != expected_settlement
            || durable_settlement.commitment() != state.settlement_root()
        {
            return Err(GenesisStateBootstrapError::SettlementStateMismatch);
        }

        let durable_members =
            self.committee_members(rules, bundle.epoch_snapshot().committee_members_root())?;
        if &durable_members != bundle.committee_members() {
            return Err(GenesisStateBootstrapError::CommitteeMembersMismatch);
        }

        let reader = RocksGenesisNodeReader { store: self };
        validate_committed_state(rules, bundle, state, &reader)?;

        let expected_priority = bundle.proposer_priority_state();
        let key = state.proposer_priority_root();
        let committee = bundle.committee(rules.genesis())?;
        let durable_priority = match self.get_value(schema::CF_STATE_VALUE, key.as_bytes())? {
            Some(bytes) => ProposerPriorityState::from_bytes(&bytes, &committee)?,
            None if restore_missing_priority => {
                let bytes = expected_priority.to_bytes();
                let mut batch = WriteBatch::default();
                self.put_value(&mut batch, schema::CF_STATE_VALUE, key.as_bytes(), &bytes)?;
                self.write_sync(batch)?;
                return Ok(());
            }
            None => return Err(GenesisStateBootstrapError::ProposerPriorityStateMissing),
        };
        if &durable_priority != expected_priority || durable_priority.root() != key {
            return Err(GenesisStateBootstrapError::ProposerPriorityStateMismatch);
        }
        Ok(())
    }

    fn append_identity_if_needed(
        &self,
        batch: &mut WriteBatch,
    ) -> Result<(), GenesisStateBootstrapError> {
        let meta = self.cf(schema::CF_META)?;
        let present = [
            self.db.get_cf(&meta, META_SCHEMA)?.is_some(),
            self.db.get_cf(&meta, META_CHAIN_ID)?.is_some(),
            self.db.get_cf(&meta, META_GENESIS_HASH)?.is_some(),
            self.db.get_cf(&meta, META_PARAMS_HASH)?.is_some(),
        ];
        if present.iter().all(|value| !*value) {
            if self
                .db
                .iterator_cf(&meta, rocksdb::IteratorMode::Start)
                .next()
                .is_some()
            {
                return Err(StoreError::Corrupt.into());
            }
            let identity = self.identity();
            batch.put_cf(&meta, META_SCHEMA, schema::SCHEMA_VERSION);
            batch.put_cf(&meta, META_CHAIN_ID, identity.chain_id().as_bytes());
            batch.put_cf(&meta, META_GENESIS_HASH, identity.genesis_hash().as_bytes());
            batch.put_cf(&meta, META_PARAMS_HASH, identity.params_hash().as_bytes());
            return Ok(());
        }
        if present.iter().all(|value| *value) {
            self.assert_identity(self.identity())?;
            return Ok(());
        }
        Err(StoreError::Corrupt.into())
    }
}

fn canonical_nodes(
    bundle: &GenesisStateBundle,
    supplied: &GenesisStateNodes,
) -> Result<BTreeMap<Hash384, Vec<u8>>, GenesisStateBootstrapError> {
    let mut nodes = supplied.nodes.clone();
    let mut total_bytes = supplied.total_bytes;
    for (id, bytes) in bundle.epoch_state_nodes() {
        if nodes.contains_key(&id) {
            return Err(GenesisStateBootstrapError::EpochNodeConflict);
        }
        if nodes.len() == MAX_GENESIS_STATE_NODES {
            return Err(GenesisStateBootstrapError::StateNodeLimit);
        }
        total_bytes = total_bytes
            .checked_add(bytes.len())
            .filter(|total| *total <= MAX_GENESIS_STATE_BYTES)
            .ok_or(GenesisStateBootstrapError::StateNodeBytes)?;
        nodes.insert(id, bytes.to_vec());
    }
    Ok(nodes)
}

fn ensure_supported_roots(
    rules: RuleSchedule,
    bundle: &GenesisStateBundle,
    state: StateCommitment,
) -> Result<SettlementState, GenesisStateBootstrapError> {
    if state.queue_root() != RegistrationQueue::default().root() {
        return Err(GenesisStateBootstrapError::QueueRoot);
    }
    if state.availability_queue_root() != AvailabilityQueue::empty_root() {
        return Err(GenesisStateBootstrapError::AvailabilityQueueRoot);
    }
    if state.key_registry_root() != KeyRegistry::empty().root() {
        return Err(GenesisStateBootstrapError::KeyRegistryRoot);
    }
    if state.attendance_root() != AttendanceState::empty().root() {
        return Err(GenesisStateBootstrapError::AttendanceRoot);
    }
    if state.block_status_root() != BlockStatus::empty().root() {
        return Err(GenesisStateBootstrapError::BlockStatusRoot);
    }
    if state.compute_root() != disabled_compute_root() {
        return Err(GenesisStateBootstrapError::ComputeRoot);
    }
    let settlement = canonical_genesis_settlement_state(rules)?;
    if state.settlement_root() != settlement.root() {
        return Err(GenesisStateBootstrapError::SettlementRoot);
    }
    if state.proposer_priority_root() != bundle.proposer_priority_state().root() {
        return Err(GenesisStateBootstrapError::ProposerPriorityRoot);
    }
    Ok(settlement)
}

fn canonical_genesis_settlement_state(
    rules: RuleSchedule,
) -> Result<SettlementState, GenesisStateBootstrapError> {
    let limits = SettlementLimits::from_profile(rules.genesis()).map_err(SettlementError::from)?;
    Ok(SettlementState::empty(limits, 0)?)
}

fn validate_committed_state<R: NodeReader + OrderedIndexNodeReader>(
    rules: RuleSchedule,
    bundle: &GenesisStateBundle,
    state: StateCommitment,
    reader: &R,
) -> Result<(), GenesisStateBootstrapError> {
    let limits = ValidationLimits {
        max_nodes: MAX_GENESIS_STATE_NODES,
    };
    let utxo = UtxoMap::from_root(state.utxo().root());
    utxo.validate_records(reader, limits)?;
    let utxo_value = utxo.commitment(reader)?;
    if utxo_value != state.utxo() {
        return Err(GenesisStateBootstrapError::UtxoCommitment);
    }

    let key_registry = KeyRegistry::from_root(state.key_registry_root());
    key_registry.validate_records(reader, limits)?;

    AttendanceState::from_root(state.attendance_root()).load(reader)?;

    let block_status = BlockStatus::from_root(state.block_status_root());
    block_status.validate_records(reader, limits)?;

    let stake = PosState::from_roots(
        state.validator_registry_root(),
        state.stake_state_root(),
        state.pending_exit_root(),
    )?;
    stake.validate_structure(reader, reader, reader, limits)?;
    let issued = utxo_value
        .subtotal()
        .checked_add(stake.stake_principal(reader)?)
        .ok_or(GenesisStateBootstrapError::SupplyOverflow)?;
    if issued != rules.genesis().emission().developer_allocation_atoms() {
        return Err(GenesisStateBootstrapError::SupplyMismatch);
    }
    let derived_snapshot =
        EpochSnapshot::derive_genesis(rules.genesis(), &stake, reader, reader)?.0;
    if &derived_snapshot != bundle.epoch_snapshot() {
        return Err(GenesisStateBootstrapError::EpochSnapshot);
    }

    let epoch_state = EpochState::from_root(state.epoch_state_root());
    epoch_state.validate_structure(reader, limits)?;
    let snapshot = epoch_state
        .snapshot(rules, reader, 0)?
        .ok_or(GenesisStateBootstrapError::EpochStateSnapshot)?;
    if &snapshot != bundle.epoch_snapshot() {
        return Err(GenesisStateBootstrapError::EpochStateSnapshot);
    }
    Ok(())
}

struct GenesisNodeReader<'a> {
    nodes: &'a BTreeMap<Hash384, Vec<u8>>,
    visited: RefCell<BTreeSet<Hash384>>,
}

impl<'a> GenesisNodeReader<'a> {
    fn new(nodes: &'a BTreeMap<Hash384, Vec<u8>>) -> Self {
        Self {
            nodes,
            visited: RefCell::new(BTreeSet::new()),
        }
    }

    fn visited(&self) -> BTreeSet<Hash384> {
        self.visited.borrow().clone()
    }
}

impl NodeReader for GenesisNodeReader<'_> {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        let node = self.nodes.get(&id).cloned();
        if node.is_some() {
            self.visited.borrow_mut().insert(id);
        }
        Ok(node)
    }
}

impl OrderedIndexNodeReader for GenesisNodeReader<'_> {
    fn read_ordered_index_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, OrderedIndexError> {
        NodeReader::read_node(self, id)
            .map_err(|error| OrderedIndexError::Reader(error.to_string()))
    }
}

struct RocksGenesisNodeReader<'a> {
    store: &'a TraiDagStore,
}

impl NodeReader for RocksGenesisNodeReader<'_> {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        self.store
            .get_value(schema::CF_STATE_NODE, id.as_bytes())
            .map_err(|error| MapError::Reader(error.to_string()))
    }
}

impl OrderedIndexNodeReader for RocksGenesisNodeReader<'_> {
    fn read_ordered_index_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, OrderedIndexError> {
        NodeReader::read_node(self, id)
            .map_err(|error| OrderedIndexError::Reader(error.to_string()))
    }
}

#[cfg(test)]
#[path = "tests/genesis_state.rs"]
mod tests;
