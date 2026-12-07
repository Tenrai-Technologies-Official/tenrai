use super::super::{
    StoreError,
    availability_history::{
        AVAILABILITY_HISTORY_RAW_WORK_PREFIX_BYTES, AVAILABILITY_HISTORY_RECORD_PREFIX_BYTES,
    },
};
use crate::{
    AVAILABLE_WORK_RECORD_PREFIX_BYTES, AvailableWorkRecord, CUT_AVAILABILITY_RECORD_ID_BYTES,
    CUT_AVAILABILITY_RECORD_PREFIX_BYTES, CommitBudgetError, CommitBudgetLimits, CommitBudgetUsage,
    CommitteeMembersStoreError, CutAvailabilityRecord, CutExecutionRecord, CutExecutionRecordError,
    FinalizedStateStoreError, FinalizedTransactionRecord, FinalizedTransactionRecordError,
    HistoryError, MAX_CUT_EXECUTION_WORK_IDS, RawCertifiedCutRecord, RawCertifiedCutRecordError,
    RocksEpochSnapshotResolverError,
};
use tenrai_primitives::Hash384;
use tenrai_traidag::pos::CutTransitionProof;
use tenrai_traidag::{
    AVAILABILITY_QUEUE_ENTRY_BYTES, AvailabilityBatchLimits, AvailabilityQueue,
    AvailabilityQueueError, AvailabilityReceipt, AvailabilityTransition, CommitteeMembers,
    ConsensusCutVerifierError, DaaControllerStateRecord, DaaStateRecordError,
    DecodedFinalizedHeadRecord, EmissionAccountingRecord, EmissionStateRecord,
    EmissionStateRecordError, FINALIZED_HEAD_RECORD_BYTES, FinalizedHeadRecordError,
    ParentPrecommitReceipt, StateCommitmentError,
};
use thiserror::Error;

mod certified;
pub use certified::*;

/// A canonical predecessor record supplied by the already-validated transition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ExpectedFinalizedHead {
    bytes: [u8; FINALIZED_HEAD_RECORD_BYTES],
}

impl ExpectedFinalizedHead {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        chain_id: Hash384,
        protocol_version: u16,
        height: u64,
        pacing_slot: u64,
        cut_id: Hash384,
        state_root: Hash384,
        validator_set_id: Hash384,
        params_hash: Hash384,
    ) -> Result<Self, FinalizedHeadRecordError> {
        let mut bytes = [0_u8; FINALIZED_HEAD_RECORD_BYTES];
        bytes[0..48].copy_from_slice(chain_id.as_bytes());
        bytes[48..50].copy_from_slice(&protocol_version.to_be_bytes());
        bytes[50..58].copy_from_slice(&height.to_be_bytes());
        bytes[58..66].copy_from_slice(&pacing_slot.to_be_bytes());
        bytes[66..114].copy_from_slice(cut_id.as_bytes());
        bytes[114..162].copy_from_slice(state_root.as_bytes());
        bytes[162..210].copy_from_slice(validator_set_id.as_bytes());
        bytes[210..258].copy_from_slice(params_hash.as_bytes());
        Self::from_bytes(&bytes)
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, FinalizedHeadRecordError> {
        let bytes: [u8; FINALIZED_HEAD_RECORD_BYTES] = bytes
            .try_into()
            .map_err(|_| FinalizedHeadRecordError::WrongLength)?;
        tenrai_traidag::FinalizedHead::decode_record(&bytes)?;
        Ok(Self { bytes })
    }

    pub(crate) const fn as_bytes(&self) -> &[u8; FINALIZED_HEAD_RECORD_BYTES] {
        &self.bytes
    }

    pub(super) fn decode(&self) -> Result<DecodedFinalizedHeadRecord, FinalizedHeadRecordError> {
        tenrai_traidag::FinalizedHead::decode_record(&self.bytes)
    }
}

/// Content-addressed data created while applying a certified state transition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StateWrite {
    key: Hash384,
    value: Vec<u8>,
}

impl StateWrite {
    pub fn new(key: Hash384, value: Vec<u8>) -> Self {
        Self { key, value }
    }

    pub const fn key(&self) -> Hash384 {
        self.key
    }

    pub fn value(&self) -> &[u8] {
        &self.value
    }

    pub fn into_parts(self) -> (Hash384, Vec<u8>) {
        (self.key, self.value)
    }
}

/// Append-only auxiliary state written by a validated transition.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum ApplicationColumn {
    WorkFinality = 0,
    WorkAnchor = 1,
    Queue = 2,
    UtxoByLock = 3,
    TransactionLocation = 4,
    WitnessLocation = 5,
    LockHistory = 6,
    IndexMeta = 7,
    Retention = 8,
    /// The note-log entry a private cut appended, by leaf index.
    Tsp2NoteEntry = 9,
    /// The capsule of that note, by leaf index; masked at rest.
    Tsp2Capsule = 10,
    /// A recipient record with its owner, by record index.
    Tsp2Record = 11,
    /// One item a cut ran, by item identifier; masked at rest.
    Tsp2Item = 12,
    /// The item list of a cut, by height.
    Tsp2CutItems = 13,
    /// One nullifier of a cut, by height and position.
    Tsp2Nullifier = 14,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApplicationRecord {
    column: ApplicationColumn,
    key: Vec<u8>,
    value: Vec<u8>,
}

impl ApplicationRecord {
    pub fn new(column: ApplicationColumn, key: Vec<u8>, value: Vec<u8>) -> Self {
        Self { column, key, value }
    }

    pub const fn column(&self) -> ApplicationColumn {
        self.column
    }

    pub fn key(&self) -> &[u8] {
        &self.key
    }

    pub fn value(&self) -> &[u8] {
        &self.value
    }
}

/// Resource bounds selected from the active network profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CertifiedCutRecordLimits {
    maximum_state_nodes: usize,
    maximum_state_values: usize,
    maximum_application_records: usize,
    maximum_state_node_bytes: usize,
    maximum_state_value_bytes: usize,
    maximum_application_key_bytes: usize,
    maximum_application_value_bytes: usize,
}

use crate::CommitFootprint;
use crate::rocks::install::genesis_state::{MAX_GENESIS_STATE_NODE_BYTES, MAX_GENESIS_STATE_NODES};

const FINALITY_RESERVE_RECORDS: u64 = 16;
const RESERVE_BYTES: u64 = 1 << 20;
const MAX_STATE_VALUES_PER_CUT: usize = 64;

/// A one-in/two-out payment writes under 5 KiB of state; this covers eight outputs.
const STATE_BYTES_PER_AUTHORIZATION: u64 = 16_384;

const APPLICATION_RECORDS_PER_BLOCK: usize = 2;
const APPLICATION_RECORDS_FIXED: usize = 8;
const MAX_STATE_VALUE_BYTES: usize = 1 << 16;
const MAX_APPLICATION_KEY_BYTES: usize = 256;
const MAX_APPLICATION_VALUE_BYTES: usize = 1 << 16;
/// The private rows of one cut under rules that run private transfers: an entry and a capsule per
/// note it appends, two notes per statement at most, one row per registration, the height of
/// each statement, every item it ran with their list, where its notes and records end, and two
/// nullifiers per statement at most.
const TSP2_APPLICATION_RECORDS: usize =
    (2 * 2 * tenrai_traidag::tsp2::profile::TSP2_MAX_TRANSFERS_PER_CUT
        + tenrai_traidag::tsp2::profile::TSP2_MAX_REGISTRATIONS_PER_CUT
        + tenrai_traidag::tsp2::profile::TSP2_MAX_TRANSFERS_PER_CUT
        + tenrai_traidag::tsp2::profile::TSP2_MAX_TRANSFERS_PER_CUT
        + tenrai_traidag::tsp2::profile::TSP2_MAX_REGISTRATIONS_PER_CUT
        + 2
        + 2 * tenrai_traidag::tsp2::profile::TSP2_MAX_TRANSFERS_PER_CUT
        + 2 * (tenrai_traidag::tsp2::profile::TSP2_MAX_REGISTRATIONS_PER_CUT
            + tenrai_traidag::tsp2::profile::TSP2_MAX_TRANSFERS_PER_CUT)) as usize;
/// The largest item: a statement of the release profile with its transaction, at the wire limit.
pub(super) const MAX_TSP2_ITEM_BYTES: usize = 2 << 20;
/// Their bytes: four statements of about a megabyte, signed registrations of under 7 KB, and
/// rows of at most 1.7 KB.
const TSP2_APPLICATION_BYTES: u64 = 6 << 20;

/// Certified availability data retained with the cut that made it durable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct AvailabilityArtifacts {
    transition: AvailabilityTransition,
    record: CutAvailabilityRecord,
    work: Vec<AvailableWorkRecord>,
}

impl AvailabilityArtifacts {
    pub(super) fn new(
        transition: AvailabilityTransition,
        record: CutAvailabilityRecord,
        work: Vec<AvailableWorkRecord>,
    ) -> Self {
        Self {
            transition,
            record,
            work,
        }
    }

    pub(super) fn transition(&self) -> &AvailabilityTransition {
        &self.transition
    }

    pub(super) fn record(&self) -> &CutAvailabilityRecord {
        &self.record
    }

    pub(super) fn work(&self) -> &[AvailableWorkRecord] {
        &self.work
    }
}

impl CertifiedCutRecordLimits {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        maximum_state_nodes: usize,
        maximum_state_values: usize,
        maximum_application_records: usize,
        maximum_state_node_bytes: usize,
        maximum_state_value_bytes: usize,
        maximum_application_key_bytes: usize,
        maximum_application_value_bytes: usize,
    ) -> Result<Self, CertifiedCutInstallLimitsError> {
        if maximum_state_node_bytes == 0
            || maximum_state_value_bytes == 0
            || maximum_application_key_bytes == 0
            || maximum_application_value_bytes == 0
        {
            return Err(CertifiedCutInstallLimitsError::ZeroByteLimit);
        }
        Ok(Self {
            maximum_state_nodes,
            maximum_state_values,
            maximum_application_records,
            maximum_state_node_bytes,
            maximum_state_value_bytes,
            maximum_application_key_bytes,
            maximum_application_value_bytes,
        })
    }

    pub(super) const fn maximum_state_nodes(self) -> usize {
        self.maximum_state_nodes
    }

    pub(super) const fn maximum_state_values(self) -> usize {
        self.maximum_state_values
    }

    pub(super) const fn maximum_application_records(self) -> usize {
        self.maximum_application_records
    }

    pub(super) const fn maximum_state_node_bytes(self) -> usize {
        self.maximum_state_node_bytes
    }

    pub(super) const fn maximum_state_value_bytes(self) -> usize {
        self.maximum_state_value_bytes
    }

    pub(super) const fn maximum_application_key_bytes(self) -> usize {
        self.maximum_application_key_bytes
    }

    pub(super) const fn maximum_application_value_bytes(self) -> usize {
        self.maximum_application_value_bytes
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CertifiedCutInstallLimits {
    commit_budget: CommitBudgetLimits,
    records: CertifiedCutRecordLimits,
    maximum_execution_work_ids: u32,
}

impl CertifiedCutInstallLimits {
    pub fn new(
        commit_budget: CommitBudgetLimits,
        records: CertifiedCutRecordLimits,
        maximum_execution_work_ids: u32,
    ) -> Result<Self, CertifiedCutInstallLimitsError> {
        if maximum_execution_work_ids == 0
            || maximum_execution_work_ids > MAX_CUT_EXECUTION_WORK_IDS
        {
            return Err(CertifiedCutInstallLimitsError::ExecutionWorkIdLimit);
        }
        Ok(Self {
            commit_budget,
            records,
            maximum_execution_work_ids,
        })
    }

    /// Operational install bounds for every cut of a chain: those of the rule set that takes
    /// the most work.
    pub fn for_rules(
        rules: tenrai_traidag::RuleSchedule,
    ) -> Result<Self, CertifiedCutInstallLimitsError> {
        Self::for_profile(rules.widest())
    }

    /// Operational install bounds sized from the profile's own cut limits.
    pub fn for_profile(
        profile: tenrai_traidag::ConsensusProfile,
    ) -> Result<Self, CertifiedCutInstallLimitsError> {
        let execution = profile.execution_limits();
        let availability_batch = profile.availability_batch_limits();
        let availability_queue = profile.availability_queue_limits();
        let nodes = MAX_GENESIS_STATE_NODES;
        // A cut the profile admits has to be installable.
        let queue_bytes = u64::from(profile.queue_limits().max_entries)
            .saturating_mul(tenrai_traidag::QUEUE_ENTRY_BYTES as u64);
        let availability_queue_bytes = u64::from(availability_queue.max_entries)
            .saturating_mul(AVAILABILITY_QUEUE_ENTRY_BYTES as u64);
        let availability_record_bytes = (CUT_AVAILABILITY_RECORD_PREFIX_BYTES as u64)
            .saturating_add(
                u64::from(availability_batch.max_entries)
                    .saturating_mul(CUT_AVAILABILITY_RECORD_ID_BYTES as u64)
                    .saturating_mul(2),
            )
            .saturating_add(
                u64::from(availability_queue.max_entries)
                    .saturating_mul(CUT_AVAILABILITY_RECORD_ID_BYTES as u64),
            );
        let availability_work_bytes = availability_batch.max_encoded_bytes.saturating_add(
            u64::from(availability_batch.max_entries)
                .saturating_mul(AVAILABLE_WORK_RECORD_PREFIX_BYTES as u64),
        );
        // A registration also turns each registered block's record into a count.
        let availability_history_bytes = availability_batch
            .max_encoded_bytes
            .saturating_add(u64::from(availability_batch.max_entries).saturating_mul(
                (AVAILABILITY_HISTORY_RECORD_PREFIX_BYTES
                    + AVAILABILITY_HISTORY_RAW_WORK_PREFIX_BYTES) as u64,
            ))
            .saturating_add(u64::from(availability_queue.max_entries).saturating_mul(
                (size_of::<Hash384>() + AVAILABILITY_HISTORY_RECORD_PREFIX_BYTES) as u64,
            ));
        let private = profile.tsp2_parameters().private_profile().is_some();
        let state_bytes = u64::from(execution.max_authorizations)
            .saturating_mul(STATE_BYTES_PER_AUTHORIZATION)
            .saturating_add(queue_bytes)
            .saturating_add(availability_queue_bytes)
            .saturating_add(availability_record_bytes)
            .saturating_add(availability_work_bytes)
            .saturating_add(availability_history_bytes)
            .saturating_add(if private { TSP2_APPLICATION_BYTES } else { 0 });
        let budget = CommitBudgetLimits::new(
            CommitFootprint::new(
                nodes as u64,
                execution
                    .max_encoded_bytes
                    .saturating_add(state_bytes)
                    .saturating_add(RESERVE_BYTES),
            ),
            CommitFootprint::new(FINALITY_RESERVE_RECORDS, RESERVE_BYTES),
        )
        .map_err(|_| CertifiedCutInstallLimitsError::ExecutionWorkIdLimit)?;
        let application_records = (execution.max_blocks as usize)
            .saturating_mul(APPLICATION_RECORDS_PER_BLOCK)
            .saturating_add(APPLICATION_RECORDS_FIXED)
            .saturating_add(if private { TSP2_APPLICATION_RECORDS } else { 0 });
        let records = CertifiedCutRecordLimits::new(
            nodes,
            MAX_STATE_VALUES_PER_CUT,
            application_records,
            MAX_GENESIS_STATE_NODE_BYTES,
            MAX_STATE_VALUE_BYTES.max(
                usize::try_from(queue_bytes.max(availability_queue_bytes)).unwrap_or(usize::MAX),
            ),
            MAX_APPLICATION_KEY_BYTES,
            MAX_APPLICATION_VALUE_BYTES,
        )?;
        Self::new(budget, records, MAX_CUT_EXECUTION_WORK_IDS)
    }

    pub const fn commit_budget(&self) -> CommitBudgetLimits {
        self.commit_budget
    }

    pub const fn records(&self) -> CertifiedCutRecordLimits {
        self.records
    }

    pub const fn maximum_execution_work_ids(&self) -> u32 {
        self.maximum_execution_work_ids
    }
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum CertifiedCutInstallLimitsError {
    #[error("certified-cut record byte limits must be non-zero")]
    ZeroByteLimit,
    #[error("certified-cut execution work-ID limit is outside the supported range")]
    ExecutionWorkIdLimit,
}

/// A cut the caller has already verified; storage only checks persistence boundaries.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CertifiedCutInstall {
    record: RawCertifiedCutRecord,
    predecessor: ExpectedFinalizedHead,
    execution: CutExecutionRecord,
    state_commitment: Vec<u8>,
    daa_state: DaaControllerStateRecord,
    emission_state: EmissionStateRecord,
    emission_accounting: EmissionAccountingRecord,
    availability_limits: AvailabilityBatchLimits,
    availability_queue: Option<StateWrite>,
    availability_artifacts: Option<AvailabilityArtifacts>,
    state_nodes: Vec<StateWrite>,
    state_values: Vec<StateWrite>,
    application: Vec<ApplicationRecord>,
    finalized_transactions: Vec<FinalizedTransactionRecord>,
    maximum_finalized_transaction_records: u32,
    registration: Option<crate::CutRegistrationRecord>,
    retained_work: Vec<crate::RetainedWork>,
    summary: Option<crate::CutSummaryRecord>,
    committee_members: Option<CommitteeMembers>,
    rules: tenrai_traidag::RuleSetId,
}
