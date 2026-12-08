use super::{
    CommitteeMembersStoreError, ReadView, StoreError, StoreInstallLockGuard, TraiDagStore,
    install::{FINALITY_HALT_KEY, FINALITY_HALT_VALUE, FINALIZED_HEAD_KEY},
    schema::{
        self, CF_CUT, CF_CUT_HEIGHT, CF_CUT_STATE, CF_META, CF_STATE_NODE, CF_VERIFIED_FINALITY,
    },
};
use crate::{RawCertifiedCutRecord, RawCertifiedCutRecordError};
use std::sync::{Arc, TryLockError};
use tenrai_primitives::{Hash384, params::consensus::MAX_TRANSACTION_VALIDITY_CUTS};
use tenrai_traidag::{
    ActiveCommittee, AvailabilityQueue, AvailabilityQueueError, ConsensusProfile, CutCandidate,
    CutValidationError, DaaControllerState, DaaControllerStateRecord, DaaStateRecordError,
    EmissionAccounting, EmissionAccountingRecord, EmissionAccountingRecordError, EmissionState,
    EmissionStateRecord, EmissionStateRecordError, EpochSnapshot, EpochSnapshotError, EpochState,
    EpochStateError, FinalizedAnchorDerivationError, FinalizedAnchorDescriptor, FinalizedHead,
    GenesisDescriptor, ProposerPriorityError, ProposerPriorityState, QueueError, QueueLimits,
    RegistrationQueue, ResolvedFinalizedState, ResolvedFinalizedStateError, RuleSchedule,
    SettlementError, SettlementLimits, SettlementState, SettlementStateRecord,
    SettlementStateRecordError, StateCommitment, StateCommitmentError, derive_finalized_anchor,
    disabled_compute_root, entering_daa,
    ordered_index::{OrderedIndexError, OrderedIndexNodeReader},
    patricia::{MAX_VALUE_BYTES, MapError, NodeReader},
};
use thiserror::Error;

mod reader;
pub(in crate::rocks) use reader::*;
mod resolve;

const MAX_STATE_NODE_BYTES: usize = MAX_VALUE_BYTES as usize + 69;

/// The largest locally retained finality segment that a transaction may rely
/// on. This matches the consensus transaction-validity horizon.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the bounded lineage verifier is intentionally internal until the TSP-2 atomic installer consumes it"
    )
)]
pub(crate) const MAX_RETAINED_FINALIZED_LINEAGE_HOPS: u64 = MAX_TRANSACTION_VALIDITY_CUTS;

/// Identifies one state committed by a finalized cut.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FinalizedStateLocator {
    height: u64,
    cut_id: Hash384,
    state_root: Hash384,
}

/// A bounded lineage read under the install lock. Reacquire the lock and recheck
/// the durable head before installing another state.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the bounded lineage verifier is intentionally internal until the TSP-2 atomic installer consumes it"
    )
)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct VerifiedFinalizedLineage {
    ancestor: ResolvedFinalizedState,
    descendant: ResolvedFinalizedState,
}

/// A registration queue decoded and checked against its root, with the stored bytes and the
/// limits it was decoded under. The same bytes under the same root and limits decode to the same
/// queue, so a reader that reads them again skips decoding and hashing; anything else is decoded
/// and checked in full.
#[derive(Debug)]
pub(crate) struct CheckedQueue {
    root: Hash384,
    limits: QueueLimits,
    bytes: Vec<u8>,
    queue: RegistrationQueue,
}

impl TraiDagStore {
    fn checked_queue(
        &self,
        root: Hash384,
        limits: QueueLimits,
        bytes: &[u8],
    ) -> Option<RegistrationQueue> {
        let checked = self.checked_queue.lock().ok()?.clone()?;
        (checked.root == root && checked.limits == limits && checked.bytes == bytes)
            .then(|| checked.queue.clone())
    }

    fn note_checked_queue(
        &self,
        root: Hash384,
        limits: QueueLimits,
        bytes: Vec<u8>,
        queue: &RegistrationQueue,
    ) {
        let next = Arc::new(CheckedQueue {
            root,
            limits,
            bytes,
            queue: queue.clone(),
        });
        let previous = self
            .checked_queue
            .lock()
            .ok()
            .and_then(|mut slot| slot.replace(next));
        drop(previous);
    }
}

/// A validated finalized state and its authenticated node reader.
pub struct FinalizedStateView<'a> {
    store: &'a TraiDagStore,
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    resolved: ResolvedFinalizedState,
}

/// A finalized state view restricted to work-authorization data.
pub struct FinalizedWorkStateView<'a> {
    store: &'a TraiDagStore,
    resolved: ResolvedFinalizedState,
}

/// A finalized state view restricted to what a stake payout reads at a pool's source or at an
/// exit checkpoint: authenticated maps, epoch committees and the settlement record. Each is
/// checked against the state's roots as it is read, and anything missing ends the read; the
/// state's other records are neither loaded nor needed.
pub struct FinalizedStakeStateView<'a> {
    view: FinalizedStateView<'a>,
}

/// Reads immutable authenticated-map nodes without exposing the database handle.
pub struct StateNodeReader<'a> {
    store: &'a TraiDagStore,
}

#[derive(Debug, Error)]
pub enum FinalizedStateRecordError {
    #[error(transparent)]
    Storage(#[from] StoreError),
    #[error(transparent)]
    Rocks(#[from] rocksdb::Error),
    #[error("stored certified cut is invalid: {0}")]
    CertifiedCut(#[from] RawCertifiedCutRecordError),
    #[error("stored state commitment is invalid: {0}")]
    StateCommitment(#[from] StateCommitmentError),
    #[error("finalized state has no durable height index")]
    HeightMissing,
    #[error("finalized state cut does not match its durable height index")]
    HeightMismatch,
    #[error("finalized state has no durable certified-cut record")]
    CutMissing,
    #[error("finalized state has no durable verified-finality marker")]
    VerificationMissing,
    #[error("durable verified-finality marker is malformed")]
    VerificationMalformed,
    #[error("durable verified-finality marker does not match the certified cut")]
    VerificationMismatch,
    #[error("the height-zero finalized head does not match immutable genesis")]
    GenesisHeadMismatch,
    #[error("finalized state cut does not match the active network")]
    CutIdentity,
    #[error("finalized state cut has a different height")]
    CutHeight,
    #[error("finalized state cut has a different state root")]
    CutStateRoot,
    #[error("finalized state has no durable state commitment")]
    StateMissing,
    #[error("durable state commitment does not match its certified cut")]
    StateMismatch,
    #[error("durable state commitment does not match the requested root")]
    StateRoot,
    #[error("a TSP-2-disabled rule profile committed a non-disabled compute root")]
    DisabledTsp2ComputeRoot,
    #[error("stored finalized state does not form a valid resolved state: {0}")]
    Resolved(#[from] ResolvedFinalizedStateError),
}

#[derive(Debug, Error)]
pub enum FinalizedStateStoreError {
    #[error("the private state of the finalized cut does not read: {0}")]
    Tsp2State(String),
    #[error("finalized-state access is busy")]
    Busy,
    #[error("the node stops, and a walk of a whole state ends with it")]
    Stopping,
    #[error("finalized-state access lock was poisoned")]
    LockPoisoned,
    #[error("the install lock belongs to another store")]
    InstallLockMismatch,
    #[error(transparent)]
    Storage(#[from] StoreError),
    #[error(transparent)]
    Rocks(#[from] rocksdb::Error),
    #[error("the supplied consensus profile does not match the genesis descriptor")]
    ProfileIdentity,
    #[error("the durable finality-halt marker is malformed")]
    FinalityHaltMalformed,
    #[error("finality is halted after conflicting certified cuts")]
    FinalityHalted,
    #[error("the current finalized head is stale against the durable height index")]
    CurrentHeadStale,
    #[error("the current finalized head does not follow the rules of its height")]
    CurrentHeadRules,
    #[error("the requested finalized state is after the durable finalized head")]
    StateAfterHead,
    #[error("the requested state conflicts with the current finalized head")]
    CurrentHeadMismatch,
    #[error("the height-zero state locator does not match the immutable genesis head")]
    GenesisLocatorMismatch,
    #[error("the height-zero state has no durable height index")]
    GenesisHeightMissing,
    #[error("the height-zero state conflicts with its durable height index")]
    GenesisHeightMismatch,
    #[error("the height-zero state commitment is missing")]
    GenesisStateMissing,
    #[error("the height-zero state commitment is malformed: {0}")]
    GenesisState(#[from] StateCommitmentError),
    #[error("the height-zero state commitment does not match the immutable genesis head")]
    GenesisStateMismatch,
    #[error("authenticated state-node data is empty or exceeds the storage bound")]
    StateNodeBounds,
    #[error("the finalized state has no durable emission-state record")]
    EmissionStateMissing,
    #[error("the durable emission-state record does not match its committed root")]
    EmissionStateRootMismatch,
    #[error("the durable emission-state record is invalid: {0}")]
    EmissionState(#[from] EmissionStateRecordError),
    #[error("the finalized state has no durable emission-accounting record")]
    EmissionAccountingMissing,
    #[error("the durable emission-accounting record does not match its committed root")]
    EmissionAccountingRootMismatch,
    #[error("the durable emission-accounting record is invalid: {0}")]
    EmissionAccounting(#[from] EmissionAccountingRecordError),
    #[error("the finalized state has no durable DAA-controller record")]
    DaaStateMissing,
    #[error("the durable DAA-controller record does not match its committed root")]
    DaaStateRootMismatch,
    #[error("the durable DAA-controller record is invalid: {0}")]
    DaaState(#[from] DaaStateRecordError),
    #[error("the durable DAA-controller record does not match the active profile")]
    DaaStateProfileMismatch,
    #[error("the finalized state has no durable registration queue")]
    RegistrationQueueMissing,
    #[error("the durable registration queue does not match its committed root")]
    RegistrationQueueRootMismatch,
    #[error("the durable registration queue is invalid: {0}")]
    RegistrationQueue(#[from] QueueError),
    #[error("the finalized state has no durable availability queue")]
    AvailabilityQueueMissing,
    #[error("the durable availability queue does not match its committed root")]
    AvailabilityQueueRootMismatch,
    #[error("the durable availability queue is invalid: {0}")]
    AvailabilityQueue(#[from] AvailabilityQueueError),
    #[error("the finalized state has no durable settlement-state record")]
    SettlementStateMissing,
    #[error("the durable settlement-state record does not match its committed root")]
    SettlementStateRootMismatch,
    #[error("the durable settlement-state record is invalid: {0}")]
    SettlementStateRecord(#[from] SettlementStateRecordError),
    #[error("the durable settlement state is invalid: {0}")]
    SettlementState(#[from] SettlementError),
    #[error("the finalized epoch state has no snapshot for the requested epoch")]
    EpochSnapshotMissing,
    #[error("the finalized height cannot advance to a successor")]
    SuccessorHeightOverflow,
    #[error("the finalized state has no durable proposer-priority record")]
    ProposerPriorityStateMissing,
    #[error("the durable proposer-priority record does not match its committed root")]
    ProposerPriorityStateRootMismatch,
    #[error("the durable proposer-priority state is invalid: {0}")]
    ProposerPriorityState(#[from] ProposerPriorityError),
    #[error("the finalized epoch state is invalid: {0}")]
    EpochState(#[from] EpochStateError),
    #[error("the active epoch snapshot is invalid: {0}")]
    EpochSnapshot(#[from] EpochSnapshotError),
    #[error(transparent)]
    CommitteeMembers(#[from] CommitteeMembersStoreError),
    #[error("finalized-state record validation failed: {0}")]
    Record(#[from] FinalizedStateRecordError),
    #[error("resolved finalized state is invalid: {0}")]
    Resolved(#[from] ResolvedFinalizedStateError),
}

/// Failure to establish retained finality from locally verified cut records.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the bounded lineage verifier is intentionally internal until the TSP-2 atomic installer consumes it"
    )
)]
#[derive(Debug, Error)]
pub(crate) enum FinalizedLineageStoreError {
    #[error("finalized-lineage access lock was poisoned")]
    LockPoisoned,
    #[error("the finalized-lineage install lock belongs to a different store")]
    InstallLockMismatch,
    #[error(
        "the finalized-lineage ancestor at height {ancestor_height} is after descendant height {descendant_height}"
    )]
    AncestorAfterDescendant {
        ancestor_height: u64,
        descendant_height: u64,
    },
    #[error(
        "the finalized-lineage span from height {ancestor_height} to {descendant_height} exceeds its {maximum_hops}-cut limit"
    )]
    SpanExceedsLimit {
        ancestor_height: u64,
        descendant_height: u64,
        maximum_hops: u64,
    },
    #[error("the finalized-lineage descendant is not the current durable finalized head")]
    DescendantNotCurrent,
    #[error("the finalized lineage does not form a successor at height {height}: {source}")]
    NonSuccessor {
        height: u64,
        #[source]
        source: CutValidationError,
    },
    #[error(transparent)]
    State(#[from] FinalizedStateStoreError),
}

#[derive(Debug, Error)]
pub enum FinalizedAnchorStoreError {
    #[error("finalized-anchor access lock was poisoned")]
    LockPoisoned,
    #[error("the requested finalized anchor is not retained")]
    AnchorMissing,
    #[error(transparent)]
    State(#[from] FinalizedStateStoreError),
    #[error(transparent)]
    History(#[from] crate::HistoryError),
    #[error(transparent)]
    Derivation(#[from] FinalizedAnchorDerivationError),
}

impl FinalizedStateLocator {
    pub const fn new(height: u64, cut_id: Hash384, state_root: Hash384) -> Self {
        Self {
            height,
            cut_id,
            state_root,
        }
    }

    pub const fn height(self) -> u64 {
        self.height
    }

    pub const fn cut_id(self) -> Hash384 {
        self.cut_id
    }

    pub const fn state_root(self) -> Hash384 {
        self.state_root
    }
}

impl VerifiedFinalizedLineage {
    /// The older finalized state authenticated by this segment.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "the bounded lineage verifier is intentionally internal until the TSP-2 atomic installer consumes it"
        )
    )]
    pub(crate) const fn ancestor(self) -> ResolvedFinalizedState {
        self.ancestor
    }

    /// The newer finalized state authenticated by this segment.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "the bounded lineage verifier is intentionally internal until the TSP-2 atomic installer consumes it"
        )
    )]
    pub(crate) const fn descendant(self) -> ResolvedFinalizedState {
        self.descendant
    }

    /// Number of finalized successor links in this segment.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "the bounded lineage verifier is intentionally internal until the TSP-2 atomic installer consumes it"
        )
    )]
    pub(crate) const fn hops(self) -> u64 {
        self.descendant
            .head()
            .height()
            .saturating_sub(self.ancestor.head().height())
    }
}
