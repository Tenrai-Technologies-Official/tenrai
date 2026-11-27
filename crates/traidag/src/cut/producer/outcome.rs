use crate::pos::AttendanceTransitionError;
use crate::state::{
    CutStateError, TransparentWorkExecutionError, TransparentWorkPreparationError,
    TransparentWorkReceipt,
};
use crate::{
    AttendanceError, AvailabilityAnchorError, AvailabilityQueue, AvailabilityQueueError,
    AvailabilitySelectionError, AvailabilityTransitionError, BlockStatusError, CutCandidate,
    CutTransitionProof, CutValidationError, DaaControllerError, DaaStateRecordError,
    EmissionAccountingError, EmissionError, EmissionStateRecordError, ExecutionError, ExecutionSet,
    ParentPrecommitReceipt, ParentPrecommitReceiptError, PosFinalizationError,
    PreparedPosFinalization, QueueError, RegistrationBatchError, RegistrationQueue,
    StakeExecutionContextError,
};
use tenrai_primitives::Hash384;
use thiserror::Error;

/// A candidate plus what its install needs alongside it.
#[derive(Debug, Eq, PartialEq)]
pub struct ProducedCut {
    pub candidate: CutCandidate,
    pub parent_precommit_receipt: ParentPrecommitReceipt,
    pub transition_proof: CutTransitionProof,
    pub execution_set: ExecutionSet,
    pub work_ids: Vec<Hash384>,
    pub queue: RegistrationQueue,
    pub availability_queue: AvailabilityQueue,
    pub state_nodes: Vec<(Hash384, Vec<u8>)>,
    pub state_values: Vec<(Hash384, Vec<u8>)>,
    pub emission: crate::EmissionStateRecord,
    pub accounting: crate::EmissionAccountingRecord,
    pub daa_state: crate::DaaControllerStateRecord,
    pub paid: Vec<super::settlement::PaidWork>,
    pub paid_stake: Vec<super::settlement::PaidStake>,
    /// Subsidy and fee shares credited to the staking pool.
    pub stake_income: u128,
    pub fees: super::fees::FeeSettlement,
    pub execution_receipts: Vec<TransparentWorkReceipt>,
    pub emission_transition: crate::state::PreparedEmissionTransition,
    pub finalization: PreparedPosFinalization,
    /// The private stage of this cut, when its rules run private transfers.
    pub private: Option<crate::tsp2::chain::Tsp2CutOutcome>,
    /// The private items this cut ran, as its proposal names them.
    pub private_items: crate::tsp2::cut_items::Tsp2CutItems,
    /// Their canonical bytes, which the install keeps for peers.
    pub private_item_bytes: Vec<(crate::tsp2::cut_items::Tsp2ItemId, Vec<u8>)>,
}

#[derive(Debug, Error)]
pub enum ProducedCutError {
    #[error("the private stage inputs do not fit the rules or the predecessor of this cut")]
    PrivateStageInputs,
    #[error(transparent)]
    PrivateStage(#[from] crate::tsp2::cut_transition::Tsp2CutTransitionError),
    #[error(transparent)]
    PrivateItems(#[from] crate::tsp2::cut_items::Tsp2CutItemsError),
    #[error("an ENTER spends an output the cut no longer holds, or its inputs miss its amount")]
    PrivateEnterInputs,
    #[error(
        "recipient registration funding no longer matches its unspent authorized inputs or fee"
    )]
    PrivateRegistrationFunding,
    #[error("recipient registration key publication failed: {0}")]
    PrivateRegistrationKeys(String),
    #[error("the EXIT outputs of the cut overflow")]
    PrivateExitOutputs,
    #[error("the predecessor height cannot advance")]
    HeightOverflow,
    #[error("the predecessor pacing slot cannot advance")]
    PacingSlotOverflow,
    #[error("execution is missing the header and body for a registered work block")]
    MissingWorkArtifact,
    #[error(transparent)]
    Execution(#[from] ExecutionError),
    #[error(transparent)]
    WorkPreparation(#[from] TransparentWorkPreparationError),
    #[error(transparent)]
    WorkExecution(#[from] TransparentWorkExecutionError),
    #[error(transparent)]
    State(#[from] CutStateError),
    #[error(transparent)]
    StakeContext(#[from] StakeExecutionContextError),
    #[error(transparent)]
    Registration(#[from] RegistrationBatchError),
    #[error(transparent)]
    Queue(#[from] QueueError),
    #[error(transparent)]
    AvailabilityQueue(#[from] AvailabilityQueueError),
    #[error("availability queue does not match the predecessor state")]
    AvailabilityQueueRoot,
    #[error("availability queue does not match the deterministic transition")]
    AvailabilityTransitionMismatch,
    #[error("availability certificate ID must be nonzero")]
    AvailabilityCertificateId,
    #[error("registered work does not match the deterministic availability selection")]
    AvailabilityRegistrationMismatch,
    #[error(transparent)]
    AvailabilityAnchor(#[from] AvailabilityAnchorError),
    #[error(transparent)]
    AvailabilitySelection(#[from] AvailabilitySelectionError),
    #[error(transparent)]
    AvailabilityTransition(#[from] AvailabilityTransitionError),
    #[error(transparent)]
    BlockStatus(#[from] BlockStatusError),
    #[error(transparent)]
    Emission(#[from] EmissionError),
    #[error(transparent)]
    EmissionRecord(#[from] EmissionStateRecordError),
    #[error(transparent)]
    EmissionAccounting(#[from] EmissionAccountingError),
    #[error(transparent)]
    Daa(#[from] DaaControllerError),
    #[error(transparent)]
    DaaRecord(#[from] DaaStateRecordError),
    #[error(transparent)]
    Candidate(#[from] CutValidationError),
    #[error(transparent)]
    Finalization(#[from] PosFinalizationError),
    #[error(transparent)]
    ParentPrecommitReceipt(#[from] ParentPrecommitReceiptError),
    #[error(transparent)]
    EpochState(#[from] crate::EpochStateError),
    #[error(transparent)]
    Commitment(#[from] crate::CutCommitmentError),
    #[error(transparent)]
    EmissionAccountingRecord(#[from] crate::EmissionAccountingRecordError),
    #[error(transparent)]
    Committee(#[from] crate::CommitteeError),
    #[error(transparent)]
    Priority(#[from] crate::ProposerPriorityError),
    #[error(transparent)]
    EmissionTransition(#[from] crate::state::EmissionTransitionError),
    #[error(transparent)]
    HistoricalAnchor(#[from] crate::state::HistoricalAnchorStateError),
    #[error("a ready payment names a block with no status record")]
    MissingBlockStatus,
    #[error("stake payout arithmetic overflowed")]
    StakeArithmetic,
    #[error(transparent)]
    StakePayout(#[from] crate::StakePayoutError),
    #[error("stake payout shares do not bind a frozen pool")]
    StakePayoutPoolMissing,
    #[error("stake payout shares exceed the source ruleset record limit")]
    StakePayoutRecordLimit,
    #[error("stake pool source does not match this accounting interval")]
    StakePoolSource,
    #[error("stake payout closes a different pool")]
    StakePayoutPoolMismatch,
    #[error("stake pool closure does not match this cut's income interval")]
    StakePoolCloseMismatch,
    #[error("a stake pool closing cut cannot also pay a pool")]
    StakePayoutBoundaryMix,
    #[error("slash-forfeiture records do not match this candidate")]
    SlashForfeiturePhase,
    #[error("the executed prefix belongs to another predecessor or other inputs")]
    ExecutedPrefixMismatch,
    #[error(transparent)]
    Settlement(#[from] crate::SettlementError),
    #[error(transparent)]
    PaidWorkReceipt(#[from] crate::PaidWorkReceiptError),
    #[error(transparent)]
    SettlementRecord(#[from] crate::SettlementStateRecordError),
    #[error(transparent)]
    SlashForfeitureRecord(#[from] crate::SlashForfeitureRecordError),
    #[error(transparent)]
    SettlementLimits(#[from] crate::SettlementLimitsError),
    #[error(transparent)]
    AnchorDerivation(#[from] crate::FinalizedAnchorDerivationError),
    #[error(transparent)]
    BlockStatusRecord(#[from] crate::BlockStatusRecordError),
    #[error(transparent)]
    Utxo(#[from] crate::UtxoMapError),
    #[error(transparent)]
    UtxoRecord(#[from] crate::UtxoRecordError),
    #[error(transparent)]
    PosState(#[from] crate::PosStateError),
    #[error(transparent)]
    Attendance(#[from] AttendanceError),
    #[error(transparent)]
    AttendanceTransition(#[from] AttendanceTransitionError),
    #[error("two state updates use one state-node identifier for different bytes")]
    StateNodeConflict,
    #[error(transparent)]
    ValidatorPositionIndex(#[from] crate::ValidatorPositionIndexError),
    #[error(transparent)]
    StateNodeCompaction(#[from] crate::state::StagedNodeCompactionError),
}
