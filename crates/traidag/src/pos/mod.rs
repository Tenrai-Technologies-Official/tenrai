mod admission;
mod admission_policy;
mod anchor;
mod attendance;
mod attendance_transition;
mod batch;
mod calendar;
mod epoch;
mod epoch_state;
mod evidence;
mod finalization;
mod handoff;
mod ids;
mod inactivity;
mod pending_exit;
mod position;
mod priority_transition;
mod proposer_priority;
mod release;
mod snapshot;
mod snapshot_record;
mod snapshot_validation;
mod stage;
mod state;
mod transition_proof;
mod unbonding;
mod validator;
mod validator_position_index;
mod validator_update;

/// Commits consensus-visible PoS transition rules into the profile.
pub const POS_RULES_VERSION: u16 = 3;

/// Commits the QC-attendance eligibility rules into the profile.
pub const ATTENDANCE_RULES_VERSION: u16 = 1;

/// Commits validator commission bounds and activation timing into the profile.
pub const COMMISSION_RULES_VERSION: u16 = 1;

/// Binds finalized-height evidence expiry into the launch profile.
pub const EVIDENCE_WINDOW_ENFORCEMENT: u8 = 1;

/// A validator remains eligible for two finalized daily epochs after its last proof.
pub const VALIDATOR_HEARTBEAT_GRACE_EPOCHS: u64 = 2;

/// One failed closed attendance window starts a fixed jail term.
pub const VALIDATOR_JAIL_EPOCHS: u64 = 2;

/// New validator bonds wait before they can enter a committee or earn stake rewards.
pub const VALIDATOR_ACTIVATION_DELAY_EPOCHS: u64 = 2;

pub use admission::{
    EvidenceAdmission, EvidenceVerificationContext, StakeAdmissionError, StakeRegistration,
    register_stake_operation, register_stake_operation_with_evidence,
    register_stake_operation_with_evidence_and_policy,
    register_stake_operation_with_evidence_and_policy_at_execution_epoch,
};
pub use admission_policy::{StakeAdmissionPolicy, StakeAdmissionPolicyError};
pub use anchor::{StakeAnchor, StakeAnchorError};
pub use attendance::{
    ATTENDANCE_SLOTS_PER_EPOCH, ATTENDANCE_STATE_KEY_DOMAIN, ATTENDANCE_STATE_MAP_DOMAIN,
    ATTENDANCE_STATE_UPDATE_LIMITS, ATTENDANCE_WINDOW_RECORD_BYTES,
    ATTENDANCE_WINDOW_RECORD_VERSION, AttendanceClaim, AttendanceError, AttendanceSlot,
    AttendanceState, AttendanceStateRecords, AttendanceWindow,
    EPOCH_ATTENDANCE_SUMMARY_RECORD_BYTES, EPOCH_ATTENDANCE_SUMMARY_RECORD_VERSION,
    EpochAttendanceSummary, MAX_ATTENDANCE_MEMBERS, MAX_ATTENDANCE_STATE_RECORD_BYTES,
    MIN_ATTENDANCE_SLOTS_PER_EPOCH, active_attendance_window_map_key,
    attendance_slot_at_finalized_height, latest_attendance_summary_map_key,
};
pub use attendance_transition::{
    AttendanceTransition, AttendanceTransitionError, AttendanceTransitionInput,
};
pub(crate) use batch::prepare_stake_operation;
pub use batch::{
    StakeExecutionContext, StakeExecutionContextError, StakeExecutionError, StakeNoEffect,
    StakeOutcome, StakeReceipt,
};
pub use calendar::{DayAnchor, DayCalendar};
pub use epoch::{EpochRules, EpochRulesError, EpochSnapshotLimits, EpochSnapshotLimitsError};
pub use epoch_state::{
    EPOCH_STATE_KEY_DOMAIN, EPOCH_STATE_MAP_DOMAIN, EpochSnapshotProof, EpochState,
    EpochStateError, EpochStateOverlay, EpochStateUpdate,
    MAX_EPOCH_SNAPSHOT_MEMBERSHIP_PROOF_BYTES, epoch_snapshot_map_key,
};
pub(crate) use evidence::AppliedSlash;
#[cfg(test)]
pub(crate) use evidence::verified_for_test;
pub use evidence::{
    EQUIVOCATION_EVIDENCE_DOMAIN, EvidenceCommitteeResolution, EvidenceCommitteeResolver,
    EvidenceCommitteeResolverError, EvidenceVerificationError, MAX_EQUIVOCATION_EVIDENCE_PER_CUT,
    VerifiedEquivocation, equivocation_evidence, verify_equivocation,
};
pub use finalization::{
    PosFinalizationError, PosFinalizationInput, PreparedPosFinalization, ProposerPriorityStateWrite,
};
pub use handoff::{
    HANDOFF_DESCRIPTOR_BYTES, HANDOFF_DESCRIPTOR_VERSION, HANDOFF_DOMAIN, HandoffDescriptor,
    HandoffDescriptorError, INCOMING_HANDOFF_PROOF_PREFIX_BYTES, IncomingHandoffError,
    IncomingHandoffProof, IncomingHandoffProofCodecError, MAX_HANDOFF_CERTIFICATE_BYTES,
    MAX_HANDOFF_CERTIFICATE_SIGNERS, MAX_INCOMING_HANDOFF_PROOF_BYTES, TRANSITION_DOMAIN,
};
pub use ids::{STAKE_POSITION_ID_DOMAIN, VALIDATOR_ID_DOMAIN, stake_position_id, validator_id};
pub use inactivity::{
    ValidatorInactivityError, ValidatorInactivityTransition, ValidatorInactivityUpdate,
    apply_validator_inactivity,
};
pub use pending_exit::{
    PENDING_EXIT_INDEX_DOMAIN, PENDING_EXIT_KEY_BYTES, PendingExit, PendingExitError,
    PendingExitOverlay, PendingExitQueue, PendingExitValidationLimits,
};
pub use position::{
    STAKE_POSITION_RECORD_BYTES, STAKE_POSITION_RECORD_VERSION, StakePositionError,
    StakePositionKind, StakePositionLifecycle, StakePositionRecord,
};
pub use priority_transition::{ProposerPriorityTransition, ProposerPriorityTransitionError};
pub use proposer_priority::{
    PROPOSER_PRIORITY_DOMAIN, PROPOSER_PRIORITY_ENTRY_BYTES, PROPOSER_PRIORITY_RECORD_HEADER_BYTES,
    PROPOSER_PRIORITY_RECORD_VERSION, ProposerPriorityAdvance, ProposerPriorityEntry,
    ProposerPriorityError, ProposerPriorityState,
};
pub use release::{
    StakeReleaseError, StakeReleaseTransition, StakeReleaseUpdate, queued_exit_for,
    release_retired_exit_positions,
};
pub use snapshot::{EpochSnapshot, EpochSnapshotError, EpochSnapshotOrigin, EpochSnapshotRoots};
pub use snapshot_record::{
    EPOCH_SNAPSHOT_RECORD_BYTES, EPOCH_SNAPSHOT_RECORD_VERSION, EpochSnapshotRecordError,
    GENESIS_EPOCH_SNAPSHOT_RECORD_BYTES, MAX_EPOCH_SNAPSHOT_RECORD_BYTES,
};
pub(crate) use stage::{PosStage, PosStageError, PreparedPosStageUpdate};
#[cfg(test)]
pub(crate) use state::PosMemoryNodeStore;
pub use state::{
    PosState, PosStateError, PosStateOverlay, PosStateUpdate, STAKE_STATE_MAP_DOMAIN,
    VALIDATOR_REGISTRY_MAP_DOMAIN,
};
pub use tenrai_primitives::params::staking::{
    COMMISSION_CHANGE_DELAY_EPOCHS, DEFAULT_VALIDATOR_COMMISSION_BPS,
    DELEGATOR_EQUIVOCATION_SLASH_BPS, MAX_VALIDATOR_COMMISSION_BPS, MIN_VALIDATOR_COMMISSION_BPS,
    VALIDATOR_COMMISSION_STEP_BPS, valid_validator_commission_bps,
};
pub use transition_proof::{
    CUT_TRANSITION_PROOF_HEADER_BYTES, CUT_TRANSITION_PROOF_VERSION, CutTransitionProof,
    CutTransitionProofError, MAX_CUT_TRANSITION_PROOF_BYTES,
};
pub use unbonding::{UNBONDING_SCHEDULE_BYTES, UnbondingError, UnbondingPolicy, UnbondingSchedule};
pub use validator::{
    PendingCommission, PendingConsensusKey, PendingEndpoint, VALIDATOR_RECORD_BYTES,
    VALIDATOR_RECORD_VERSION, ValidatorLifecycle, ValidatorRecord, ValidatorRecordError,
};
pub use validator_position_index::{
    VALIDATOR_POSITION_INDEX_KEY_DOMAIN, VALIDATOR_POSITION_INDEX_MAP_DOMAIN,
    VALIDATOR_POSITION_INDEX_VALUE_BYTES, ValidatorPositionIndexError,
    initial_validator_position_index_update, validator_position_index_contains,
};
pub(crate) use validator_position_index::{
    ValidatorPositionIndex, ValidatorPositionIndexUpdate,
    walk_limits as validator_position_walk_limits,
};
pub use validator_update::{
    ValidatorUpdate, ValidatorUpdateError, ValidatorUpdateTransition,
    activate_scheduled_validator_updates,
};

#[cfg(test)]
#[path = "tests/batch.rs"]
mod batch_tests;
#[cfg(test)]
#[path = "tests/capacity.rs"]
mod capacity_tests;
#[cfg(test)]
#[path = "tests/epoch_state.rs"]
mod epoch_state_tests;
#[cfg(test)]
#[path = "tests/lifecycle.rs"]
mod lifecycle_tests;
#[cfg(test)]
#[path = "tests/state.rs"]
mod state_tests;
#[cfg(test)]
mod tests;
