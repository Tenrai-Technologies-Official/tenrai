use crate::{
    CommitteeLimits, ConsensusProfile, EpochRules, EpochRulesError, EpochSnapshotLimits,
    EvidenceVerificationError, PaymentFee, PaymentRules, UnbondingPolicy, UtxoMapError,
    ValidatorUpdateError,
};
use tenrai_primitives::{Hash384, params::rule_set::RuleSetParameters};
use thiserror::Error;

/// Immutable context for native stake operations in one finalized cut.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StakeExecutionContext {
    rules: PaymentRules,
    finalized_height: u64,
    pub(super) unbonding: super::super::UnbondingPolicy,
    pub(super) stake_admission: super::super::StakeAdmissionPolicy,
    pub(super) committee: CommitteeLimits,
    pub(super) epoch_rules: EpochRules,
    pub(super) pending_key_activation_epoch: u64,
    pub(super) pending_commission_activation_epoch: u64,
    pub(super) validator_activation_epoch: u64,
    pub(super) epoch_snapshot_limits: EpochSnapshotLimits,
    pub(super) rule_set: RuleSetParameters,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum StakeExecutionContextError {
    #[error(transparent)]
    Epoch(#[from] EpochRulesError),
}

struct StakeRules {
    unbonding: UnbondingPolicy,
    stake_admission: super::super::StakeAdmissionPolicy,
    committee: CommitteeLimits,
    epoch: EpochRules,
    epoch_snapshot_limits: EpochSnapshotLimits,
    rule_set: RuleSetParameters,
}

#[cfg(test)]
impl StakeRules {
    fn for_test(
        unbonding: UnbondingPolicy,
        epoch: EpochRules,
        epoch_snapshot_limits: EpochSnapshotLimits,
    ) -> Self {
        Self {
            unbonding,
            stake_admission: super::super::StakeAdmissionPolicy::permissive_for_test(),
            committee: CommitteeLimits {
                max_active_validators: epoch_snapshot_limits.max_validator_records(),
                required_coverage_bps: 10_000,
            },
            epoch,
            epoch_snapshot_limits,
            rule_set: RuleSetParameters::v1(),
        }
    }
}

impl StakeExecutionContext {
    pub fn from_profile(
        profile: ConsensusProfile,
        finalized_height: u64,
    ) -> Result<Self, StakeExecutionContextError> {
        Self::from_parts(
            PaymentRules::from_execution_rules(profile.execution_rules()),
            finalized_height,
            StakeRules {
                unbonding: profile.unbonding_policy(),
                stake_admission: profile.stake_admission_policy(),
                committee: profile.committee_limits(),
                epoch: profile.epoch_rules(),
                epoch_snapshot_limits: profile.epoch_snapshot_limits(),
                rule_set: profile.rule_set_parameters(),
            },
        )
    }

    #[cfg(test)]
    pub(crate) fn for_test(
        rules: PaymentRules,
        finalized_height: u64,
        unbonding: UnbondingPolicy,
        epoch: EpochRules,
        epoch_snapshot_limits: EpochSnapshotLimits,
    ) -> Result<Self, StakeExecutionContextError> {
        Self::from_parts(
            rules,
            finalized_height,
            StakeRules::for_test(unbonding, epoch, epoch_snapshot_limits),
        )
    }

    #[cfg(test)]
    pub(crate) fn for_test_with_stake_admission(
        rules: PaymentRules,
        finalized_height: u64,
        unbonding: UnbondingPolicy,
        stake_admission: super::super::StakeAdmissionPolicy,
        epoch: EpochRules,
        epoch_snapshot_limits: EpochSnapshotLimits,
    ) -> Result<Self, StakeExecutionContextError> {
        Self::from_parts(
            rules,
            finalized_height,
            StakeRules {
                stake_admission,
                ..StakeRules::for_test(unbonding, epoch, epoch_snapshot_limits)
            },
        )
    }

    #[cfg(test)]
    pub(crate) fn for_test_with_committee(
        rules: PaymentRules,
        finalized_height: u64,
        unbonding: UnbondingPolicy,
        epoch: EpochRules,
        epoch_snapshot_limits: EpochSnapshotLimits,
        committee: CommitteeLimits,
    ) -> Result<Self, StakeExecutionContextError> {
        Self::from_parts(
            rules,
            finalized_height,
            StakeRules {
                committee,
                ..StakeRules::for_test(unbonding, epoch, epoch_snapshot_limits)
            },
        )
    }

    fn from_parts(
        rules: PaymentRules,
        finalized_height: u64,
        stake: StakeRules,
    ) -> Result<Self, StakeExecutionContextError> {
        let StakeRules {
            unbonding,
            stake_admission,
            committee,
            epoch,
            epoch_snapshot_limits,
            rule_set,
        } = stake;
        let pending_key_activation_epoch = epoch.rotation_activation_epoch(finalized_height)?;
        let pending_commission_activation_epoch =
            epoch.commission_activation_epoch(finalized_height)?;
        let validator_activation_epoch = epoch.validator_activation_epoch(finalized_height)?;
        Ok(Self {
            rules,
            finalized_height,
            unbonding,
            stake_admission,
            committee,
            epoch_rules: epoch,
            pending_key_activation_epoch,
            pending_commission_activation_epoch,
            validator_activation_epoch,
            epoch_snapshot_limits,
            rule_set,
        })
    }

    pub const fn rules(self) -> PaymentRules {
        self.rules
    }

    pub const fn finalized_height(self) -> u64 {
        self.finalized_height
    }

    pub fn current_epoch(self) -> u64 {
        self.epoch_rules
            .epoch_at_finalized_height(self.finalized_height)
    }

    pub const fn pending_key_activation_epoch(self) -> u64 {
        self.pending_key_activation_epoch
    }

    /// Endpoint updates use the same delayed validator-update boundary.
    pub const fn pending_endpoint_activation_epoch(self) -> u64 {
        self.pending_key_activation_epoch
    }

    pub const fn pending_commission_activation_epoch(self) -> u64 {
        self.pending_commission_activation_epoch
    }

    pub const fn validator_activation_epoch(self) -> u64 {
        self.validator_activation_epoch
    }

    pub(crate) fn matches_profile(self, profile: ConsensusProfile) -> bool {
        self.rules == PaymentRules::from_execution_rules(profile.execution_rules())
            && self.unbonding == profile.unbonding_policy()
            && self.stake_admission == profile.stake_admission_policy()
            && self.committee == profile.committee_limits()
            && self.epoch_rules == profile.epoch_rules()
            && self.epoch_snapshot_limits == profile.epoch_snapshot_limits()
            && self.rule_set == profile.rule_set_parameters()
    }

    pub const fn max_validator_records(self) -> u32 {
        self.epoch_snapshot_limits.max_validator_records()
    }

    pub const fn max_positions_per_validator(self) -> u32 {
        self.epoch_snapshot_limits.max_positions_per_validator()
    }

    pub const fn max_stake_positions(self) -> u32 {
        self.epoch_snapshot_limits.max_stake_positions()
    }

    pub const fn rule_set_parameters(self) -> RuleSetParameters {
        self.rule_set
    }

    pub(crate) const fn stake_admission_policy(self) -> super::super::StakeAdmissionPolicy {
        self.stake_admission
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StakeNoEffect {
    DuplicateCanonical,
    InputUnavailable,
    OutsideValidityInterval,
    StateChanged,
    EvidenceLimit,
    EvidenceOutsideWindow,
}

impl StakeNoEffect {
    pub const fn code(self) -> u8 {
        match self {
            Self::DuplicateCanonical => 1,
            Self::InputUnavailable => 2,
            Self::OutsideValidityInterval => 3,
            Self::StateChanged => 4,
            Self::EvidenceLimit => 5,
            Self::EvidenceOutsideWindow => 6,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StakeOutcome {
    Applied(PaymentFee),
    NoEffect(StakeNoEffect),
}

impl StakeOutcome {
    pub const fn code(self) -> u8 {
        match self {
            Self::Applied(_) => 0,
            Self::NoEffect(reason) => reason.code(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StakeReceipt {
    pub(super) transaction_id: Hash384,
    pub(super) outcome: StakeOutcome,
}

impl StakeReceipt {
    pub(crate) const fn applied(transaction_id: Hash384, fee: PaymentFee) -> Self {
        Self {
            transaction_id,
            outcome: StakeOutcome::Applied(fee),
        }
    }

    pub(crate) const fn no_effect(transaction_id: Hash384, reason: StakeNoEffect) -> Self {
        Self {
            transaction_id,
            outcome: StakeOutcome::NoEffect(reason),
        }
    }

    pub const fn transaction_id(self) -> Hash384 {
        self.transaction_id
    }

    pub const fn outcome(self) -> StakeOutcome {
        self.outcome
    }
}

#[derive(Debug, Error)]
pub enum StakeExecutionError {
    #[error("stake registration belongs to another execution profile")]
    ContextMismatch,
    #[error("the inputs of a private ENTER are executed only by the private lane")]
    PrivateEnterTransaction,
    #[error("stake registration does not match the resolved work anchor")]
    AnchorMismatch,
    #[error("stake batch has inconsistent staged update counts")]
    UpdateCount,
    #[error("stake batch does not start at its declared state roots")]
    UpdateBaseRoot,
    #[error("stake batch final roots do not match its staged updates")]
    UpdateRoot,
    #[error("a staged UTXO node conflicts with an existing node ID")]
    UtxoNodeConflict,
    #[error("a staged UTXO input disappeared before it was consumed")]
    UtxoInputUnavailable,
    #[error("transaction output index is outside the canonical range")]
    OutputIndexOverflow,
    #[error("a staged PoS node conflicts with an existing node ID")]
    PosNodeConflict,
    #[error("validator-position index state transition is inconsistent")]
    ValidatorPositionIndexState,
    #[error("state node content conflicts with an existing address")]
    StateNodeConflict,
    #[error(transparent)]
    Utxo(#[from] UtxoMapError),
    #[error(transparent)]
    Validator(#[from] super::super::ValidatorRecordError),
    #[error(transparent)]
    Position(#[from] super::super::StakePositionError),
    #[error(transparent)]
    ValidatorPositionIndex(#[from] super::super::ValidatorPositionIndexError),
    #[error(transparent)]
    Context(#[from] StakeExecutionContextError),
    #[error(transparent)]
    PosState(#[from] super::super::PosStateError),
    #[error(transparent)]
    StakeRelease(#[from] super::super::StakeReleaseError),
    #[error(transparent)]
    ValidatorUpdate(#[from] ValidatorUpdateError),
    #[error(transparent)]
    ValidatorInactivity(#[from] super::super::ValidatorInactivityError),
    #[error("stake fee aggregate arithmetic overflowed")]
    FeeOverflow,
    #[error("stake transaction output value arithmetic overflowed")]
    OutputValueOverflow,
    #[error("slash principal accounting overflowed")]
    SlashArithmetic,
    #[error("the fixed evidence-operation cap overflowed")]
    EvidenceLimit,
    #[error(transparent)]
    Evidence(#[from] EvidenceVerificationError),
}
