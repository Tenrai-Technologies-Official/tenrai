use crate::tsp2::Tsp2ConsensusParams;
use crate::{
    AdmissionCapacityProfile, AvailabilityBatchLimits, AvailabilityQueueLimits,
    AvailabilityQueueLimitsError, CommitteeLimits, DaaParameters, DayAnchor, DayCalendar,
    EmissionError, EmissionPolicy, EpochRules, EpochRulesError, EpochSnapshotLimits,
    ExecutionLimits, ExecutionRules, ExecutionRulesError, LedgerRulesError, MaximumSingleBlock,
    OperatingWorkProfile, QueueLimits, RateProfileError, StakeAdmissionPolicy,
    StakeAdmissionPolicyError, UnbondingError, UnbondingPolicy,
};
use tenrai_primitives::{
    Hash384,
    params::{
        consensus,
        rule_set::{RuleSetFormat, RuleSetParameters, RuleSetParametersError},
    },
    sha384_domain_hash,
};
use thiserror::Error;

mod validation;
use validation::*;

pub const CONSENSUS_PROFILE_DOMAIN: &[u8] = b"TRAI_CONSENSUS_PROFILE_V1";
pub const REGISTRATION_WINDOW_VERSION: u16 = 1;

pub mod canonical;
pub mod schedule;

pub use canonical::NetworkIdentity;
pub use schedule::{
    RULE_SCHEDULE_DOMAIN, RuleSchedule, RuleScheduleError, RulesAnnouncement, RulesRelation,
    Upgrade,
};

/// Rule set identifier committed by a cut.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct RuleSetId {
    pub protocol_version: u16,
    pub params_hash: Hash384,
}

/// Immutable consensus configuration selected by the genesis head.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConsensusProfile {
    execution_rules: ExecutionRules,
    operating_work: OperatingWorkProfile,
    daa: DaaParameters,
    admission: AdmissionCapacityProfile,
    queue: QueueLimits,
    execution: ExecutionLimits,
    committee: CommitteeLimits,
    emission: EmissionPolicy,
    stake_admission: StakeAdmissionPolicy,
    unbonding: UnbondingPolicy,
    epoch: EpochRules,
    epoch_snapshot: EpochSnapshotLimits,
    rule_set: RuleSetParameters,
    tsp2: Tsp2ConsensusParams,
    registration_window_version: u16,
    controller_segment_id: Hash384,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum ConsensusProfileError {
    #[error("DAA target rate does not match the operating work profile")]
    DaaRate,
    #[error("DAA half-life does not match the operating work profile")]
    DaaHalfLife,
    #[error("registration block cap does not match the operating work profile")]
    RegistrationBlockCap,
    #[error("execution block cap does not match the operating work profile")]
    ExecutionBlockCap,
    #[error("registration batch resources cannot hold the nominal work batch")]
    RegistrationResourceCapacity,
    #[error("execution batch resources cannot hold the nominal work batch")]
    ExecutionResourceCapacity,
    #[error("nominal work-batch resource arithmetic overflowed")]
    WorkBatchCapacityArithmetic,
    #[error("queue limits do not match the admission profile")]
    QueueLimits,
    #[error("execution limits must be positive")]
    ExecutionLimits,
    #[error("maximum work-block resources do not match the active work rules")]
    MaximumBlockLimits,
    #[error("public networks require the fixed work-resource envelope")]
    PublicWorkEnvelope,
    #[error("committee active-validator limit must be positive")]
    CommitteeLimit,
    #[error("committee active-validator limit exceeds the epoch registry bound")]
    CommitteeSnapshotLimit,
    #[error("stake payout capacity cannot drain one frozen pool before the next close")]
    StakePayoutCapacity,
    #[error("one validator can hold more positions than one payout group can settle")]
    ValidatorPayoutGroupCapacity,
    #[error("slash-forfeiture retention exceeds the authenticated capacity")]
    SlashForfeitureCapacity,
    #[error("unbonding delay does not cover the exposure and settlement windows")]
    UnbondingSafetyWindow,
    #[error("evidence window cannot drain the live validator set")]
    EvidenceWindowCapacity,
    #[error("committee coverage must be between one and ten thousand basis points")]
    CommitteeCoverage,
    #[error("public networks require the pinned active-validator count")]
    PublicCommitteeSize,
    #[error("public networks require the pinned committee coverage")]
    PublicCommitteeCoverage,
    #[error("public networks require the fixed stake admission floors")]
    PublicStakeAdmission,
    #[error("the selected rule-set format is not implemented")]
    RuleSetFormat,
    #[error(transparent)]
    RuleSet(#[from] RuleSetParametersError),
    #[error("a public network runs private transfers only as its genesis set does")]
    Tsp2ActivationUnavailable,
    #[error("mainnet requires the operating work profile of its params")]
    MainnetOperatingProfile,
    #[error("testnet requires the operating work profile of its params")]
    TestnetOperatingProfile,
    #[error("testnet100 requires the operating work profile of its params")]
    Testnet100OperatingProfile,
    #[error("development requires the operating work profile of its params")]
    DevelopmentOperatingProfile,
    #[error("emission interval does not match the operating work profile")]
    EmissionInterval,
    #[error("emission policy does not match the selected rule set")]
    EmissionRuleSet,
    #[error("registration window version 1 is required")]
    RegistrationWindowVersion,
    #[error("controller segment ID must not be zero")]
    ZeroControllerSegment,
    #[error("the operating registration window does not match the DAA controller")]
    RegistrationWindow,
    #[error(transparent)]
    Unbonding(#[from] UnbondingError),
    #[error(transparent)]
    StakeAdmission(#[from] StakeAdmissionPolicyError),
    #[error(transparent)]
    Epoch(#[from] EpochRulesError),
    #[error(transparent)]
    WorkRate(#[from] RateProfileError),
    #[error(transparent)]
    Admission(#[from] crate::CapacityProfileError),
    #[error(transparent)]
    AvailabilityQueue(#[from] AvailabilityQueueLimitsError),
    #[error(transparent)]
    Emission(#[from] EmissionError),
    #[error(transparent)]
    Ledger(#[from] LedgerRulesError),
    #[error(transparent)]
    ExecutionRules(#[from] ExecutionRulesError),
}

impl ConsensusProfile {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        execution_rules: ExecutionRules,
        operating_work: OperatingWorkProfile,
        daa: DaaParameters,
        admission: AdmissionCapacityProfile,
        queue: QueueLimits,
        execution: ExecutionLimits,
        committee: CommitteeLimits,
        emission: EmissionPolicy,
        registration_window_version: u16,
        controller_segment_id: Hash384,
    ) -> Result<Self, ConsensusProfileError> {
        Self::new_with_stake_admission_and_rule_set(
            execution_rules,
            operating_work,
            daa,
            admission,
            queue,
            execution,
            committee,
            emission,
            StakeAdmissionPolicy::tenrai(),
            RuleSetParameters::v1().for_committee(committee.max_active_validators),
            registration_window_version,
            controller_segment_id,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_stake_admission(
        execution_rules: ExecutionRules,
        operating_work: OperatingWorkProfile,
        daa: DaaParameters,
        admission: AdmissionCapacityProfile,
        queue: QueueLimits,
        execution: ExecutionLimits,
        committee: CommitteeLimits,
        emission: EmissionPolicy,
        stake_admission: StakeAdmissionPolicy,
        registration_window_version: u16,
        controller_segment_id: Hash384,
    ) -> Result<Self, ConsensusProfileError> {
        Self::new_with_stake_admission_and_rule_set(
            execution_rules,
            operating_work,
            daa,
            admission,
            queue,
            execution,
            committee,
            emission,
            stake_admission,
            RuleSetParameters::v1().for_committee(committee.max_active_validators),
            registration_window_version,
            controller_segment_id,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_rule_set(
        execution_rules: ExecutionRules,
        operating_work: OperatingWorkProfile,
        daa: DaaParameters,
        admission: AdmissionCapacityProfile,
        queue: QueueLimits,
        execution: ExecutionLimits,
        committee: CommitteeLimits,
        emission: EmissionPolicy,
        rule_set: RuleSetParameters,
        registration_window_version: u16,
        controller_segment_id: Hash384,
    ) -> Result<Self, ConsensusProfileError> {
        let stake_admission = StakeAdmissionPolicy::from_rule_set(rule_set)?;
        Self::new_with_stake_admission_and_rule_set(
            execution_rules,
            operating_work,
            daa,
            admission,
            queue,
            execution,
            committee,
            emission,
            stake_admission,
            rule_set,
            registration_window_version,
            controller_segment_id,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_stake_admission_and_rule_set(
        execution_rules: ExecutionRules,
        operating_work: OperatingWorkProfile,
        daa: DaaParameters,
        admission: AdmissionCapacityProfile,
        queue: QueueLimits,
        execution: ExecutionLimits,
        committee: CommitteeLimits,
        emission: EmissionPolicy,
        stake_admission: StakeAdmissionPolicy,
        rule_set: RuleSetParameters,
        registration_window_version: u16,
        controller_segment_id: Hash384,
    ) -> Result<Self, ConsensusProfileError> {
        rule_set.validate()?;
        if rule_set != RuleSetParameters::v1().for_committee(committee.max_active_validators) {
            return Err(ConsensusProfileError::CommitteeSnapshotLimit);
        }
        if rule_set.format() != RuleSetFormat::V1 {
            return Err(ConsensusProfileError::RuleSetFormat);
        }
        admission.validate()?;
        AvailabilityQueueLimits::from_admission(admission)?;
        stake_admission.validate()?;
        let network = execution_rules.network();
        let expected_stake_admission = StakeAdmissionPolicy::from_rule_set(rule_set)?;
        if network != crate::Network::Development && stake_admission != expected_stake_admission {
            return Err(ConsensusProfileError::PublicStakeAdmission);
        }
        validate_network_profile(network, operating_work)?;
        validate_public_work_envelope(network, execution_rules)?;
        operating_work.validate_timing()?;
        let expected = operating_work.expected_work_per_cut()?;
        if daa.target_count_numerator() != expected.numerator()
            || daa.target_count_denominator() != expected.denominator()
        {
            return Err(ConsensusProfileError::DaaRate);
        }
        if daa.half_life_blocks() != operating_work.daa_half_life_work_blocks() {
            return Err(ConsensusProfileError::DaaHalfLife);
        }
        let daily_cuts = operating_work.accounting_interval_cuts();
        if emission.reduction_interval_heights() != daily_cuts {
            return Err(ConsensusProfileError::EmissionInterval);
        }
        if emission != EmissionPolicy::from_rule_set(daily_cuts, rule_set)? {
            return Err(ConsensusProfileError::EmissionRuleSet);
        }
        if admission.registration_limits().blocks != operating_work.registration_block_cap() {
            return Err(ConsensusProfileError::RegistrationBlockCap);
        }
        if execution.max_blocks != operating_work.execution_block_cap() {
            return Err(ConsensusProfileError::ExecutionBlockCap);
        }
        if network != crate::Network::Development {
            operating_work.validate_capacity(
                execution_rules.work_body().max_transactions,
                admission.registration_limits().blocks,
                execution.max_blocks,
            )?;
        }
        if queue.max_entries != admission.queue_limits().blocks
            || queue.max_encoded_bytes != admission.queue_limits().encoded_bytes
        {
            return Err(ConsensusProfileError::QueueLimits);
        }
        if execution.max_blocks == 0
            || execution.max_encoded_bytes == 0
            || execution.max_logical_mass == 0
            || execution.max_authorizations == 0
        {
            return Err(ConsensusProfileError::ExecutionLimits);
        }
        validate_maximum_block_limits(execution_rules, admission.maximum_block())?;
        validate_work_batch_capacity(operating_work, admission, execution)?;
        if committee.max_active_validators == 0 {
            return Err(ConsensusProfileError::CommitteeSnapshotLimit);
        }
        if committee.required_coverage_bps == 0 || committee.required_coverage_bps > 10_000 {
            return Err(ConsensusProfileError::CommitteeCoverage);
        }
        validate_public_committee(network, execution_rules.protocol_version(), committee)?;
        if registration_window_version != REGISTRATION_WINDOW_VERSION {
            return Err(ConsensusProfileError::RegistrationWindowVersion);
        }
        if controller_segment_id == Hash384::ZERO {
            return Err(ConsensusProfileError::ZeroControllerSegment);
        }
        if operating_work.registration_window_heights() != consensus::REGISTRATION_WINDOW_HEIGHTS {
            return Err(ConsensusProfileError::RegistrationWindow);
        }
        let epoch_snapshot = EpochSnapshotLimits::from_rule_set(rule_set)
            .map_err(|_| ConsensusProfileError::CommitteeSnapshotLimit)?;
        let epoch = EpochRules::new_with_activation_delays(
            daily_cuts,
            rule_set.key_rotation_delay_epochs(),
            rule_set.commission_change_delay_epochs(),
            rule_set.validator_activation_delay_epochs(),
        )?;
        let unbonding = UnbondingPolicy::from_days(daily_cuts, rule_set.unbonding_days())?;
        validate_stake_payout_capacity(operating_work, epoch_snapshot, rule_set)?;
        validate_unbonding_safety(unbonding, epoch, operating_work, epoch_snapshot, rule_set)?;
        crate::slash_forfeiture_retention_cuts_with_rules(
            operating_work.accounting_interval_cuts(),
            epoch_snapshot.max_stake_positions(),
            epoch_snapshot.max_positions_per_validator(),
            rule_set,
        )
        .map_err(|_| ConsensusProfileError::SlashForfeitureCapacity)?;
        if committee.max_active_validators > epoch_snapshot.max_validator_records() {
            return Err(ConsensusProfileError::CommitteeLimit);
        }

        Ok(Self {
            execution_rules,
            operating_work,
            daa,
            admission,
            queue,
            execution,
            committee,
            emission,
            stake_admission,
            unbonding,
            epoch,
            epoch_snapshot,
            rule_set,
            tsp2: Tsp2ConsensusParams::disabled(),
            registration_window_version,
            controller_segment_id,
        })
    }

    pub const fn execution_rules(self) -> ExecutionRules {
        self.execution_rules
    }

    pub const fn operating_work(self) -> OperatingWorkProfile {
        self.operating_work
    }

    pub const fn daa(self) -> DaaParameters {
        self.daa
    }

    pub const fn admission(self) -> AdmissionCapacityProfile {
        self.admission
    }

    pub const fn queue_limits(self) -> QueueLimits {
        self.queue
    }

    pub fn availability_queue_limits(self) -> AvailabilityQueueLimits {
        AvailabilityQueueLimits::from_admission(self.admission)
            .expect("consensus profile validates availability queue capacity")
    }

    /// Resource envelope for availability admitted by one certified cut.
    pub const fn availability_batch_limits(self) -> AvailabilityBatchLimits {
        let registration = self.admission.registration_limits();
        AvailabilityBatchLimits {
            max_entries: registration.blocks,
            max_encoded_bytes: registration.encoded_bytes,
            max_logical_mass: registration.logical_mass,
            max_authorizations: registration.authorizations,
        }
    }

    pub const fn execution_limits(self) -> ExecutionLimits {
        self.execution
    }

    pub const fn committee_limits(self) -> CommitteeLimits {
        self.committee
    }

    pub const fn emission(self) -> EmissionPolicy {
        self.emission
    }

    pub const fn stake_admission_policy(self) -> StakeAdmissionPolicy {
        self.stake_admission
    }

    pub const fn unbonding_policy(self) -> UnbondingPolicy {
        self.unbonding
    }

    pub const fn epoch_rules(self) -> EpochRules {
        self.epoch
    }

    /// The days of the chain: epochs begin on them, emission and accounting intervals end on them.
    pub const fn days(self) -> DayCalendar {
        self.epoch.days()
    }

    /// The same profile as one rule set of a schedule: it counts on the chain's calendar and
    /// takes the transactions of the rule sets before it.
    pub(crate) const fn in_schedule(
        self,
        own: DayAnchor,
        all: &'static [DayAnchor],
        earlier_transactions: &'static [crate::TransactionEra],
    ) -> Self {
        let epoch = self.epoch.in_schedule(own, all);
        Self {
            epoch,
            emission: self.emission.in_schedule(epoch.days()),
            execution_rules: self.execution_rules.after(earlier_transactions),
            ..self
        }
    }

    /// The same limits for the work of another rule set: its blocks register against their own
    /// difficulty segment and never against the one before.
    pub(crate) const fn with_work_identity(
        self,
        controller_segment_id: Hash384,
        registration_profile_id: Hash384,
    ) -> Self {
        Self {
            controller_segment_id,
            admission: self.admission.with_profile_id(registration_profile_id),
            ..self
        }
    }

    pub const fn epoch_snapshot_limits(self) -> EpochSnapshotLimits {
        self.epoch_snapshot
    }

    pub const fn rule_set_parameters(self) -> RuleSetParameters {
        self.rule_set
    }

    /// The exact TSP-2 parameter commitment.
    pub const fn tsp2_parameters(self) -> Tsp2ConsensusParams {
        self.tsp2
    }
}

#[cfg(test)]
mod tests;
