use thiserror::Error;

/// Fixed record layout for a rule set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum RuleSetFormat {
    V1 = 1,
}

impl RuleSetFormat {
    pub const fn version(self) -> u16 {
        self as u16
    }
}

/// Immutable native PoS, settlement, attendance, and emission rules.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RuleSetParameters {
    format: RuleSetFormat,
    pos_rules_version: u16,
    attendance_rules_version: u16,
    commission_rules_version: u16,
    settlement_rules_version: u16,
    settlement_limits_version: u16,
    evidence_window_enforcement: u8,
    minimum_self_bond_atoms: u128,
    minimum_delegation_atoms: u128,
    unbonding_days: u64,
    key_rotation_delay_epochs: u64,
    commission_change_delay_epochs: u64,
    validator_activation_delay_epochs: u64,
    validator_heartbeat_grace_epochs: u64,
    validator_jail_epochs: u64,
    minimum_validator_commission_bps: u16,
    maximum_validator_commission_bps: u16,
    validator_commission_step_bps: u16,
    delegator_equivocation_slash_bps: u16,
    max_validator_records: u32,
    max_stake_positions: u32,
    max_epoch_state_nodes: u32,
    max_stake_releases_per_cut: u32,
    max_stake_payout_records: u32,
    max_open_settlement_anchors: u64,
    max_active_slash_forfeitures: u32,
    max_slash_forfeiture_retirements_per_cut: u32,
    slash_forfeiture_retention_margin_cuts: u64,
    max_equivocation_evidence_per_cut: u8,
    attendance_slots_per_epoch: u16,
    minimum_attendance_slots_per_epoch: u16,
    maximum_attendance_members: u16,
    total_supply_atoms: u128,
    developer_allocation_atoms: u128,
    emission_budget_atoms: u128,
    reduction_numerator: u128,
    reduction_denominator: u128,
    work_share_numerator: u128,
    stake_share_numerator: u128,
    share_denominator: u128,
}

impl RuleSetParameters {
    /// First-release consensus rules.
    pub const fn v1() -> Self {
        Self {
            format: RuleSetFormat::V1,
            pos_rules_version: 3,
            attendance_rules_version: 1,
            commission_rules_version: 1,
            settlement_rules_version: 3,
            settlement_limits_version: 1,
            evidence_window_enforcement: 1,
            minimum_self_bond_atoms: 10_000_000_000_000,
            minimum_delegation_atoms: 100_000_000_000,
            unbonding_days: 10,
            key_rotation_delay_epochs: 2,
            commission_change_delay_epochs: 14,
            validator_activation_delay_epochs: 2,
            validator_heartbeat_grace_epochs: 2,
            validator_jail_epochs: 2,
            minimum_validator_commission_bps: 0,
            maximum_validator_commission_bps: 1_000,
            validator_commission_step_bps: 10,
            delegator_equivocation_slash_bps: 1_000,
            max_validator_records: 256,
            max_stake_positions: 65_536,
            max_epoch_state_nodes: 262_146,
            max_stake_releases_per_cut: 256,
            max_stake_payout_records: 512,
            max_open_settlement_anchors: 256,
            max_active_slash_forfeitures: 65_536,
            max_slash_forfeiture_retirements_per_cut: 8,
            slash_forfeiture_retention_margin_cuts: 2,
            max_equivocation_evidence_per_cut: 1,
            attendance_slots_per_epoch: 12,
            minimum_attendance_slots_per_epoch: 9,
            maximum_attendance_members: 64,
            total_supply_atoms: 20_000_000_000_000_000,
            developer_allocation_atoms: 2_000_000_000_000_000,
            emission_budget_atoms: 18_000_000_000_000_000,
            reduction_numerator: 997,
            reduction_denominator: 1_000,
            work_share_numerator: 1,
            stake_share_numerator: 1,
            share_denominator: 2,
        }
    }

    pub const fn format(self) -> RuleSetFormat {
        self.format
    }
    pub const fn pos_rules_version(self) -> u16 {
        self.pos_rules_version
    }
    /// V1 masks remain canonical for committees with at most 64 seats.
    pub const fn for_committee(self, seats: u32) -> Self {
        if seats > 64 {
            Self {
                attendance_rules_version: 2,
                maximum_attendance_members: super::staking::MAX_VALIDATOR_RECORDS as u16,
                ..self
            }
        } else {
            self
        }
    }

    pub const fn attendance_rules_version(self) -> u16 {
        self.attendance_rules_version
    }
    pub const fn commission_rules_version(self) -> u16 {
        self.commission_rules_version
    }
    pub const fn settlement_rules_version(self) -> u16 {
        self.settlement_rules_version
    }
    pub const fn settlement_limits_version(self) -> u16 {
        self.settlement_limits_version
    }
    pub const fn evidence_window_enforcement(self) -> u8 {
        self.evidence_window_enforcement
    }
    pub const fn minimum_self_bond_atoms(self) -> u128 {
        self.minimum_self_bond_atoms
    }
    pub const fn minimum_delegation_atoms(self) -> u128 {
        self.minimum_delegation_atoms
    }
    pub const fn unbonding_days(self) -> u64 {
        self.unbonding_days
    }
    pub const fn key_rotation_delay_epochs(self) -> u64 {
        self.key_rotation_delay_epochs
    }
    pub const fn commission_change_delay_epochs(self) -> u64 {
        self.commission_change_delay_epochs
    }
    pub const fn validator_activation_delay_epochs(self) -> u64 {
        self.validator_activation_delay_epochs
    }
    pub const fn validator_heartbeat_grace_epochs(self) -> u64 {
        self.validator_heartbeat_grace_epochs
    }
    pub const fn validator_jail_epochs(self) -> u64 {
        self.validator_jail_epochs
    }
    pub const fn minimum_validator_commission_bps(self) -> u16 {
        self.minimum_validator_commission_bps
    }
    pub const fn maximum_validator_commission_bps(self) -> u16 {
        self.maximum_validator_commission_bps
    }
    pub const fn validator_commission_step_bps(self) -> u16 {
        self.validator_commission_step_bps
    }
    pub const fn delegator_equivocation_slash_bps(self) -> u16 {
        self.delegator_equivocation_slash_bps
    }
    pub const fn max_validator_records(self) -> u32 {
        self.max_validator_records
    }
    pub const fn max_stake_positions(self) -> u32 {
        self.max_stake_positions
    }
    pub const fn max_epoch_state_nodes(self) -> u32 {
        self.max_epoch_state_nodes
    }
    pub const fn max_stake_releases_per_cut(self) -> u32 {
        self.max_stake_releases_per_cut
    }
    pub const fn max_stake_payout_records(self) -> u32 {
        self.max_stake_payout_records
    }
    pub const fn max_open_settlement_anchors(self) -> u64 {
        self.max_open_settlement_anchors
    }
    pub const fn max_active_slash_forfeitures(self) -> u32 {
        self.max_active_slash_forfeitures
    }
    pub const fn max_slash_forfeiture_retirements_per_cut(self) -> u32 {
        self.max_slash_forfeiture_retirements_per_cut
    }
    pub const fn slash_forfeiture_retention_margin_cuts(self) -> u64 {
        self.slash_forfeiture_retention_margin_cuts
    }
    pub const fn max_equivocation_evidence_per_cut(self) -> u8 {
        self.max_equivocation_evidence_per_cut
    }
    pub const fn attendance_slots_per_epoch(self) -> u16 {
        self.attendance_slots_per_epoch
    }
    pub const fn minimum_attendance_slots_per_epoch(self) -> u16 {
        self.minimum_attendance_slots_per_epoch
    }
    pub const fn maximum_attendance_members(self) -> u16 {
        self.maximum_attendance_members
    }
    pub const fn total_supply_atoms(self) -> u128 {
        self.total_supply_atoms
    }
    pub const fn developer_allocation_atoms(self) -> u128 {
        self.developer_allocation_atoms
    }
    pub const fn emission_budget_atoms(self) -> u128 {
        self.emission_budget_atoms
    }
    pub const fn reduction_numerator(self) -> u128 {
        self.reduction_numerator
    }
    pub const fn reduction_denominator(self) -> u128 {
        self.reduction_denominator
    }
    pub const fn work_share_numerator(self) -> u128 {
        self.work_share_numerator
    }
    pub const fn stake_share_numerator(self) -> u128 {
        self.stake_share_numerator
    }
    pub const fn share_denominator(self) -> u128 {
        self.share_denominator
    }

    pub const fn valid_validator_commission_bps(self, commission_bps: u16) -> bool {
        self.validator_commission_step_bps != 0
            && commission_bps >= self.minimum_validator_commission_bps
            && commission_bps <= self.maximum_validator_commission_bps
            && commission_bps.is_multiple_of(self.validator_commission_step_bps)
    }

    pub fn validate(self) -> Result<(), RuleSetParametersError> {
        if self.pos_rules_version == 0
            || self.attendance_rules_version == 0
            || self.commission_rules_version == 0
            || self.settlement_rules_version == 0
            || self.settlement_limits_version == 0
            || self.evidence_window_enforcement == 0
        {
            return Err(RuleSetParametersError::ZeroVersion);
        }
        if self.minimum_self_bond_atoms == 0
            || self.minimum_delegation_atoms == 0
            || self.unbonding_days == 0
            || self.key_rotation_delay_epochs == 0
            || self.commission_change_delay_epochs == 0
            || self.validator_activation_delay_epochs == 0
            || self.validator_heartbeat_grace_epochs == 0
            || self.validator_jail_epochs == 0
            || self.max_validator_records == 0
            || self.max_stake_positions == 0
            || self.max_epoch_state_nodes == 0
            || self.max_stake_releases_per_cut == 0
            || self.max_stake_payout_records == 0
            || self.max_open_settlement_anchors == 0
            || self.max_active_slash_forfeitures == 0
            || self.max_slash_forfeiture_retirements_per_cut == 0
            || self.slash_forfeiture_retention_margin_cuts == 0
            || self.max_equivocation_evidence_per_cut == 0
            || self.attendance_slots_per_epoch == 0
            || self.minimum_attendance_slots_per_epoch == 0
            || self.maximum_attendance_members == 0
            || self.total_supply_atoms == 0
        {
            return Err(RuleSetParametersError::ZeroValue);
        }
        if self.minimum_validator_commission_bps > self.maximum_validator_commission_bps
            || self.maximum_validator_commission_bps > 10_000
            || self.delegator_equivocation_slash_bps > 10_000
        {
            return Err(RuleSetParametersError::CommissionRange);
        }
        if self.validator_commission_step_bps == 0
            || !self
                .minimum_validator_commission_bps
                .is_multiple_of(self.validator_commission_step_bps)
            || !self
                .maximum_validator_commission_bps
                .is_multiple_of(self.validator_commission_step_bps)
        {
            return Err(RuleSetParametersError::CommissionStep);
        }
        if self.minimum_attendance_slots_per_epoch > self.attendance_slots_per_epoch {
            return Err(RuleSetParametersError::AttendanceSlots);
        }
        if u32::from(self.maximum_attendance_members) > self.max_validator_records {
            return Err(RuleSetParametersError::AttendanceMembers);
        }
        if self.max_epoch_state_nodes < self.max_validator_records
            || self.max_epoch_state_nodes < self.max_stake_positions
            || self.max_stake_positions < self.max_validator_records
        {
            return Err(RuleSetParametersError::StateCapacity);
        }
        if self.max_stake_payout_records
            < self
                .max_stake_positions
                .div_ceil(self.max_validator_records)
        {
            return Err(RuleSetParametersError::PayoutCapacity);
        }
        if self
            .developer_allocation_atoms
            .checked_add(self.emission_budget_atoms)
            != Some(self.total_supply_atoms)
        {
            return Err(RuleSetParametersError::SupplyPartition);
        }
        if self.reduction_numerator == 0
            || self.reduction_denominator == 0
            || self.reduction_numerator > self.reduction_denominator
            || self.work_share_numerator == 0
            || self.stake_share_numerator == 0
            || self.share_denominator == 0
            || self
                .work_share_numerator
                .checked_add(self.stake_share_numerator)
                != Some(self.share_denominator)
        {
            return Err(RuleSetParametersError::EmissionRatio);
        }

        match self.format {
            // V1 record codecs have fixed layouts.
            RuleSetFormat::V1
                if self != Self::v1()
                    && self != Self::v1().for_committee(super::staking::MAX_VALIDATOR_RECORDS) =>
            {
                Err(RuleSetParametersError::V1Mutation)
            }
            RuleSetFormat::V1 => Ok(()),
        }
    }
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum RuleSetParametersError {
    #[error("rule-set versions must be nonzero")]
    ZeroVersion,
    #[error("rule-set limits and delays must be nonzero")]
    ZeroValue,
    #[error("rule-set commission bounds are invalid")]
    CommissionRange,
    #[error("rule-set commission increment is invalid")]
    CommissionStep,
    #[error("minimum attendance exceeds the attendance window")]
    AttendanceSlots,
    #[error("attendance member capacity exceeds validator capacity")]
    AttendanceMembers,
    #[error("state map capacities are inconsistent")]
    StateCapacity,
    #[error("payout capacity cannot settle one validator group")]
    PayoutCapacity,
    #[error("supply partition is not exact")]
    SupplyPartition,
    #[error("emission ratios are invalid")]
    EmissionRatio,
    #[error("V1 rule-set literals cannot be changed")]
    V1Mutation,
}

#[cfg(test)]
mod tests;
