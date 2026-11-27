use crate::DayCalendar;
use tenrai_primitives::{
    Hash384,
    params::{consensus, rule_set::RuleSetParameters},
    sha384_domain_hash,
};
use thiserror::Error;

/// Domain for the immutable, network-bound emission manifest.
pub const EMISSION_MANIFEST_DOMAIN: &[u8] = b"TRAI_EMISSION_MANIFEST_V1";
pub const EMISSION_MANIFEST_VERSION: u16 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EmissionPolicyConfig {
    pub total_supply_atoms: u128,
    pub developer_allocation_atoms: u128,
    pub emission_budget_atoms: u128,
    pub initial_subsidy_atoms: u128,
    pub reduction_interval_heights: u64,
    pub reduction_numerator: u128,
    pub reduction_denominator: u128,
    pub work_share_numerator: u128,
    pub stake_share_numerator: u128,
    pub share_denominator: u128,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EmissionPolicy {
    total_supply_atoms: u128,
    developer_allocation_atoms: u128,
    emission_budget_atoms: u128,
    initial_subsidy_atoms: u128,
    reduction_interval_heights: u64,
    reduction_numerator: u128,
    reduction_denominator: u128,
    work_share_numerator: u128,
    share_denominator: u128,
    days: DayCalendar,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum EmissionError {
    #[error("total supply must be positive")]
    ZeroTotalSupply,
    #[error("developer allocation exceeds the total supply")]
    AllocationExceedsSupply,
    #[error("emission budget does not match the unallocated supply")]
    BudgetMismatch,
    #[error("emission budget must be positive")]
    ZeroEmissionBudget,
    #[error("initial subsidy must be positive")]
    ZeroInitialSubsidy,
    #[error("reduction interval must be positive")]
    ZeroReductionInterval,
    #[error("reduction fraction is invalid")]
    InvalidReductionFraction,
    #[error("reward split is invalid")]
    InvalidRewardSplit,
    #[error("initial subsidy is inconsistent with the emission budget")]
    InitialSubsidyMismatch,
    #[error("emission arithmetic overflowed")]
    Overflow,
    #[error("emission state is inconsistent")]
    StateInvariant,
    #[error("finalized height overflows")]
    HeightOverflow,
    #[error("emission interval overflows")]
    IntervalOverflow,
}

impl EmissionPolicy {
    pub fn new(config: EmissionPolicyConfig) -> Result<Self, EmissionError> {
        if config.total_supply_atoms == 0 {
            return Err(EmissionError::ZeroTotalSupply);
        }
        if config.developer_allocation_atoms > config.total_supply_atoms {
            return Err(EmissionError::AllocationExceedsSupply);
        }
        let expected_budget = config
            .total_supply_atoms
            .checked_sub(config.developer_allocation_atoms)
            .ok_or(EmissionError::AllocationExceedsSupply)?;
        if config.emission_budget_atoms != expected_budget {
            return Err(EmissionError::BudgetMismatch);
        }
        if config.emission_budget_atoms == 0 {
            return Err(EmissionError::ZeroEmissionBudget);
        }
        if config.initial_subsidy_atoms == 0 {
            return Err(EmissionError::ZeroInitialSubsidy);
        }
        if config.reduction_interval_heights == 0 {
            return Err(EmissionError::ZeroReductionInterval);
        }
        if config.reduction_numerator == 0
            || config.reduction_numerator >= config.reduction_denominator
        {
            return Err(EmissionError::InvalidReductionFraction);
        }
        if config.share_denominator == 0
            || config.work_share_numerator == 0
            || config.stake_share_numerator == 0
            || config
                .work_share_numerator
                .checked_add(config.stake_share_numerator)
                .ok_or(EmissionError::Overflow)?
                != config.share_denominator
        {
            return Err(EmissionError::InvalidRewardSplit);
        }

        let release_numerator = config
            .reduction_denominator
            .checked_sub(config.reduction_numerator)
            .ok_or(EmissionError::InvalidReductionFraction)?;
        let initial_period_atoms = config
            .initial_subsidy_atoms
            .checked_mul(u128::from(config.reduction_interval_heights))
            .ok_or(EmissionError::Overflow)?;
        let left = initial_period_atoms
            .checked_mul(config.reduction_denominator)
            .ok_or(EmissionError::Overflow)?;
        let right = config
            .emission_budget_atoms
            .checked_mul(release_numerator)
            .ok_or(EmissionError::Overflow)?;
        if left != right {
            return Err(EmissionError::InitialSubsidyMismatch);
        }

        Ok(Self {
            total_supply_atoms: config.total_supply_atoms,
            developer_allocation_atoms: config.developer_allocation_atoms,
            emission_budget_atoms: config.emission_budget_atoms,
            initial_subsidy_atoms: config.initial_subsidy_atoms,
            reduction_interval_heights: config.reduction_interval_heights,
            reduction_numerator: config.reduction_numerator,
            reduction_denominator: config.reduction_denominator,
            work_share_numerator: config.work_share_numerator,
            share_denominator: config.share_denominator,
            days: DayCalendar::from_genesis(config.reduction_interval_heights),
        })
    }

    /// The same policy as one rule set of a schedule: its intervals follow the chain's days.
    pub(crate) const fn in_schedule(self, days: DayCalendar) -> Self {
        Self { days, ..self }
    }

    /// The days whose ends close the emission intervals.
    pub const fn days(&self) -> DayCalendar {
        self.days
    }

    pub fn tenrai_release() -> Result<Self, EmissionError> {
        Self::tenrai_daily(consensus::MAINNET.cuts_per_day())
    }

    pub fn tenrai_testnet_100() -> Result<Self, EmissionError> {
        Self::tenrai_daily(consensus::TESTNET_100.cuts_per_day())
    }

    pub fn tenrai_daily(cuts_per_day: u64) -> Result<Self, EmissionError> {
        Self::from_rule_set(cuts_per_day, RuleSetParameters::v1())
    }

    pub fn from_rule_set(
        cuts_per_day: u64,
        rules: RuleSetParameters,
    ) -> Result<Self, EmissionError> {
        let release_numerator = rules
            .reduction_denominator()
            .checked_sub(rules.reduction_numerator())
            .ok_or(EmissionError::InvalidReductionFraction)?;
        let released = rules
            .emission_budget_atoms()
            .checked_mul(release_numerator)
            .ok_or(EmissionError::Overflow)?;
        let denominator = rules
            .reduction_denominator()
            .checked_mul(u128::from(cuts_per_day))
            .ok_or(EmissionError::Overflow)?;
        let initial_subsidy_atoms = released.checked_div(denominator).unwrap_or(0);
        Self::new(EmissionPolicyConfig {
            total_supply_atoms: rules.total_supply_atoms(),
            developer_allocation_atoms: rules.developer_allocation_atoms(),
            emission_budget_atoms: rules.emission_budget_atoms(),
            initial_subsidy_atoms,
            reduction_interval_heights: cuts_per_day,
            reduction_numerator: rules.reduction_numerator(),
            reduction_denominator: rules.reduction_denominator(),
            work_share_numerator: rules.work_share_numerator(),
            stake_share_numerator: rules.stake_share_numerator(),
            share_denominator: rules.share_denominator(),
        })
    }

    pub const fn total_supply_atoms(&self) -> u128 {
        self.total_supply_atoms
    }

    pub const fn developer_allocation_atoms(&self) -> u128 {
        self.developer_allocation_atoms
    }

    pub const fn emission_budget_atoms(&self) -> u128 {
        self.emission_budget_atoms
    }

    pub const fn initial_subsidy_atoms(&self) -> u128 {
        self.initial_subsidy_atoms
    }

    /// The interval length this policy was sized for. An interval in progress when the rules
    /// change keeps the cuts it began with.
    pub const fn reduction_interval_heights(&self) -> u64 {
        self.reduction_interval_heights
    }

    pub const fn reduction_numerator(&self) -> u128 {
        self.reduction_numerator
    }

    pub const fn reduction_denominator(&self) -> u128 {
        self.reduction_denominator
    }

    pub const fn work_share_numerator(&self) -> u128 {
        self.work_share_numerator
    }

    pub const fn stake_share_numerator(&self) -> u128 {
        self.share_denominator - self.work_share_numerator
    }

    pub const fn share_denominator(&self) -> u128 {
        self.share_denominator
    }

    /// Identifies the exact issuance and split rules for one network.
    pub fn manifest_id(self, chain_id: Hash384) -> Hash384 {
        let mut bytes = Vec::with_capacity(2 + 48 + 8 + 16 * 9);
        bytes.extend_from_slice(&EMISSION_MANIFEST_VERSION.to_be_bytes());
        bytes.extend_from_slice(chain_id.as_bytes());
        bytes.extend_from_slice(&self.total_supply_atoms.to_be_bytes());
        bytes.extend_from_slice(&self.developer_allocation_atoms.to_be_bytes());
        bytes.extend_from_slice(&self.emission_budget_atoms.to_be_bytes());
        bytes.extend_from_slice(&self.initial_subsidy_atoms.to_be_bytes());
        bytes.extend_from_slice(&self.reduction_interval_heights.to_be_bytes());
        bytes.extend_from_slice(&self.reduction_numerator.to_be_bytes());
        bytes.extend_from_slice(&self.reduction_denominator.to_be_bytes());
        bytes.extend_from_slice(&self.work_share_numerator.to_be_bytes());
        bytes.extend_from_slice(&self.stake_share_numerator().to_be_bytes());
        bytes.extend_from_slice(&self.share_denominator.to_be_bytes());
        sha384_domain_hash(EMISSION_MANIFEST_DOMAIN, &[&bytes])
    }

    pub(crate) const fn release_numerator(&self) -> u128 {
        self.reduction_denominator - self.reduction_numerator
    }

    pub(crate) fn release_amount(
        &self,
        remaining_atoms: u128,
        carry: u128,
    ) -> Result<(u128, u128), EmissionError> {
        if carry >= self.reduction_denominator {
            return Err(EmissionError::StateInvariant);
        }
        let numerator = remaining_atoms
            .checked_mul(self.release_numerator())
            .and_then(|value| value.checked_add(carry))
            .ok_or(EmissionError::Overflow)?;
        Ok((
            numerator / self.reduction_denominator,
            numerator % self.reduction_denominator,
        ))
    }

    pub(crate) fn split_reward(
        &self,
        total_atoms: u128,
        carry: u128,
    ) -> Result<(u128, u128, u128), EmissionError> {
        if carry >= self.share_denominator {
            return Err(EmissionError::StateInvariant);
        }
        let numerator = total_atoms
            .checked_mul(self.work_share_numerator)
            .and_then(|value| value.checked_add(carry))
            .ok_or(EmissionError::Overflow)?;
        let work_atoms = numerator / self.share_denominator;
        let stake_atoms = total_atoms
            .checked_sub(work_atoms)
            .ok_or(EmissionError::StateInvariant)?;
        Ok((work_atoms, stake_atoms, numerator % self.share_denominator))
    }
}

#[cfg(test)]
#[path = "tests/policy.rs"]
mod tests;
