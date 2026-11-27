use tenrai_primitives::params::rule_set::RuleSetParameters;
use thiserror::Error;

/// Fixed stake floors carried by the consensus profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StakeAdmissionPolicy {
    minimum_self_bond_atoms: u128,
    minimum_delegation_atoms: u128,
    minimum_validator_commission_bps: u16,
    maximum_validator_commission_bps: u16,
    validator_commission_step_bps: u16,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum StakeAdmissionPolicyError {
    #[error("the validator self-bond minimum must be positive")]
    ZeroSelfBond,
    #[error("the delegation minimum must be positive")]
    ZeroDelegation,
    #[error("the validator commission range is invalid")]
    CommissionRange,
    #[error("the validator commission increment is invalid")]
    CommissionStep,
}

impl StakeAdmissionPolicy {
    pub const fn tenrai() -> Self {
        let rules = RuleSetParameters::v1();
        Self {
            minimum_self_bond_atoms: rules.minimum_self_bond_atoms(),
            minimum_delegation_atoms: rules.minimum_delegation_atoms(),
            minimum_validator_commission_bps: rules.minimum_validator_commission_bps(),
            maximum_validator_commission_bps: rules.maximum_validator_commission_bps(),
            validator_commission_step_bps: rules.validator_commission_step_bps(),
        }
    }

    pub fn from_rule_set(rules: RuleSetParameters) -> Result<Self, StakeAdmissionPolicyError> {
        Self::new(
            rules.minimum_self_bond_atoms(),
            rules.minimum_delegation_atoms(),
            rules.minimum_validator_commission_bps(),
            rules.maximum_validator_commission_bps(),
            rules.validator_commission_step_bps(),
        )
    }

    pub fn new(
        minimum_self_bond_atoms: u128,
        minimum_delegation_atoms: u128,
        minimum_validator_commission_bps: u16,
        maximum_validator_commission_bps: u16,
        validator_commission_step_bps: u16,
    ) -> Result<Self, StakeAdmissionPolicyError> {
        let policy = Self {
            minimum_self_bond_atoms,
            minimum_delegation_atoms,
            minimum_validator_commission_bps,
            maximum_validator_commission_bps,
            validator_commission_step_bps,
        };
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(self) -> Result<(), StakeAdmissionPolicyError> {
        if self.minimum_self_bond_atoms == 0 {
            return Err(StakeAdmissionPolicyError::ZeroSelfBond);
        }
        if self.minimum_delegation_atoms == 0 {
            return Err(StakeAdmissionPolicyError::ZeroDelegation);
        }
        if self.minimum_validator_commission_bps > self.maximum_validator_commission_bps
            || self.maximum_validator_commission_bps > 10_000
        {
            return Err(StakeAdmissionPolicyError::CommissionRange);
        }
        if self.validator_commission_step_bps == 0
            || !self
                .minimum_validator_commission_bps
                .is_multiple_of(self.validator_commission_step_bps)
            || !self
                .maximum_validator_commission_bps
                .is_multiple_of(self.validator_commission_step_bps)
        {
            return Err(StakeAdmissionPolicyError::CommissionStep);
        }
        Ok(())
    }

    pub const fn minimum_self_bond_atoms(self) -> u128 {
        self.minimum_self_bond_atoms
    }

    pub const fn minimum_delegation_atoms(self) -> u128 {
        self.minimum_delegation_atoms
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

    pub const fn meets_self_bond_minimum(self, amount: u128) -> bool {
        amount >= self.minimum_self_bond_atoms
    }

    pub const fn meets_delegation_minimum(self, amount: u128) -> bool {
        amount >= self.minimum_delegation_atoms
    }

    pub const fn valid_validator_commission_bps(self, commission_bps: u16) -> bool {
        self.validator_commission_step_bps != 0
            && commission_bps >= self.minimum_validator_commission_bps
            && commission_bps <= self.maximum_validator_commission_bps
            && commission_bps.is_multiple_of(self.validator_commission_step_bps)
    }

    #[cfg(test)]
    pub(crate) const fn permissive_for_test() -> Self {
        Self {
            minimum_self_bond_atoms: 1,
            minimum_delegation_atoms: 1,
            minimum_validator_commission_bps: 0,
            maximum_validator_commission_bps: 10_000,
            validator_commission_step_bps: 1,
        }
    }
}

#[cfg(test)]
#[path = "tests/admission_policy.rs"]
mod tests;
