use super::WorkBody;
use crate::{TransactionMassError, TransactionMassRules};
use thiserror::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkMassRules {
    pub base_body_mass: u64,
    pub parent_mass: u64,
    pub max_payload_mass: u64,
    pub transaction: TransactionMassRules,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum WorkMassError {
    #[error("work mass rules are invalid")]
    InvalidRules,
    #[error("work payload mass exceeds the manifest limit")]
    Limit,
    #[error("work mass arithmetic overflowed")]
    Overflow,
    #[error(transparent)]
    Transaction(#[from] TransactionMassError),
}

impl WorkMassRules {
    /// Mass available to one transaction in a parentless work body.
    pub fn maximum_single_transaction_mass(&self) -> Result<u64, WorkMassError> {
        self.validate()?;
        self.max_payload_mass
            .checked_sub(self.base_body_mass)
            .ok_or(WorkMassError::Limit)
    }

    pub fn payload_mass(&self, body: &WorkBody) -> Result<u64, WorkMassError> {
        self.validate()?;
        let parents =
            u64::try_from(body.parents().as_slice().len()).map_err(|_| WorkMassError::Overflow)?;
        let mut mass = self
            .base_body_mass
            .checked_add(
                parents
                    .checked_mul(self.parent_mass)
                    .ok_or(WorkMassError::Overflow)?,
            )
            .ok_or(WorkMassError::Overflow)?;
        for transaction in body.transactions() {
            mass = mass
                .checked_add(self.transaction.mass(transaction)?)
                .ok_or(WorkMassError::Overflow)?;
        }
        if mass > self.max_payload_mass {
            return Err(WorkMassError::Limit);
        }
        Ok(mass)
    }

    pub(crate) fn validate(&self) -> Result<(), WorkMassError> {
        if self.base_body_mass == 0
            || self.parent_mass == 0
            || self.max_payload_mass == 0
            || self.base_body_mass > self.max_payload_mass
        {
            return Err(WorkMassError::InvalidRules);
        }
        self.transaction.validate()?;
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/mass.rs"]
mod tests;
