//! Transaction resource accounting.

use super::WireTransaction;
use thiserror::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransactionMassRules {
    pub wire_byte_mass: u64,
    pub input_mass: u64,
    pub output_mass: u64,
    pub witness_mass: u64,
    pub operation_byte_mass: u64,
    pub payload_byte_mass: u64,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum TransactionMassError {
    #[error("transaction mass rules must charge every bounded resource")]
    InvalidRules,
    #[error("transaction mass arithmetic overflowed")]
    Overflow,
}

impl TransactionMassRules {
    pub fn mass(&self, transaction: &WireTransaction) -> Result<u64, TransactionMassError> {
        self.validate()?;
        let wire_bytes = u64::try_from(transaction.canonical_bytes().len())
            .map_err(|_| TransactionMassError::Overflow)?;
        let inputs = u64::try_from(transaction.body().inputs().len())
            .map_err(|_| TransactionMassError::Overflow)?;
        let outputs = u64::try_from(transaction.body().outputs().len())
            .map_err(|_| TransactionMassError::Overflow)?;
        let signature_checks = u64::from(transaction.signature_check_count());
        let operation_bytes = u64::try_from(transaction.body().operation_length())
            .map_err(|_| TransactionMassError::Overflow)?;
        let payload_bytes = u64::try_from(transaction.body().payload().len())
            .map_err(|_| TransactionMassError::Overflow)?;

        wire_bytes
            .checked_mul(self.wire_byte_mass)
            .and_then(|mass| mass.checked_add(inputs.checked_mul(self.input_mass)?))
            .and_then(|mass| mass.checked_add(outputs.checked_mul(self.output_mass)?))
            .and_then(|mass| mass.checked_add(signature_checks.checked_mul(self.witness_mass)?))
            .and_then(|mass| {
                mass.checked_add(operation_bytes.checked_mul(self.operation_byte_mass)?)
            })
            .and_then(|mass| mass.checked_add(payload_bytes.checked_mul(self.payload_byte_mass)?))
            .ok_or(TransactionMassError::Overflow)
    }

    pub fn validate(&self) -> Result<(), TransactionMassError> {
        (self.wire_byte_mass != 0
            && self.input_mass != 0
            && self.output_mass != 0
            && self.witness_mass != 0
            && self.operation_byte_mass != 0
            && self.payload_byte_mass != 0)
            .then_some(())
            .ok_or(TransactionMassError::InvalidRules)
    }
}

#[cfg(test)]
#[path = "tests/mass.rs"]
mod tests;
