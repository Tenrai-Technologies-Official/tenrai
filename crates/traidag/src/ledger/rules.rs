use crate::{Encoder, TransactionLimits, TransactionMassError, TransactionMassRules};
use tenrai_primitives::{
    Hash384,
    params::consensus::{MAX_TRANSACTION_VALIDITY_CUTS, MAX_TRANSPARENT_PAYLOAD_BYTES},
    sha384_domain_hash,
};
use thiserror::Error;

pub const LEDGER_RULES_DOMAIN: &[u8] = b"TRAI_LEDGER_RULES_V1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FeeRules {
    pub minimum_fee_per_mass: u128,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LedgerRules {
    transaction_limits: TransactionLimits,
    mass_rules: TransactionMassRules,
    fee_rules: FeeRules,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum LedgerRulesError {
    #[error("ledger limits must be positive")]
    InvalidLimits,
    #[error("ledger limits exceed the canonical wire range")]
    LimitOutOfRange,
    #[error("fee rules must define a positive mass floor")]
    InvalidFeeRules,
    #[error(transparent)]
    Mass(#[from] TransactionMassError),
}

impl FeeRules {
    pub(crate) fn validate(self) -> Result<(), LedgerRulesError> {
        (self.minimum_fee_per_mass != 0)
            .then_some(())
            .ok_or(LedgerRulesError::InvalidFeeRules)
    }
}

impl LedgerRules {
    pub fn new(
        transaction_limits: TransactionLimits,
        mass_rules: TransactionMassRules,
        fee_rules: FeeRules,
    ) -> Result<Self, LedgerRulesError> {
        if transaction_limits.max_wire_bytes == 0
            || transaction_limits.max_inputs == 0
            || transaction_limits.max_outputs == 0
            || transaction_limits.max_operation_bytes == 0
            || transaction_limits.max_witnesses == 0
            || transaction_limits.max_signature_checks == 0
        {
            return Err(LedgerRulesError::InvalidLimits);
        }
        if transaction_limits.max_wire_bytes > u32::MAX as usize
            || transaction_limits.max_operation_bytes > u32::MAX as usize
        {
            return Err(LedgerRulesError::LimitOutOfRange);
        }
        mass_rules.validate()?;
        fee_rules.validate()?;
        Ok(Self {
            transaction_limits,
            mass_rules,
            fee_rules,
        })
    }

    pub const fn transaction_limits(self) -> TransactionLimits {
        self.transaction_limits
    }

    pub const fn mass_rules(self) -> TransactionMassRules {
        self.mass_rules
    }

    pub const fn fee_rules(self) -> FeeRules {
        self.fee_rules
    }

    pub fn hash(self) -> Hash384 {
        let mut encoder = Encoder::default();
        encoder.u32(u32::try_from(self.transaction_limits.max_wire_bytes).expect("validated"));
        encoder.u32(self.transaction_limits.max_inputs);
        encoder.u32(self.transaction_limits.max_outputs);
        encoder.u32(u32::try_from(self.transaction_limits.max_operation_bytes).expect("validated"));
        encoder.u32(self.transaction_limits.max_witnesses);
        encoder.u32(self.transaction_limits.max_signature_checks);
        encoder.u32(u32::try_from(MAX_TRANSPARENT_PAYLOAD_BYTES).expect("protocol limit fits"));
        encoder.u64(MAX_TRANSACTION_VALIDITY_CUTS);
        encoder.u64(self.mass_rules.wire_byte_mass);
        encoder.u64(self.mass_rules.input_mass);
        encoder.u64(self.mass_rules.output_mass);
        encoder.u64(self.mass_rules.witness_mass);
        encoder.u64(self.mass_rules.operation_byte_mass);
        encoder.u64(self.mass_rules.payload_byte_mass);
        encoder.u128(self.fee_rules.minimum_fee_per_mass);
        let encoded = encoder.finish();
        sha384_domain_hash(LEDGER_RULES_DOMAIN, &[&encoded])
    }
}

#[cfg(test)]
mod tests;
