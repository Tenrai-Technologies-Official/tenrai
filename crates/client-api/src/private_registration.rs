use crate::{AtomAmount, TransactionMassRulesDto};
use serde::{Deserialize, Serialize};

/// Public integer coefficients for an atomic funded recipient registration. The minimum fee is
/// `(funding_mass + frame_fixed_bytes * wire_byte_mass + owner_signature_checks * witness_mass +
/// (recipient_recovery_bytes + inline_input_keys * inline_public_key_recovery_bytes) *
/// recovery_byte_mass) * minimum_fee_per_mass * multiplier`.
/// The effective fee is input atoms less explicit output atoms. No confidential value is debited.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateRegistrationFeeRule {
    pub format_version: u16,
    pub funding_transaction_type: u8,
    pub max_frame_bytes: u64,
    pub max_funding_inputs: u32,
    pub max_funding_outputs: u32,
    pub max_sponsor_signature_checks: u32,
    pub max_inline_public_keys: u64,
    pub max_cut_wire_bytes: u64,
    pub max_cut_signature_checks: u64,
    pub rules_digest: String,
    pub frame_fixed_bytes: u64,
    pub owner_signature_checks: u64,
    pub recipient_recovery_bytes: u64,
    pub inline_public_key_recovery_bytes: u64,
    pub recovery_byte_mass: u64,
    pub funding_mass: TransactionMassRulesDto,
    pub minimum_fee_per_mass: AtomAmount,
    pub multiplier: u64,
    pub burned_percent: u8,
}
