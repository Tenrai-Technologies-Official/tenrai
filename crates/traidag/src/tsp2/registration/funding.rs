//! Integer registration pricing using the ledger mass weights and private fee economics.

use tenrai_primitives::{Hash384, MLDSA65_PUBLIC_KEY_BYTES, sha384_domain_hash};
use tenrai_wire::WireTransaction;

use super::resource::{TSP2_PRIVATE_FEE_BURN_DENOMINATOR, TSP2_PRIVATE_FEE_MULTIPLIER};
use super::{TSP2_RECIPIENT_RECORD_BYTES, TSP2_RECIPIENT_REGISTRY_AUTHORIZATION_BYTES};
use crate::PaymentRules;

/// Canonical recovery row: record-log index, owner lock, and recipient record. Trie/LSM overhead
/// is not a measured disk input to consensus. First-seen input keys are charged separately.
pub const TSP2_REGISTRATION_RECOVERY_BYTES: u64 = 8 + 41 + TSP2_RECIPIENT_RECORD_BYTES as u64;
pub const TSP2_REGISTRATION_RECOVERY_BYTE_MASS: u64 = 1;
const REGISTRATION_RULES_DOMAIN: &[u8] = b"TRAI_TSP2_FUNDED_REGISTRATION_RULES_V1";
const REGISTRATION_RULES: &[u8] = concat!(
    "frame:u16be=1+authorization:6634+funding:u32be+wire;",
    "funding_type:u8=13;",
    "funding_operation:authorization_id:48;",
    "work:forbidden;",
    "owner_id:unchanged;",
    "item_id:sha384_domain(full_canonical_frame);",
    "max_per_cut:u64be=16;",
    "mass=funding_ledger_mass+(frame_fixed_bytes*ledger_wire_byte_mass)+ledger_witness_mass+(recovery_bytes*recovery_byte_mass);",
    "frame_fixed_bytes=6640;",
    "recovery_bytes=1283+(inline_input_public_keys*1952);",
    "recovery_byte_mass:u64be=1;",
    "minimum_fee=mass*ledger_min_fee_per_mass*private_fee_multiplier;",
    "private_fee_multiplier=10;",
    "burn=floor(effective_fee/2);",
    "fee_source=transparent;",
    "confidential_delta=0;",
    "validity=funding_body;",
    "funding_inputs=unique+unspent+fully_authorized;",
    "change=explicit;",
    "apply=atomic",
).as_bytes();
const REGISTRATION_RESOURCE_RULES: &[u8] = concat!(
    "registration_resources_v1;max_funding_wire_bytes:u64be=47104;",
    "max_frame_wire_bytes:u64be=53744;max_funding_inputs:u32be=8;",
    "max_funding_outputs:u32be=8;max_sponsor_signature_checks:u32be=10;",
    "max_inline_public_keys:u64be=24;owner_signature_checks:u32be=1;",
    "max_per_cut:u64be=16;max_cut_wire_bytes:u64be=859904;",
    "max_cut_signature_checks:u64be=176;max_cut_inline_public_keys:u64be=384;",
    "caps_apply_independently_of_later_transparent_ledger_limits;",
)
.as_bytes();

// The textual consensus grammar must never silently diverge from its implementation.
const _: () = {
    assert!(super::registration_frame::TSP2_REGISTRATION_FRAME_VERSION == 1);
    assert!(super::registration_frame::TSP2_REGISTRATION_FRAME_FIXED_BYTES == 6640);
    assert!(TSP2_RECIPIENT_REGISTRY_AUTHORIZATION_BYTES == 6634);
    assert!(TSP2_REGISTRATION_RECOVERY_BYTES == 1283);
    assert!(MLDSA65_PUBLIC_KEY_BYTES == 1952);
    assert!(TSP2_REGISTRATION_RECOVERY_BYTE_MASS == 1);
    assert!(TSP2_PRIVATE_FEE_MULTIPLIER == 10);
    assert!(TSP2_PRIVATE_FEE_BURN_DENOMINATOR == 2);
    assert!(super::profile::TSP2_MAX_REGISTRATIONS_PER_CUT == 16);
    assert!(tenrai_wire::TransactionType::PrivateRegister as u8 == 13);
    assert!(super::registration_frame::TSP2_REGISTRATION_MAX_FUNDING_BYTES == 47_104);
    assert!(super::registration_frame::TSP2_REGISTRATION_MAX_FRAME_BYTES == 53_744);
    assert!(super::registration_frame::TSP2_REGISTRATION_MAX_INPUTS == 8);
    assert!(super::registration_frame::TSP2_REGISTRATION_MAX_OUTPUTS == 8);
    assert!(super::registration_frame::TSP2_REGISTRATION_MAX_SPONSOR_SIGNATURE_CHECKS == 10);
    assert!(super::registration_frame::TSP2_REGISTRATION_MAX_INLINE_KEYS == 24);
};

/// Bound into the profile, and therefore into the genesis/rule-set parameter hash. Circuit keys
/// and the transfer/ENTER/EXIT resource schedule retain their original commitments.
pub fn tsp2_registration_funding_rules_digest() -> Hash384 {
    sha384_domain_hash(
        REGISTRATION_RULES_DOMAIN,
        &[REGISTRATION_RULES, REGISTRATION_RESOURCE_RULES],
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tsp2RegistrationFeeQuote {
    pub logical_mass: u128,
    pub minimum_fee_atoms: u128,
    pub recovery_bytes: u64,
}

/// Quoting depends only on public wire bytes and pinned rules, never on whether another spend
/// happened to publish one of the same input keys first.
pub fn tsp2_registration_fee_quote(
    funding: &WireTransaction,
    rules: PaymentRules,
) -> Result<Tsp2RegistrationFeeQuote, &'static str> {
    let ledger = rules.ledger();
    funding
        .validate(
            super::registration_frame::tsp2_registration_transaction_limits(
                ledger.transaction_limits(),
            ),
        )
        .map_err(|_| "registration funding exceeds its fixed resource limits")?;
    let weights = ledger.mass_rules();
    let funding_mass = weights
        .mass(funding)
        .map_err(|_| "funding mass is invalid")?;
    let inline_keys = funding
        .witnesses()
        .iter()
        .try_fold(0_u64, |count, witness| {
            let next = if witness.inline_public_key().is_some() {
                1
            } else {
                witness
                    .threshold_inline_descriptor()
                    .map_or(0, |descriptor| descriptor.members().len() as u64)
            };
            count.checked_add(next).ok_or("inline key count overflows")
        })?;
    if inline_keys > super::registration_frame::TSP2_REGISTRATION_MAX_INLINE_KEYS {
        return Err("registration funding has too many inline input keys");
    }
    let recovery_bytes = inline_keys
        .checked_mul(MLDSA65_PUBLIC_KEY_BYTES as u64)
        .and_then(|keys| keys.checked_add(TSP2_REGISTRATION_RECOVERY_BYTES))
        .ok_or("registration recovery bytes overflow")?;
    let fixed_bytes = (TSP2_RECIPIENT_REGISTRY_AUTHORIZATION_BYTES as u128)
        .checked_add(6)
        .ok_or("registration frame bytes overflow")?;
    let logical_mass = u128::from(funding_mass)
        .checked_add(
            fixed_bytes
                .checked_mul(u128::from(weights.wire_byte_mass))
                .ok_or("registration mass overflows")?,
        )
        .and_then(|mass| mass.checked_add(u128::from(weights.witness_mass)))
        .and_then(|mass| {
            mass.checked_add(
                u128::from(recovery_bytes)
                    .checked_mul(u128::from(TSP2_REGISTRATION_RECOVERY_BYTE_MASS))?,
            )
        })
        .ok_or("registration mass overflows")?;
    let minimum_fee_atoms = logical_mass
        .checked_mul(ledger.fee_rules().minimum_fee_per_mass)
        .and_then(|fee| fee.checked_mul(TSP2_PRIVATE_FEE_MULTIPLIER))
        .ok_or("registration fee overflows")?;
    debug_assert_eq!(TSP2_PRIVATE_FEE_BURN_DENOMINATOR, 2);
    Ok(Tsp2RegistrationFeeQuote {
        logical_mass,
        minimum_fee_atoms,
        recovery_bytes,
    })
}
