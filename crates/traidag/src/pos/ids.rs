use tenrai_primitives::{Hash384, sha384_domain_hash};

pub const VALIDATOR_ID_DOMAIN: &[u8] = b"TRAI_VALIDATOR_V1";
pub const STAKE_POSITION_ID_DOMAIN: &[u8] = b"TRAI_POSITION_V1";

/// Derives the stable registry identity created by one REGISTER transaction.
pub fn validator_id(chain_id: Hash384, transaction_id: Hash384) -> Hash384 {
    sha384_domain_hash(
        VALIDATOR_ID_DOMAIN,
        &[chain_id.as_bytes(), transaction_id.as_bytes()],
    )
}

/// Derives one immutable self-bond or delegated-stake position identity.
pub fn stake_position_id(
    chain_id: Hash384,
    transaction_id: Hash384,
    position_index: u32,
) -> Hash384 {
    sha384_domain_hash(
        STAKE_POSITION_ID_DOMAIN,
        &[
            chain_id.as_bytes(),
            transaction_id.as_bytes(),
            &position_index.to_be_bytes(),
        ],
    )
}
