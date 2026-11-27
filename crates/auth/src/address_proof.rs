use crate::mldsa65::{
    ML_DSA65_PUBLIC_KEY_BYTES, ML_DSA65_SIGNATURE_BYTES, MlDsa65PublicKey, MlDsa65Signature,
};
use tenrai_primitives::{
    ADDRESS_FORMAT_VERSION, Address, AddressNetwork, AuthProfile, Hash384, SpendLock,
    sha384_domain_hash,
};
use thiserror::Error;

/// ML-DSA-65 context of an address ownership proof; no spend or staking signature uses it.
pub const ADDRESS_PROOF_CONTEXT: &[u8] = b"TRAI/ADDRESS/PROOF/1";
/// Hash domain of the message an address ownership proof signs.
pub const ADDRESS_PROOF_DOMAIN: &[u8] = b"TRAI_ADDRESS_PROOF_V1";
pub const ADDRESS_PROOF_CHALLENGE_BYTES: usize = 32;

/// The owner of a single-key address signed a verifier's challenge with the address key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AddressProof {
    pub network: AddressNetwork,
    pub address: Address,
    pub challenge: [u8; ADDRESS_PROOF_CHALLENGE_BYTES],
    /// Unix seconds after which the proof no longer counts.
    pub expires_at: u64,
    pub public_key: [u8; ML_DSA65_PUBLIC_KEY_BYTES],
    pub signature: [u8; ML_DSA65_SIGNATURE_BYTES],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum AddressProofError {
    #[error("only an address with a single ML-DSA-65 key can prove its owner this way")]
    NotSingleKey,
    #[error("the public key does not belong to this address")]
    KeyMismatch,
    #[error("the proof expired")]
    Expired,
    #[error("the signature does not verify")]
    BadSignature,
}

/// What the address key signs: network, address, the verifier's challenge and the expiry.
pub fn address_proof_message(
    network: AddressNetwork,
    address: &Address,
    challenge: &[u8; ADDRESS_PROOF_CHALLENGE_BYTES],
    expires_at: u64,
) -> Hash384 {
    sha384_domain_hash(
        ADDRESS_PROOF_DOMAIN,
        &[
            network.hrp().as_bytes(),
            &[ADDRESS_FORMAT_VERSION],
            address.lock().as_bytes(),
            challenge,
            &expires_at.to_be_bytes(),
        ],
    )
}

/// Checks that the key belongs to the address and signed the challenge before `now` passed the expiry.
pub fn verify_address_proof(proof: &AddressProof, now: u64) -> Result<(), AddressProofError> {
    if proof.address.lock().auth_profile() != AuthProfile::MlDsa65 {
        return Err(AddressProofError::NotSingleKey);
    }
    if SpendLock::for_mldsa65(&proof.public_key) != proof.address.lock() {
        return Err(AddressProofError::KeyMismatch);
    }
    if now > proof.expires_at {
        return Err(AddressProofError::Expired);
    }
    let message = address_proof_message(
        proof.network,
        &proof.address,
        &proof.challenge,
        proof.expires_at,
    );
    MlDsa65PublicKey::from_bytes(proof.public_key)
        .verify(
            &message.0,
            ADDRESS_PROOF_CONTEXT,
            &MlDsa65Signature::from_bytes(proof.signature),
        )
        .map_err(|_| AddressProofError::BadSignature)
}

#[cfg(test)]
#[path = "address_proof_tests.rs"]
mod tests;
