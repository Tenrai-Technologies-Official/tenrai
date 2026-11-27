use crate::{
    KeyRegistry, KeyRegistryError, KeyRegistryProof, KeyRegistryRecord,
    MAX_KEY_REGISTRY_PROOF_BYTES, StateCommitment, StateCommitmentError,
};
use tenrai_primitives::{Hash384, SpendLock};
use thiserror::Error;

/// The maximum wire size accepted for one key-registry proof.
pub const MAX_FINALIZED_KEY_REGISTRY_PROOF_BYTES: usize = MAX_KEY_REGISTRY_PROOF_BYTES;

#[derive(Debug, Error, Eq, PartialEq)]
pub enum KeyRegistryProofError {
    #[error("finalized state commitment is invalid: {0}")]
    State(#[from] StateCommitmentError),
    #[error("state commitment does not match the finalized state root")]
    StateRootMismatch,
    #[error("state commitment does not match the finalized height")]
    StateHeightMismatch,
    #[error(transparent)]
    Registry(#[from] KeyRegistryError),
}

/// Encodes a key-registry proof for transport.
pub fn encode_key_registry_proof(proof: &KeyRegistryProof) -> Vec<u8> {
    KeyRegistry::encode_proof(proof)
}

/// Decodes a key-registry proof with consensus limits.
pub fn decode_key_registry_proof(bytes: &[u8]) -> Result<KeyRegistryProof, KeyRegistryError> {
    KeyRegistry::decode_proof(bytes)
}

/// Checks that a state commitment belongs to the caller's finalized anchor.
pub fn verify_finalized_key_registry_anchor(
    state: &StateCommitment,
    expected_state_root: Hash384,
    expected_height: u64,
) -> Result<(), KeyRegistryProofError> {
    if state.root() != expected_state_root {
        return Err(KeyRegistryProofError::StateRootMismatch);
    }
    if state.height() != expected_height {
        return Err(KeyRegistryProofError::StateHeightMismatch);
    }
    Ok(())
}

/// Verifies a registered ML-DSA key against an already anchored finalized state.
pub fn verify_key_registry_membership_at_state(
    state: &StateCommitment,
    lock: SpendLock,
    record_bytes: &[u8],
    proof: &KeyRegistryProof,
) -> Result<KeyRegistryRecord, KeyRegistryProofError> {
    let registry = KeyRegistry::from_root(state.key_registry_root());
    Ok(registry.verify_membership(lock, record_bytes, proof)?)
}

/// Verifies that an ML-DSA key lock is absent from an already anchored finalized state.
pub fn verify_key_registry_absence_at_state(
    state: &StateCommitment,
    lock: SpendLock,
    proof: &KeyRegistryProof,
) -> Result<(), KeyRegistryProofError> {
    let registry = KeyRegistry::from_root(state.key_registry_root());
    registry.verify_absence(lock, proof)?;
    Ok(())
}

/// Verifies a registered ML-DSA key at a finalized anchor; the caller authenticates the anchor.
pub fn verify_finalized_key_registry_membership(
    expected_state_root: Hash384,
    expected_height: u64,
    state_bytes: &[u8],
    lock: SpendLock,
    record_bytes: &[u8],
    proof_bytes: &[u8],
) -> Result<KeyRegistryRecord, KeyRegistryProofError> {
    let state = StateCommitment::from_bytes(state_bytes)?;
    verify_finalized_key_registry_anchor(&state, expected_state_root, expected_height)?;
    let proof = decode_key_registry_proof(proof_bytes)?;
    verify_key_registry_membership_at_state(&state, lock, record_bytes, &proof)
}

/// Verifies a key-registry absence proof at a finalized anchor; the caller authenticates it.
pub fn verify_finalized_key_registry_absence(
    expected_state_root: Hash384,
    expected_height: u64,
    state_bytes: &[u8],
    lock: SpendLock,
    proof_bytes: &[u8],
) -> Result<(), KeyRegistryProofError> {
    let state = StateCommitment::from_bytes(state_bytes)?;
    verify_finalized_key_registry_anchor(&state, expected_state_root, expected_height)?;
    let proof = decode_key_registry_proof(proof_bytes)?;
    verify_key_registry_absence_at_state(&state, lock, &proof)
}

#[cfg(test)]
#[path = "tests/key_registry_proof.rs"]
mod tests;
