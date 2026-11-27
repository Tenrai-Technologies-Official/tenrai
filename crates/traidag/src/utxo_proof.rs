use crate::{
    OutPoint, StateCommitment, StateCommitmentError, UtxoMap, UtxoMapError, UtxoProof, UtxoRecord,
};
use tenrai_primitives::Hash384;
use thiserror::Error;

/// The maximum wire size accepted for one UTXO membership proof.
pub const MAX_UTXO_MEMBERSHIP_PROOF_BYTES: usize = crate::utxo_map::MAX_UTXO_MEMBERSHIP_PROOF_BYTES;

#[derive(Debug, Error, Eq, PartialEq)]
pub enum UtxoMembershipProofError {
    #[error("finalized state commitment is invalid: {0}")]
    State(#[from] StateCommitmentError),
    #[error("state commitment does not match the finalized state root")]
    StateRootMismatch,
    #[error("state commitment does not match the finalized height")]
    StateHeightMismatch,
    #[error("UTXO record was created after the proof state")]
    RecordAfterState,
    #[error("proven UTXO map total does not match the finalized state commitment")]
    StateTotalMismatch,
    #[error(transparent)]
    Utxo(#[from] UtxoMapError),
}

/// Encodes a UTXO membership proof for transport.
pub fn encode_utxo_membership_proof(proof: &UtxoProof) -> Vec<u8> {
    UtxoMap::encode_membership_proof(proof)
}

/// Decodes a UTXO membership proof with consensus limits.
pub fn decode_utxo_membership_proof(bytes: &[u8]) -> Result<UtxoProof, UtxoMapError> {
    UtxoMap::decode_membership_proof(bytes)
}

/// Checks that a state commitment belongs to the fixed finalized anchor.
pub fn verify_finalized_state_anchor(
    state: &StateCommitment,
    expected_state_root: Hash384,
    expected_height: u64,
) -> Result<(), UtxoMembershipProofError> {
    if state.root() != expected_state_root {
        return Err(UtxoMembershipProofError::StateRootMismatch);
    }
    if state.height() != expected_height {
        return Err(UtxoMembershipProofError::StateHeightMismatch);
    }
    Ok(())
}

/// Verifies one live output against an already anchored finalized state.
pub fn verify_utxo_membership_at_state(
    state: &StateCommitment,
    outpoint: OutPoint,
    record_bytes: &[u8],
    proof: &UtxoProof,
) -> Result<UtxoRecord, UtxoMembershipProofError> {
    let map = UtxoMap::from_root(state.utxo().root());
    let (record, total) = map.verify_membership_with_total(outpoint, record_bytes, proof)?;
    if total != state.utxo().subtotal() {
        return Err(UtxoMembershipProofError::StateTotalMismatch);
    }
    if record.created_finalized_height() > state.height() {
        return Err(UtxoMembershipProofError::RecordAfterState);
    }
    Ok(record)
}

/// Verifies one live output at a finalized anchor; the caller authenticates the anchor.
pub fn verify_finalized_utxo_membership(
    expected_state_root: Hash384,
    expected_height: u64,
    state_bytes: &[u8],
    outpoint: OutPoint,
    record_bytes: &[u8],
    proof_bytes: &[u8],
) -> Result<UtxoRecord, UtxoMembershipProofError> {
    let state = StateCommitment::from_bytes(state_bytes)?;
    verify_finalized_state_anchor(&state, expected_state_root, expected_height)?;
    let proof = decode_utxo_membership_proof(proof_bytes)?;
    verify_utxo_membership_at_state(&state, outpoint, record_bytes, &proof)
}

/// Verifies presence or absence at an independently authenticated finalized anchor.
/// Absence never establishes which historical transaction consumed an output.
pub fn verify_finalized_utxo_presence(
    expected_state_root: Hash384,
    expected_height: u64,
    state_bytes: &[u8],
    outpoint: OutPoint,
    record_bytes: Option<&[u8]>,
    proof_bytes: &[u8],
) -> Result<Option<UtxoRecord>, UtxoMembershipProofError> {
    let state = StateCommitment::from_bytes(state_bytes)?;
    verify_finalized_state_anchor(&state, expected_state_root, expected_height)?;
    let proof = decode_utxo_membership_proof(proof_bytes)?;
    match record_bytes {
        Some(bytes) => verify_utxo_membership_at_state(&state, outpoint, bytes, &proof).map(Some),
        None => {
            let total = UtxoMap::from_root(state.utxo().root())
                .verify_absence_with_total(outpoint, &proof)?;
            if total != state.utxo().subtotal() {
                return Err(UtxoMembershipProofError::StateTotalMismatch);
            }
            Ok(None)
        }
    }
}

#[cfg(test)]
#[path = "tests/utxo_proof.rs"]
mod tests;
