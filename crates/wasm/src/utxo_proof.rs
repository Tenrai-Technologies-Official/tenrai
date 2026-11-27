use crate::{error::ApiError, text::parse_json};
use tenrai_client_api::{
    FinalizedUtxoPresenceResponse, FinalizedUtxoProofRequest, FinalizedUtxoProofResponse,
};

pub(crate) const MAX_UTXO_PROOF_REQUEST_JSON_BYTES: usize = 8 * 1024;
pub(crate) const MAX_UTXO_PROOF_RESPONSE_JSON_BYTES: usize = 1024 * 1024;

pub(crate) fn verify(request: &str, response: &str) -> Result<(), ApiError> {
    let request: FinalizedUtxoProofRequest =
        parse_json(request, MAX_UTXO_PROOF_REQUEST_JSON_BYTES)?;
    let response: FinalizedUtxoProofResponse =
        parse_json(response, MAX_UTXO_PROOF_RESPONSE_JSON_BYTES)?;
    response
        .validate_for(&request)
        .map_err(|_| ApiError::UtxoProof)?;

    for membership in &response.proofs {
        tenrai_traidag::verify_finalized_utxo_membership(
            response.anchor.state_root.hash(),
            response.anchor.height,
            response.state_commitment.as_bytes(),
            tenrai_traidag::OutPoint {
                transaction_id: membership.outpoint.transaction_id.hash(),
                output_index: membership.outpoint.output_index,
            },
            membership.record.as_bytes(),
            &membership.proof.decode(),
        )
        .map_err(|_| ApiError::UtxoProof)?;
    }

    Ok(())
}

/// Every requested row must carry either authenticated bytes or an explicit absence proof.
pub(crate) fn verify_presence(request: &str, response: &str) -> Result<(), ApiError> {
    let request: FinalizedUtxoProofRequest =
        parse_json(request, MAX_UTXO_PROOF_REQUEST_JSON_BYTES)?;
    let response: FinalizedUtxoPresenceResponse =
        parse_json(response, MAX_UTXO_PROOF_RESPONSE_JSON_BYTES)?;
    response
        .validate_for(&request)
        .map_err(|_| ApiError::UtxoProof)?;
    for row in &response.proofs {
        tenrai_traidag::verify_finalized_utxo_presence(
            request.anchor.state_root.hash(),
            request.anchor.height,
            response.state_commitment.as_bytes(),
            tenrai_traidag::OutPoint {
                transaction_id: row.outpoint.transaction_id.hash(),
                output_index: row.outpoint.output_index,
            },
            row.record
                .as_ref()
                .map(|record| record.as_bytes().as_slice()),
            &row.proof.decode(),
        )
        .map_err(|_| ApiError::UtxoProof)?;
    }
    Ok(())
}

mod selection;
pub(crate) use selection::verify as verify_selection;

pub(crate) use selection::read as read_selection;
