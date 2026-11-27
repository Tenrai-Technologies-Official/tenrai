//! Locally verified bounded current UTXO facts. The caller independently authenticates the anchor.
use super::super::*;
use tenrai_client_api::FinalizedUtxoPresenceResponse;

impl Service {
    /// A missing record means cryptographically proven absence, never a404 or a partial response.
    /// Absence does not prove which historical transaction spent the output or whether it was paid.
    pub async fn finalized_utxo_presence(
        &self,
        request: &FinalizedUtxoProofRequest,
    ) -> Result<Vec<Option<tenrai_traidag::UtxoRecord>>, ServiceError> {
        request
            .validate()
            .map_err(|error| ServiceError::Document(error.to_string()))?;
        let trust = self.trust.as_ref().ok_or_else(|| {
            ServiceError::Document(
                "pin the service identity before requesting finalized presence proofs".to_owned(),
            )
        })?;
        let response: FinalizedUtxoPresenceResponse =
            self.post("/v1/proofs/utxo-presence", request).await?;
        verify_presence(trust, request, &response)
    }
}
fn verify_presence(
    trust: &Trust,
    request: &FinalizedUtxoProofRequest,
    response: &FinalizedUtxoPresenceResponse,
) -> Result<Vec<Option<tenrai_traidag::UtxoRecord>>, ServiceError> {
    response
        .validate_for(request)
        .map_err(|error| ServiceError::Document(error.to_string()))?;
    if response.network != trust.network || response.chain_id.hash() != trust.chain_id {
        return Err(ServiceError::Document(
            "the presence proof belongs to another chain".to_owned(),
        ));
    }
    response
        .proofs
        .iter()
        .map(|row| {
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
            .map_err(|error| {
                ServiceError::Document(format!("invalid finalized presence proof: {error}"))
            })
        })
        .collect()
}
#[cfg(test)]
mod tests;
