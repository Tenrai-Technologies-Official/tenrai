//! Exact selected facts reuse the canonical UTXO decoder and authenticated presence verifier.
use super::*;
use serde::Deserialize;
use tenrai_client_api::{AtomAmount, Hash384Hex, Network, OutPointDto, UtxoSource};
use tenrai_traidag::{UtxoRecord, UtxoSource as CoreSource};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    chain_id: Hash384Hex,
    network: Network,
    coins: Vec<Expected>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Expected {
    outpoint: OutPointDto,
    address: String,
    amount: AtomAmount,
    created_finalized_height: u64,
    #[serde(default)]
    source: Option<UtxoSource>,
}
pub(crate) fn verify(request: &str, response: &str, expected: &str) -> Result<(), ApiError> {
    super::verify_presence(request, response)?;
    let request: FinalizedUtxoProofRequest =
        parse_json(request, MAX_UTXO_PROOF_REQUEST_JSON_BYTES)?;
    let response: FinalizedUtxoPresenceResponse =
        parse_json(response, MAX_UTXO_PROOF_RESPONSE_JSON_BYTES)?;
    let selected: Selection = parse_json(expected, 8 * 1024)?;
    if selected.chain_id != response.chain_id
        || selected.network != response.network
        || selected.coins.is_empty()
        || selected.coins.len() != response.proofs.len()
    {
        return Err(ApiError::UtxoProof);
    }
    for (expected, proof) in selected.coins.iter().zip(&response.proofs) {
        if expected.outpoint != proof.outpoint {
            return Err(ApiError::UtxoProof);
        }
        let record =
            UtxoRecord::decode(proof.record.as_ref().ok_or(ApiError::UtxoProof)?.as_bytes())
                .map_err(|_| ApiError::UtxoProof)?;
        let lock = crate::text::lock_for(
            &expected.address,
            selected.network.address_network(),
            "address",
        )?;
        let source = match record.source() {
            CoreSource::Regular => UtxoSource::Regular,
            CoreSource::Genesis => UtxoSource::Genesis,
            CoreSource::WorkReward => UtxoSource::WorkReward,
            CoreSource::StakeReward => UtxoSource::StakeReward,
            CoreSource::PrivateExit => UtxoSource::PrivateExit,
        };
        if record.amount() != expected.amount.atoms()
            || record.lock() != lock
            || record.created_finalized_height() != expected.created_finalized_height
            || record.created_finalized_height() > request.anchor.height
            || expected.source.is_some_and(|expected| expected != source)
        {
            return Err(ApiError::UtxoProof);
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadSelection {
    chain_id: Hash384Hex,
    network: Network,
    coins: Vec<ReadExpected>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadExpected {
    outpoint: OutPointDto,
    address: String,
}
/// Decode only after authenticating presence under the caller's independently verified finalized head.
pub(crate) fn read(request: &str, response: &str, expected: &str) -> Result<String, ApiError> {
    super::verify_presence(request, response)?;
    let request: FinalizedUtxoProofRequest =
        parse_json(request, MAX_UTXO_PROOF_REQUEST_JSON_BYTES)?;
    let response: FinalizedUtxoPresenceResponse =
        parse_json(response, MAX_UTXO_PROOF_RESPONSE_JSON_BYTES)?;
    let expected: ReadSelection = parse_json(expected, 8 * 1024)?;
    if expected.chain_id != response.chain_id
        || expected.network != response.network
        || expected.coins.is_empty()
        || expected.coins.len() != response.proofs.len()
    {
        return Err(ApiError::UtxoProof);
    }
    let mut records = Vec::with_capacity(expected.coins.len());
    for (expected, proof) in expected.coins.iter().zip(&response.proofs) {
        if expected.outpoint != proof.outpoint {
            return Err(ApiError::UtxoProof);
        }
        let record =
            UtxoRecord::decode(proof.record.as_ref().ok_or(ApiError::UtxoProof)?.as_bytes())
                .map_err(|_| ApiError::UtxoProof)?;
        let lock = crate::text::lock_for(
            &expected.address,
            response.network.address_network(),
            "address",
        )?;
        if record.lock() != lock || record.created_finalized_height() > request.anchor.height {
            return Err(ApiError::UtxoProof);
        }
        let source = match record.source() {
            CoreSource::Regular => UtxoSource::Regular,
            CoreSource::Genesis => UtxoSource::Genesis,
            CoreSource::WorkReward => UtxoSource::WorkReward,
            CoreSource::StakeReward => UtxoSource::StakeReward,
            CoreSource::PrivateExit => UtxoSource::PrivateExit,
        };
        records.push(serde_json::json!({
            "outpoint": expected.outpoint, "address": expected.address,
            "amount": record.amount().to_string(), "created_finalized_height": record.created_finalized_height().to_string(),
            "source": source,
        }));
    }
    serde_json::to_string(&records).map_err(|_| ApiError::Response)
}
