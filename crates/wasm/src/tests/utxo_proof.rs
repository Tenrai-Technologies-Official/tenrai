use crate::{error::ApiError, utxo_proof};
#[path = "utxo_proof/presence.rs"]
mod presence;
use tenrai_client_api::{
    ApiVersion, FinalizedCut, FinalizedStateCommitmentHex, FinalizedUtxoProofRequest,
    FinalizedUtxoProofResponse, Hash384Hex, Network, OutPointDto, UtxoMembershipProof,
    UtxoMembershipProofHex, UtxoMembershipRecordHex,
};
use tenrai_primitives::{Hash384, SpendLock};
use tenrai_traidag::{
    OutPoint, StateCommitment, UtxoMap, UtxoMemoryNodeStore, UtxoRecord, UtxoSource, ValueRoot,
    encode_utxo_membership_proof,
};

fn id(marker: u8) -> Hash384Hex {
    Hash384Hex::new(Hash384([marker; 48]))
}

fn state(utxo: ValueRoot) -> StateCommitment {
    StateCommitment::new(
        1,
        11,
        utxo,
        Hash384([1; 48]),
        tenrai_traidag::AvailabilityQueue::empty_root(),
        Hash384([2; 48]),
        Hash384([3; 48]),
        Hash384([4; 48]),
        Hash384([5; 48]),
        Hash384([6; 48]),
        Hash384([7; 48]),
        Hash384([8; 48]),
        Hash384([9; 48]),
        Hash384([10; 48]),
        Hash384([11; 48]),
        Hash384([12; 48]),
        Hash384([13; 48]),
        Hash384([14; 48]),
    )
}

fn fixture() -> (FinalizedUtxoProofRequest, FinalizedUtxoProofResponse) {
    let record = UtxoRecord::new(
        OutPoint {
            transaction_id: Hash384([7; 48]),
            output_index: 3,
        },
        42,
        SpendLock::key_mldsa65([8; 40]).unwrap(),
        11,
        UtxoSource::Regular,
    )
    .unwrap();
    let mut store = UtxoMemoryNodeStore::default();
    let initial = UtxoMap::empty();
    let update = initial.insert(&store, record).unwrap();
    let map = initial.apply_to_memory_store(&mut store, &update).unwrap();
    let proof = map.prove(&store, record.outpoint()).unwrap();
    let state = state(map.commitment(&store).unwrap());
    let anchor = FinalizedCut {
        height: state.height(),
        cut_id: id(1),
        state_root: Hash384Hex::new(state.root()),
        validator_set_id: id(2),
    };
    let outpoint = OutPointDto {
        transaction_id: Hash384Hex::new(record.outpoint().transaction_id),
        output_index: record.outpoint().output_index,
    };
    let request = FinalizedUtxoProofRequest {
        api_version: ApiVersion::V1,
        anchor,
        outpoints: vec![outpoint],
    };
    let response = FinalizedUtxoProofResponse {
        api_version: ApiVersion::V1,
        network: Network::Testnet100,
        chain_id: id(3),
        anchor,
        state_commitment: FinalizedStateCommitmentHex::from_bytes(state.encode()),
        proofs: vec![UtxoMembershipProof {
            outpoint,
            record: UtxoMembershipRecordHex::from_bytes(record.encode()),
            proof: UtxoMembershipProofHex::from_bytes(&encode_utxo_membership_proof(&proof))
                .unwrap(),
        }],
    };
    (request, response)
}

fn json(
    request: &FinalizedUtxoProofRequest,
    response: &FinalizedUtxoProofResponse,
) -> (String, String) {
    (
        serde_json::to_string(request).unwrap(),
        serde_json::to_string(response).unwrap(),
    )
}

#[test]
fn a_finalized_utxo_membership_proof_verifies() {
    let (request, response) = fixture();
    let (request, response) = json(&request, &response);

    assert_eq!(utxo_proof::verify(&request, &response), Ok(()));
}

#[test]
fn a_proof_rejects_a_mismatched_anchor_outpoint_or_record() {
    let (mut request, mut response) = fixture();
    request.anchor.state_root = id(99);
    response.anchor.state_root = id(99);
    let (request, response) = json(&request, &response);
    assert_eq!(
        utxo_proof::verify(&request, &response),
        Err(ApiError::UtxoProof)
    );

    let (mut request, mut response) = fixture();
    request.outpoints[0].transaction_id = id(99);
    response.proofs[0].outpoint.transaction_id = id(99);
    let (request, response) = json(&request, &response);
    assert_eq!(
        utxo_proof::verify(&request, &response),
        Err(ApiError::UtxoProof)
    );

    let (request, mut response) = fixture();
    let mut record = *response.proofs[0].record.as_bytes();
    record[67] ^= 1;
    response.proofs[0].record = UtxoMembershipRecordHex::from_bytes(record);
    let (request, response) = json(&request, &response);
    assert_eq!(
        utxo_proof::verify(&request, &response),
        Err(ApiError::UtxoProof)
    );
}

#[test]
fn proof_inputs_are_bounded_and_canonical() {
    let (request, response) = fixture();
    let (request, response) = json(&request, &response);

    assert_eq!(
        utxo_proof::verify(
            &" ".repeat(utxo_proof::MAX_UTXO_PROOF_REQUEST_JSON_BYTES + 1),
            &response,
        ),
        Err(ApiError::RequestTooLarge)
    );
    assert_eq!(
        utxo_proof::verify(
            &request,
            &" ".repeat(utxo_proof::MAX_UTXO_PROOF_RESPONSE_JSON_BYTES + 1),
        ),
        Err(ApiError::RequestTooLarge)
    );

    let mut response: serde_json::Value = serde_json::from_str(&response).unwrap();
    response["proofs"][0]["proof"] = serde_json::Value::String("AA".into());
    assert_eq!(
        utxo_proof::verify(&request, &response.to_string()),
        Err(ApiError::Json)
    );
}

#[test]
fn the_browser_binding_exposes_only_the_compiled_genesis_trust_root() {
    let encoded = crate::compiled_mainnet_genesis_finality_bundle().unwrap();
    assert_eq!(
        crate::parse_compiled_mainnet_genesis_finality_bundle(&encoded).unwrap(),
        encoded
    );

    let mut altered = encoded;
    altered[0] ^= 1;
    // Constructing a JavaScript error requires a WASM host; the native test
    // exercises the same parser's typed rejection directly.
    assert!(tenrai_traidag::TrustedGenesisFinalityBundle::parse_compiled(&altered).is_err());
}

#[path = "utxo_proof/selection.rs"]
mod selection;
