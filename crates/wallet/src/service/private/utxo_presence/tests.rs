use super::*;
use tenrai_client_api::{
    FinalizedCut, FinalizedStateCommitmentHex, Hash384Hex, OutPointDto, UtxoMembershipProofHex,
    UtxoMembershipRecordHex, UtxoPresenceProof,
};
use tenrai_traidag::{
    StateCommitment, UtxoMap, UtxoMemoryNodeStore, UtxoRecord, UtxoSource, ValueRoot,
    encode_utxo_membership_proof,
};
fn fixture() -> (
    Trust,
    FinalizedUtxoProofRequest,
    FinalizedUtxoPresenceResponse,
    UtxoMembershipProofHex,
) {
    let hash = |mark| Hash384([mark; 48]);
    let point = tenrai_traidag::OutPoint {
        transaction_id: hash(9),
        output_index: 0,
    };
    let live = UtxoRecord::new(
        point,
        42,
        tenrai_primitives::SpendLock::BURN,
        1,
        UtxoSource::Regular,
    )
    .unwrap();
    let mut nodes = UtxoMemoryNodeStore::default();
    let empty = UtxoMap::empty();
    let delta = empty.insert(&nodes, live).unwrap();
    let map = empty.apply_to_memory_store(&mut nodes, &delta).unwrap();
    let state = StateCommitment::new(
        1,
        11,
        ValueRoot::new(map.root(), 42),
        hash(1),
        tenrai_traidag::AvailabilityQueue::empty_root(),
        hash(2),
        hash(3),
        hash(4),
        hash(5),
        hash(6),
        hash(7),
        hash(8),
        hash(9),
        hash(10),
        hash(11),
        hash(12),
        hash(13),
        hash(14),
    );
    let anchor = FinalizedCut {
        height: 11,
        cut_id: Hash384Hex::new(hash(1)),
        state_root: Hash384Hex::new(state.root()),
        validator_set_id: Hash384Hex::new(hash(2)),
    };
    let outpoint = OutPointDto {
        transaction_id: Hash384Hex::new(point.transaction_id),
        output_index: 0,
    };
    let request = FinalizedUtxoProofRequest {
        api_version: ApiVersion::V1,
        anchor,
        outpoints: vec![outpoint],
    };
    let response = FinalizedUtxoPresenceResponse {
        api_version: ApiVersion::V1,
        network: Network::Development,
        chain_id: Hash384Hex::new(hash(7)),
        anchor,
        state_commitment: FinalizedStateCommitmentHex::from_bytes(state.encode()),
        proofs: vec![UtxoPresenceProof {
            outpoint,
            record: Some(UtxoMembershipRecordHex::from_bytes(live.encode())),
            proof: UtxoMembershipProofHex::from_bytes(&encode_utxo_membership_proof(
                &map.prove(&nodes, point).unwrap(),
            ))
            .unwrap(),
        }],
    };
    // This component exercises proof/chain binding after the separately tested signed HTTP envelope.
    let trust = Trust {
        identity: [0; NODE_IDENTITY_BYTES],
        public_key: Box::new([0; ML_DSA65_PUBLIC_KEY_BYTES]),
        chain_id: hash(7),
        network: Network::Development,
    };
    let absent = tenrai_traidag::OutPoint {
        transaction_id: point.transaction_id,
        output_index: 1,
    };
    let absence = UtxoMembershipProofHex::from_bytes(&encode_utxo_membership_proof(
        &map.prove(&nodes, absent).unwrap(),
    ))
    .unwrap();
    (trust, request, response, absence)
}
#[test]
fn native_presence_verifies_absence_without_releasing_positive_membership_callers() {
    let (trust, mut request, mut response, absence) = fixture();
    assert_eq!(
        verify_presence(&trust, &request, &response).unwrap()[0]
            .unwrap()
            .amount(),
        42
    );
    response.proofs[0].record = None;
    assert!(verify_presence(&trust, &request, &response).is_err());
    request.outpoints[0].output_index = 1;
    response.proofs[0].outpoint = request.outpoints[0];
    assert!(
        verify_presence(&trust, &request, &response).is_err(),
        "a positive proof for another key is not automatically an absence proof"
    );
    response.proofs[0].proof = absence;
    assert_eq!(
        verify_presence(&trust, &request, &response).unwrap(),
        vec![None]
    );
    let mut bad = response.clone();
    bad.chain_id = Hash384Hex::new(Hash384([99; 48]));
    assert!(verify_presence(&trust, &request, &bad).is_err());
    let mut bad = response.clone();
    bad.network = Network::Mainnet;
    assert!(verify_presence(&trust, &request, &bad).is_err());
    let mut bad = response.clone();
    bad.anchor.height += 1;
    assert!(verify_presence(&trust, &request, &bad).is_err());
    let mut bad = response;
    bad.proofs.clear();
    assert!(verify_presence(&trust, &request, &bad).is_err());
}
