use super::*;
use tenrai_client_api::{FinalizedUtxoPresenceResponse, UtxoPresenceProof};
#[test]
fn wasm_presence_accepts_explicit_absence_and_rejects_live_as_absent_or_changed_coverage() {
    let (mut request, live) = fixture();
    let mut answer = FinalizedUtxoPresenceResponse {
        api_version: live.api_version,
        network: live.network,
        chain_id: live.chain_id,
        anchor: live.anchor,
        state_commitment: live.state_commitment,
        proofs: live
            .proofs
            .into_iter()
            .map(|row| UtxoPresenceProof {
                outpoint: row.outpoint,
                record: Some(row.record),
                proof: row.proof,
            })
            .collect(),
    };
    let verify = |request: &FinalizedUtxoProofRequest, answer: &FinalizedUtxoPresenceResponse| {
        utxo_proof::verify_presence(
            &serde_json::to_string(request).unwrap(),
            &serde_json::to_string(answer).unwrap(),
        )
    };
    assert_eq!(verify(&request, &answer), Ok(()));
    let live_record =
        UtxoRecord::decode(answer.proofs[0].record.as_ref().unwrap().as_bytes()).unwrap();
    let mut nodes = UtxoMemoryNodeStore::default();
    let empty = UtxoMap::empty();
    let update = empty.insert(&nodes, live_record).unwrap();
    let map = empty.apply_to_memory_store(&mut nodes, &update).unwrap();
    assert_eq!(
        map.commitment(&nodes).unwrap(),
        StateCommitment::from_bytes(answer.state_commitment.as_bytes())
            .unwrap()
            .utxo()
    );
    answer.proofs[0].record = None;
    assert_eq!(verify(&request, &answer), Err(ApiError::UtxoProof));
    request.outpoints[0].output_index += 1;
    answer.proofs[0].outpoint = request.outpoints[0];
    assert!(
        verify(&request, &answer).is_err(),
        "wrong-key membership is not an absence proof"
    );
    let absent = OutPoint {
        transaction_id: request.outpoints[0].transaction_id.hash(),
        output_index: request.outpoints[0].output_index,
    };
    answer.proofs[0].proof = UtxoMembershipProofHex::from_bytes(&encode_utxo_membership_proof(
        &map.prove(&nodes, absent).unwrap(),
    ))
    .unwrap();
    assert_eq!(verify(&request, &answer), Ok(()));
    let mut wrong = answer.clone();
    wrong.anchor.height += 1;
    assert!(verify(&request, &wrong).is_err());
    let mut wrong = answer.clone();
    wrong.proofs.clear();
    assert!(verify(&request, &wrong).is_err());
    let text = serde_json::to_string(&answer).unwrap();
    assert!(
        utxo_proof::verify(&serde_json::to_string(&request).unwrap(), &text).is_err(),
        "positive membership consumers must not accept absence"
    );
}
