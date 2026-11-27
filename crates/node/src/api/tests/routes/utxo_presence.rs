use super::*;
use tenrai_client_api::{FinalizedUtxoPresenceResponse, FinalizedUtxoProofRequest, OutPointDto};
#[tokio::test]
async fn a_missing_output_has_a_bound_absence_proof_while_membership_stays_strict() {
    let (router, _, path) = api_with_cuts("api-presence-proof", 1);
    let (_, status) = get(&router, "/v1/node/status").await;
    let anchor: FinalizedCut = serde_json::from_value(status["finalized"].clone()).unwrap();
    let point = OutPointDto {
        transaction_id: Hash384Hex::new(Hash384([0xa9; 48])),
        output_index: 7,
    };
    let request = FinalizedUtxoProofRequest {
        api_version: tenrai_client_api::ApiVersion::V1,
        anchor,
        outpoints: vec![point],
    };
    let body = serde_json::to_value(&request).unwrap();
    let (status, value) = post(&router, "/v1/proofs/utxo-presence", body.clone()).await;
    assert_eq!(status, StatusCode::OK);
    let answer: FinalizedUtxoPresenceResponse = serde_json::from_value(value).unwrap();
    answer.validate_for(&request).unwrap();
    assert_eq!(answer.proofs[0].record, None);
    assert_eq!(
        tenrai_traidag::verify_finalized_utxo_presence(
            anchor.state_root.hash(),
            anchor.height,
            answer.state_commitment.as_bytes(),
            OutPoint {
                transaction_id: point.transaction_id.hash(),
                output_index: point.output_index
            },
            None,
            &answer.proofs[0].proof.decode()
        ),
        Ok(None)
    );
    let (status, _) = post(&router, "/v1/proofs/utxos", body).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let mut wrong = request.clone();
    wrong.anchor.state_root = Hash384Hex::new(Hash384([0xbb; 48]));
    let (status, _) = post(
        &router,
        "/v1/proofs/utxo-presence",
        serde_json::to_value(wrong).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let mut wrong = request;
    wrong.outpoints.push(point);
    let (status, _) = post(
        &router,
        "/v1/proofs/utxo-presence",
        serde_json::to_value(wrong).unwrap(),
    )
    .await;
    assert!(status.is_client_error());
    drop(router);
    let _ = std::fs::remove_dir_all(path);
}
