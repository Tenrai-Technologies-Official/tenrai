use super::*;
use serde_json::json;
use tenrai_client_api::{FinalizedUtxoPresenceResponse, UtxoPresenceProof};
fn selected_fixture() -> (String, String, serde_json::Value) {
    let (request, response) = fixture();
    let answer = FinalizedUtxoPresenceResponse {
        api_version: response.api_version,
        network: response.network,
        chain_id: response.chain_id,
        anchor: response.anchor,
        state_commitment: response.state_commitment,
        proofs: response
            .proofs
            .into_iter()
            .map(|row| UtxoPresenceProof {
                outpoint: row.outpoint,
                record: Some(row.record),
                proof: row.proof,
            })
            .collect(),
    };
    let address = tenrai_primitives::Address::new(SpendLock::key_mldsa65([8; 40]).unwrap())
        .to_text(tenrai_primitives::AddressNetwork::Testnet);
    let expected = json!({"chain_id":answer.chain_id,"network":answer.network,"coins":[{
        "outpoint":request.outpoints[0],"address":address,"amount":"42","created_finalized_height":11,"source":"regular"}]});
    (
        serde_json::to_string(&request).unwrap(),
        serde_json::to_string(&answer).unwrap(),
        expected,
    )
}
#[test]
fn selected_facts_bind_amount_lock_source_height_chain_and_exact_proof_coverage() {
    let (request, response, expected) = selected_fixture();
    let verify = |expected: &serde_json::Value| {
        utxo_proof::verify_selection(&request, &response, &expected.to_string())
    };
    assert_eq!(verify(&expected), Ok(()));
    for (field, value) in [
        ("amount", json!("41")),
        ("created_finalized_height", json!(10)),
        ("source", json!("work_reward")),
        (
            "address",
            json!(
                tenrai_primitives::Address::new(SpendLock::key_mldsa65([9; 40]).unwrap())
                    .to_text(tenrai_primitives::AddressNetwork::Testnet)
            ),
        ),
    ] {
        let mut changed = expected.clone();
        changed["coins"][0][field] = value;
        assert!(verify(&changed).is_err(), "{field}");
    }
    let mut changed = expected.clone();
    changed["chain_id"] = json!(id(99));
    assert!(verify(&changed).is_err());
    let mut changed = expected.clone();
    changed["coins"] = json!([]);
    assert!(verify(&changed).is_err());
    let mut changed = expected.clone();
    changed["coins"] = json!([expected["coins"][0], expected["coins"][0]]);
    assert!(verify(&changed).is_err());
    let mut absent: serde_json::Value = serde_json::from_str(&response).unwrap();
    absent["proofs"][0]["record"] = serde_json::Value::Null;
    assert!(
        utxo_proof::verify_selection(&request, &absent.to_string(), &expected.to_string()).is_err()
    );
    let mut corrupted: serde_json::Value = serde_json::from_str(&response).unwrap();
    corrupted["anchor"]["state_root"] = json!(id(99));
    assert!(
        utxo_proof::verify_selection(&request, &corrupted.to_string(), &expected.to_string())
            .is_err()
    );
    let huge = " ".repeat(8 * 1024 + 1);
    assert!(utxo_proof::verify_selection(&request, &response, &huge).is_err());
}

#[test]
fn canonical_conditional_input_reader_reuses_presence_coverage_and_never_trusts_an_amount_hint() {
    let (request, response, expected) = selected_fixture();
    let mut selection = expected.clone();
    selection["coins"][0]
        .as_object_mut()
        .unwrap()
        .retain(|name, _| name == "outpoint" || name == "address");
    let decoded: serde_json::Value = serde_json::from_str(
        &utxo_proof::read_selection(&request, &response, &selection.to_string()).unwrap(),
    )
    .unwrap();
    assert_eq!(decoded[0]["amount"], "42");
    assert_eq!(decoded[0]["created_finalized_height"], "11");
    let mut low = selection.clone();
    low["coins"][0]["amount"] = json!("1");
    assert!(utxo_proof::read_selection(&request, &response, &low.to_string()).is_err());
    let mut altered: serde_json::Value = serde_json::from_str(&response).unwrap();
    let wire = altered["proofs"][0]["record"].as_str().unwrap();
    let mut bytes = hex::decode(wire).unwrap();
    bytes[67] ^= 1;
    altered["proofs"][0]["record"] = json!(hex::encode(bytes));
    assert!(
        utxo_proof::read_selection(&request, &altered.to_string(), &selection.to_string()).is_err()
    );
    let mut foreign = selection.clone();
    foreign["chain_id"] = json!(id(99));
    assert!(utxo_proof::read_selection(&request, &response, &foreign.to_string()).is_err());
    let mut absent: serde_json::Value = serde_json::from_str(&response).unwrap();
    absent["proofs"][0]["record"] = serde_json::Value::Null;
    assert!(
        utxo_proof::read_selection(&request, &absent.to_string(), &selection.to_string()).is_err()
    );
}
