use super::{address, key, manifest};
use crate::{authorize, build, error::ApiError, manifest::Context, native, view};
use serde_json::{Value, json};
use tenrai_auth::ML_DSA65_SIGNING_RANDOMNESS_BYTES;
use tenrai_wire::SPEND_CONTEXT;

fn context() -> Context {
    let mut document: Value = serde_json::from_str(&manifest(1)).unwrap();
    document["protocol_version"] = json!(2);
    Context::parse(&document.to_string()).unwrap()
}

#[test]
fn htlc_claim_and_refund_build_quote_sign_and_verify_with_the_same_rules_as_nodes() {
    let context = context();
    let claim = key(31);
    let refund = key(32);
    let secret = [0xa5; 32];
    let hash = native::hash(&secret).unwrap();
    let created: Value = serde_json::from_str(
        &native::create(
            &json!({
                "type":"htlc", "claim_address":address(&claim), "refund_address":address(&refund),
                "hash_hex":hash, "refund_height":"100",
            })
            .to_string(),
            "testnet100",
        )
        .unwrap(),
    )
    .unwrap();
    let descriptor = created["descriptor_hex"].as_str().unwrap();
    assert_eq!(created["claim_address"], address(&claim));
    assert_eq!(created["refund_address"], address(&refund));
    assert_eq!(created["refund_height"], "100");
    assert_eq!(
        native::address(descriptor, "testnet100").unwrap(),
        created["address"]
    );
    assert_eq!(
        serde_json::from_str::<Value>(&native::inspect(descriptor, "testnet100").unwrap()).unwrap(),
        created
    );

    for (branch, from, until, signer, preimage) in [
        ("claim", 41, 99, &claim, hex::encode(secret)),
        ("refund", 100, 120, &refund, String::new()),
    ] {
        let body = build::encode_body(
            &json!({
                "valid_from_height":from.to_string(), "valid_until_height":until.to_string(),
                "inputs":[{"transaction_id":"ab".repeat(48),"output_index":"0"}],
                "outputs":[{"address":address(signer),"amount":"90000"}],
            })
            .to_string(),
            &context,
        )
        .unwrap();
        let previous = json!({"address":created["address"],"amount":"100000"}).to_string();
        let message = native::signing_message(
            &body, "0", &previous, descriptor, branch, &preimage, &context,
        )
        .unwrap();
        let signature = signer
            .sign(
                &message,
                SPEND_CONTEXT,
                [7; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
            )
            .unwrap();
        let witness = native::encode_witness(
            descriptor,
            branch,
            &preimage,
            signer.public_key().as_bytes(),
            signature.as_bytes(),
        )
        .unwrap();
        let wire = authorize::assemble(&body, &witness, &context).unwrap();
        let anchors = format!("[{previous}]");
        assert_eq!(authorize::verify(&wire, &anchors, None, &context), Ok(()));
        let quote: Value = serde_json::from_str(
            &native::quote(
                &body,
                &json!([{
                    "descriptor_hex":descriptor,"branch":branch,"preimage_hex":preimage,
                }])
                .to_string(),
                &context,
            )
            .unwrap(),
        )
        .unwrap();
        let inspected: Value =
            serde_json::from_str(&view::inspect_transaction(&wire, &context).unwrap()).unwrap();
        assert_eq!(quote["mass"], inspected["mass"]);
        assert_eq!(quote["wire_bytes"], wire.len().to_string());
        assert_eq!(inspected["witnesses"][0]["branch"], branch);
        assert_eq!(inspected["witnesses"][0]["descriptor_hex"], descriptor);
        let wrong_previous = json!([{"address":created["address"],"amount":"100001"}]);
        assert_eq!(
            authorize::verify(&wire, &wrong_previous.to_string(), None, &context),
            Err(ApiError::Authorization)
        );
    }
}

#[test]
fn signing_helpers_reject_expired_claim_and_wrong_descriptor_before_releasing_a_message() {
    let context = context();
    let signer = key(33);
    let lock: Value = serde_json::from_str(
        &native::create(
            &json!({
                "type":"htlc","claim_address":address(&signer),"refund_address":address(&key(34)),
                "hash_hex":native::hash(&[1;32]).unwrap(),"refund_height":"100",
            })
            .to_string(),
            "testnet100",
        )
        .unwrap(),
    )
    .unwrap();
    let body = build::encode_body(
        &json!({
            "valid_from_height":"41","valid_until_height":"100",
            "inputs":[{"transaction_id":"ab".repeat(48),"output_index":"0"}],
            "outputs":[{"address":address(&signer),"amount":"1"}],
        })
        .to_string(),
        &context,
    )
    .unwrap();
    let previous = json!({"address":lock["address"],"amount":"100000"}).to_string();
    assert_eq!(
        native::signing_message(
            &body,
            "0",
            &previous,
            lock["descriptor_hex"].as_str().unwrap(),
            "claim",
            &hex::encode([1; 32]),
            &context
        ),
        Err(ApiError::Authorization)
    );
    let previous = json!({"address":address(&signer),"amount":"100000"}).to_string();
    assert_eq!(
        native::signing_message(
            &body,
            "0",
            &previous,
            lock["descriptor_hex"].as_str().unwrap(),
            "refund",
            "",
            &context
        ),
        Err(ApiError::Authorization)
    );
}

#[test]
fn descriptor_api_rejects_noncanonical_heights_secrets_and_nested_owners() {
    let owner = address(&key(35));
    for height in ["0", "01", "18446744073709551616", "-1"] {
        assert!(
            native::create(
                &json!({"type":"timelock","owner_address":owner,"unlock_height":height})
                    .to_string(),
                "testnet100"
            )
            .is_err()
        );
    }
    let created: Value = serde_json::from_str(
        &native::create(
            &json!({"type":"timelock","owner_address":owner,"unlock_height":"100"}).to_string(),
            "testnet100",
        )
        .unwrap(),
    )
    .unwrap();
    assert!(
        native::create(
            &json!({"type":"timelock","owner_address":created["address"],"unlock_height":"100"})
                .to_string(),
            "testnet100"
        )
        .is_err()
    );
    assert!(native::hash(&[]).is_err());
    assert!(native::hash(&[1; 65]).is_err());
    assert!(
        native::inspect(
            &format!("{}00", created["descriptor_hex"].as_str().unwrap()),
            "testnet100"
        )
        .is_err()
    );
}
