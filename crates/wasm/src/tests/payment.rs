use super::{address, context, key, sign};
use crate::{authorize, build, error::ApiError, view};
use tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES;
use tenrai_wire::{MLDSA65_SIGNATURE_BYTES, OPERATION_CONTEXT, SPEND_CONTEXT};

fn request(owner: &str) -> String {
    format!(
        r#"{{
            "valid_from_height": "41",
            "valid_until_height": "140",
            "inputs": [
                {{"transaction_id": "{}", "output_index": "1"}},
                {{"transaction_id": "{}", "output_index": "0"}}
            ],
            "outputs": [{{"address": "{owner}", "amount": "700"}}],
            "payload_hex": "cafe"
        }}"#,
        "bb".repeat(48),
        "aa".repeat(48),
    )
}

fn previous(owner: &str, amount: u128) -> String {
    format!(r#"{{"address":"{owner}","amount":"{amount}"}}"#)
}

#[test]
fn a_payment_is_built_signed_assembled_and_verified() {
    let context = context(1);
    let owner = key(7);
    let owner_address = address(&owner);
    let body = build::encode_body(&request(&owner_address), &context).unwrap();

    let decoded = build::decode_body(&body, &context).unwrap();
    assert_eq!(decoded.inputs()[0].transaction_id.as_bytes(), &[0xaa; 48]);
    assert_eq!(decoded.valid_until_height(), 140);

    let quote: serde_json::Value =
        serde_json::from_str(&authorize::quote(&body, &context).unwrap()).unwrap();
    assert_eq!(quote["witnesses"], "2");

    let mut witnesses = Vec::new();
    for (index, amount) in [(0, 500_u128), (1, 400)] {
        let message = authorize::spend_message(
            &body,
            &index.to_string(),
            &previous(&owner_address, amount),
            &context,
        )
        .unwrap();
        assert_eq!(message.len(), 48);
        witnesses.extend(sign(&owner, &message, SPEND_CONTEXT));
    }
    let wire = authorize::assemble(&body, &witnesses, &context).unwrap();

    let inspected: serde_json::Value =
        serde_json::from_str(&view::inspect_transaction(&wire, &context).unwrap()).unwrap();
    assert_eq!(inspected["body"]["kind"], "payment");
    assert_eq!(inspected["body"]["payload_hex"], "cafe");
    assert_eq!(inspected["mass"], quote["mass"]);
    assert_eq!(
        inspected["transaction_id"],
        view::transaction_id(&body, &context).unwrap()
    );

    let anchors = format!(
        "[{},{}]",
        previous(&owner_address, 500),
        previous(&owner_address, 400)
    );
    assert_eq!(authorize::verify(&wire, &anchors, None, &context), Ok(()));
    let wrong_amounts = format!(
        "[{},{}]",
        previous(&owner_address, 400),
        previous(&owner_address, 500)
    );
    assert_eq!(
        authorize::verify(&wire, &wrong_amounts, None, &context),
        Err(ApiError::Authorization)
    );
}

#[test]
fn a_batch_payment_uses_one_body_and_one_input_authorization() {
    let context = context(1);
    let owner = key(15);
    let first_recipient = address(&key(16));
    let second_recipient = address(&key(17));
    let owner_address = address(&owner);
    let request = format!(
        r#"{{
            "valid_from_height": "41",
            "valid_until_height": "140",
            "inputs": [{{"transaction_id": "{}", "output_index": "0"}}],
            "outputs": [
                {{"address": "{first_recipient}", "amount": "300"}},
                {{"address": "{second_recipient}", "amount": "400"}}
            ]
        }}"#,
        "cc".repeat(48),
    );
    let body = build::encode_body(&request, &context).unwrap();
    let quote: serde_json::Value =
        serde_json::from_str(&authorize::quote(&body, &context).unwrap()).unwrap();
    assert_eq!(quote["witnesses"], "1");

    let message =
        authorize::spend_message(&body, "0", &previous(&owner_address, 1_000), &context).unwrap();
    let wire =
        authorize::assemble(&body, &sign(&owner, &message, SPEND_CONTEXT), &context).unwrap();
    let inspected: serde_json::Value =
        serde_json::from_str(&view::inspect_transaction(&wire, &context).unwrap()).unwrap();

    assert_eq!(inspected["body"]["kind"], "payment");
    assert_eq!(inspected["body"]["outputs"].as_array().unwrap().len(), 2);
    assert_eq!(
        authorize::verify(
            &wire,
            &format!("[{}]", previous(&owner_address, 1_000)),
            None,
            &context
        ),
        Ok(())
    );
}

#[test]
fn a_signature_under_the_wrong_context_does_not_authorize_a_spend() {
    let context = context(1);
    let owner = key(8);
    let owner_address = address(&owner);
    let body = build::encode_body(&request(&owner_address), &context).unwrap();
    let mut witnesses = Vec::new();
    for index in 0..2 {
        let message = authorize::spend_message(
            &body,
            &index.to_string(),
            &previous(&owner_address, 450),
            &context,
        )
        .unwrap();
        witnesses.extend(sign(&owner, &message, OPERATION_CONTEXT));
    }
    let wire = authorize::assemble(&body, &witnesses, &context).unwrap();
    let anchors = format!(
        "[{},{}]",
        previous(&owner_address, 450),
        previous(&owner_address, 450)
    );
    assert_eq!(
        authorize::verify(&wire, &anchors, None, &context),
        Err(ApiError::Authorization)
    );
}

#[test]
fn referenced_input_profiles_quote_and_verify_with_their_finalized_key() {
    let context = context(1);
    let owner = key(12);
    let owner_address = address(&owner);
    let body = build::encode_body(&request(&owner_address), &context).unwrap();
    let inline: serde_json::Value =
        serde_json::from_str(&authorize::quote(&body, &context).unwrap()).unwrap();
    let referenced: serde_json::Value = serde_json::from_str(
        &authorize::quote_with_input_profiles(&body, r#"["referenced","inline"]"#, &context)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        inline["mass"].as_str().unwrap().parse::<u64>().unwrap()
            - referenced["mass"].as_str().unwrap().parse::<u64>().unwrap(),
        MLDSA65_PUBLIC_KEY_BYTES as u64
    );
    assert_eq!(referenced["witnesses"], "2");

    let first_message =
        authorize::spend_message(&body, "0", &previous(&owner_address, 500), &context).unwrap();
    let first_signature = owner
        .sign(
            &first_message,
            SPEND_CONTEXT,
            [12; tenrai_auth::ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
    let mut witnesses =
        authorize::encode_witness_with_profile("referenced", None, first_signature.as_bytes())
            .unwrap();
    let second_message =
        authorize::spend_message(&body, "1", &previous(&owner_address, 400), &context).unwrap();
    witnesses.extend(sign(&owner, &second_message, SPEND_CONTEXT));
    let wire = authorize::assemble(&body, &witnesses, &context).unwrap();
    let anchors = format!(
        "[{},{}]",
        previous(&owner_address, 500),
        previous(&owner_address, 400)
    );
    let keys = serde_json::to_string(&vec![hex::encode(owner.public_key().as_bytes())]).unwrap();

    assert_eq!(
        authorize::verify_with_referenced_keys(&wire, &anchors, None, &keys, &context),
        Ok(())
    );
    assert_eq!(
        authorize::verify(&wire, &anchors, None, &context),
        Err(ApiError::Authorization)
    );
}

#[test]
fn reference_profiles_and_key_mappings_are_strict() {
    let context = context(1);
    let owner = key(13);
    let owner_address = address(&owner);
    let body = build::encode_body(&request(&owner_address), &context).unwrap();

    assert_eq!(
        authorize::quote_with_input_profiles(&body, r#"["referenced"]"#, &context),
        Err(ApiError::Witness)
    );
    assert_eq!(
        authorize::quote_with_input_profiles(&body, r#"["inline","unknown"]"#, &context),
        Err(ApiError::Json)
    );
    assert_eq!(
        authorize::encode_witness_with_profile("inline", None, &[1; MLDSA65_SIGNATURE_BYTES],),
        Err(ApiError::Field("witness.public_key"))
    );
    assert_eq!(
        authorize::encode_witness_with_profile(
            "referenced",
            Some(owner.public_key().as_bytes()),
            &[1; MLDSA65_SIGNATURE_BYTES],
        ),
        Err(ApiError::Field("witness.public_key"))
    );
    assert_eq!(
        authorize::encode_witness_with_profile("unknown", None, &[1; MLDSA65_SIGNATURE_BYTES],),
        Err(ApiError::Field("witness.profile"))
    );

    let message =
        authorize::spend_message(&body, "0", &previous(&owner_address, 500), &context).unwrap();
    let signature = owner
        .sign(
            &message,
            SPEND_CONTEXT,
            [13; tenrai_auth::ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
    let mut witnesses =
        authorize::encode_witness_with_profile("referenced", None, signature.as_bytes()).unwrap();
    let second =
        authorize::spend_message(&body, "1", &previous(&owner_address, 400), &context).unwrap();
    witnesses.extend(sign(&owner, &second, SPEND_CONTEXT));
    let wire = authorize::assemble(&body, &witnesses, &context).unwrap();
    let anchors = format!(
        "[{},{}]",
        previous(&owner_address, 500),
        previous(&owner_address, 400)
    );
    let owner_key = hex::encode(owner.public_key().as_bytes());
    let wrong_key = hex::encode(key(14).public_key().as_bytes());

    assert_eq!(
        authorize::verify_with_referenced_keys(&wire, &anchors, None, "[]", &context),
        Err(ApiError::Field("referenced_public_keys"))
    );
    assert_eq!(
        authorize::verify_with_referenced_keys(
            &wire,
            &anchors,
            None,
            &format!(r#"["{owner_key}","{owner_key}"]"#),
            &context,
        ),
        Err(ApiError::Field("referenced_public_keys"))
    );
    assert_eq!(
        authorize::verify_with_referenced_keys(
            &wire,
            &anchors,
            None,
            &format!(r#"["{wrong_key}"]"#),
            &context,
        ),
        Err(ApiError::Field("referenced_public_keys"))
    );
    assert_eq!(
        authorize::verify_with_referenced_keys(&wire, &anchors, None, r#"["00"]"#, &context),
        Err(ApiError::Field("referenced_public_keys"))
    );
}

#[test]
fn bodies_are_bound_to_their_manifest() {
    let owner = key(9);
    let body = build::encode_body(&request(&address(&owner)), &context(1)).unwrap();
    assert!(matches!(
        build::decode_body(&body, &context(0x11)),
        Err(ApiError::ChainBinding)
    ));
    assert!(matches!(
        authorize::assemble(&body, &[], &context(1)),
        Err(ApiError::Witness)
    ));
}

#[test]
fn malformed_requests_are_refused_before_encoding() {
    let context = context(1);
    let owner_address = address(&key(10));
    let float = request(&owner_address).replace(r#""amount": "700""#, r#""amount": 700.5"#);
    assert_eq!(build::encode_body(&float, &context), Err(ApiError::Json));
    let zero = request(&owner_address).replace(r#""amount": "700""#, r#""amount": "0""#);
    assert!(build::encode_body(&zero, &context).is_err());
    let duplicate = request(&owner_address).replace(&"bb".repeat(48), &"aa".repeat(48));
    let duplicate = duplicate.replace(r#""output_index": "1""#, r#""output_index": "0""#);
    assert_eq!(
        build::encode_body(&duplicate, &context),
        Err(ApiError::Body)
    );
}

#[test]
fn value_totals_that_cannot_reach_consensus_are_refused_before_signing() {
    let context = context(1);
    let owner = address(&key(11));
    let request = format!(
        r#"{{
            "valid_from_height": "41",
            "valid_until_height": "140",
            "inputs": [{{"transaction_id": "{}", "output_index": "0"}}],
            "outputs": [
                {{"address": "{owner}", "amount": "{}"}},
                {{"address": "{owner}", "amount": "1"}}
            ]
        }}"#,
        "aa".repeat(48),
        u128::MAX,
    );
    assert_eq!(build::encode_body(&request, &context), Err(ApiError::Value));

    let reserved_overflow = format!(
        r#"{{
            "valid_from_height": "41",
            "valid_until_height": "140",
            "inputs": [{{"transaction_id": "{}", "output_index": "0"}}],
            "outputs": [{{"address": "{owner}", "amount": "{}"}}],
            "operation": {{
                "type": "bond",
                "data": {{
                    "validator_id": "{}",
                    "owner_address": "{owner}",
                    "reward_address": "{owner}",
                    "amount": "1"
                }}
            }}
        }}"#,
        "aa".repeat(48),
        u128::MAX,
        "bb".repeat(48),
    );
    assert_eq!(
        build::encode_body(&reserved_overflow, &context),
        Err(ApiError::Value)
    );
}
