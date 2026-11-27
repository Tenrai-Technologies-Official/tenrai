use super::{address, context, key, sign};
use crate::{authorize, build, error::ApiError, hd, view};
use tenrai_wire::{
    OPERATION_CONTEXT, SPEND_CONTEXT, TransactionType, ValidatorOverlayEndpoint,
    ValidatorOverlayHost, ValidatorOverlayRoute, WireTransaction, Witness,
};

fn overlay_endpoint_hex(marker: u8) -> String {
    let mut peer_id = vec![0, 32];
    peer_id.extend([marker; 32]);
    let endpoint = ValidatorOverlayEndpoint::new(
        vec![marker; 32],
        peer_id,
        vec![
            ValidatorOverlayRoute::tcp(ValidatorOverlayHost::ipv4([198, 51, 100, marker]), 4_200)
                .unwrap(),
        ],
    )
    .unwrap();
    hex::encode(endpoint.canonical_bytes())
}

fn operation_request(funding: &str, operation: &str) -> String {
    format!(
        r#"{{
            "valid_from_height": "41",
            "valid_until_height": "90",
            "inputs": [{{"transaction_id": "{}", "output_index": "0"}}],
            "outputs": [{{"address": "{funding}", "amount": "50"}}],
            "operation": {operation}
        }}"#,
        "cc".repeat(48),
    )
}

fn signed(
    body: &[u8],
    funder: &tenrai_auth::MlDsa65KeygenSeed,
    owner: &tenrai_auth::MlDsa65KeygenSeed,
) -> Vec<u8> {
    let context = context(1);
    let spend = authorize::spend_message(
        body,
        "0",
        &format!(r#"{{"address":"{}","amount":"1000"}}"#, address(funder)),
        &context,
    )
    .unwrap();
    let mut witnesses = sign(funder, &spend, SPEND_CONTEXT);
    let operation = authorize::operation_message(body, &context).unwrap();
    witnesses.extend(sign(owner, &operation, OPERATION_CONTEXT));
    authorize::assemble(body, &witnesses, &context).unwrap()
}

fn signed_with_possession(
    body: &[u8],
    funder: &tenrai_auth::MlDsa65KeygenSeed,
    owner: &tenrai_auth::MlDsa65KeygenSeed,
    possession_public_key: &[u8],
    possession_signature: &[u8],
) -> Vec<u8> {
    let context = context(1);
    let spend = authorize::spend_message(
        body,
        "0",
        &format!(r#"{{"address":"{}","amount":"1000"}}"#, address(funder)),
        &context,
    )
    .unwrap();
    let mut witnesses = sign(funder, &spend, SPEND_CONTEXT);
    let operation = authorize::operation_message(body, &context).unwrap();
    witnesses.extend(sign(owner, &operation, OPERATION_CONTEXT));
    witnesses
        .extend(authorize::encode_witness(possession_public_key, possession_signature).unwrap());
    authorize::assemble(body, &witnesses, &context).unwrap()
}

#[test]
fn a_bond_carries_an_owner_witness_after_its_inputs() {
    let context = context(1);
    let funder = key(21);
    let owner = key(22);
    let operation = format!(
        r#"{{"type":"bond","data":{{"validator_id":"{}","owner_address":"{}","reward_address":"{}","amount":"900"}}}}"#,
        "a1".repeat(48),
        address(&owner),
        address(&owner),
    );
    let body =
        build::encode_body(&operation_request(&address(&funder), &operation), &context).unwrap();
    let quote: serde_json::Value =
        serde_json::from_str(&authorize::quote(&body, &context).unwrap()).unwrap();
    assert_eq!(quote["witnesses"], "2");

    let wire = signed(&body, &funder, &owner);
    let anchors = format!(r#"[{{"address":"{}","amount":"1000"}}]"#, address(&funder));
    assert_eq!(authorize::verify(&wire, &anchors, None, &context), Ok(()));

    let transaction = WireTransaction::from_bytes(&wire, context.limits).unwrap();
    let mut witnesses = transaction.witnesses().to_vec();
    witnesses[1] = Witness::referenced(*witnesses[1].direct_signature().unwrap());
    let operation_reference =
        WireTransaction::new(transaction.body().clone(), witnesses, context.limits)
            .unwrap()
            .canonical_bytes();
    assert_eq!(
        authorize::verify_with_referenced_keys(
            &operation_reference,
            &anchors,
            None,
            "[]",
            &context,
        ),
        Err(ApiError::Witness)
    );

    let inspected: serde_json::Value =
        serde_json::from_str(&view::inspect_transaction(&wire, &context).unwrap()).unwrap();
    assert_eq!(inspected["body"]["kind"], "bond");
    assert_eq!(inspected["body"]["operation"]["data"]["amount"], "900");
    assert!(authorize::possession_message(&body, &context).is_err());
}

#[test]
fn an_unbond_is_authorized_by_the_position_owner() {
    let context = context(1);
    let funder = key(23);
    let owner = key(24);
    let stranger = key(25);
    let operation = format!(
        r#"{{"type":"unbond","data":{{"position_id":"{}","expected_position_nonce":"3"}}}}"#,
        "d4".repeat(48),
    );
    let body =
        build::encode_body(&operation_request(&address(&funder), &operation), &context).unwrap();
    let wire = signed(&body, &funder, &owner);
    let anchors = format!(r#"[{{"address":"{}","amount":"1000"}}]"#, address(&funder));

    assert_eq!(
        authorize::verify(&wire, &anchors, Some(&address(&owner)), &context),
        Ok(())
    );
    assert_eq!(
        authorize::verify(&wire, &anchors, Some(&address(&stranger)), &context),
        Err(ApiError::Authorization)
    );
    assert_eq!(
        authorize::verify(&wire, &anchors, None, &context),
        Err(ApiError::Field("owner_address"))
    );
}

#[test]
fn a_commission_change_is_authorized_by_the_validator_owner() {
    let context = context(1);
    let funder = key(36);
    let owner = key(37);
    let operation = format!(
        r#"{{"type":"commission","data":{{"validator_id":"{}","expected_owner_nonce":"3","commission_bps":"250"}}}}"#,
        "d5".repeat(48),
    );
    let body =
        build::encode_body(&operation_request(&address(&funder), &operation), &context).unwrap();
    let wire = signed(&body, &funder, &owner);
    let anchors = format!(r#"[{{"address":"{}","amount":"1000"}}]"#, address(&funder));

    assert_eq!(
        authorize::verify(&wire, &anchors, Some(&address(&owner)), &context),
        Ok(())
    );
    let inspected: serde_json::Value =
        serde_json::from_str(&view::inspect_transaction(&wire, &context).unwrap()).unwrap();
    assert_eq!(inspected["body"]["kind"], "commission");
    assert_eq!(
        inspected["body"]["operation"]["data"]["commission_bps"],
        250
    );
}

#[test]
fn commission_requests_follow_the_v1_consensus_range() {
    let context = context(1);
    let funder = key(38);
    let request = |commission_bps| {
        format!(
            r#"{{"type":"commission","data":{{"validator_id":"{}","expected_owner_nonce":"3","commission_bps":"{commission_bps}"}}}}"#,
            "d6".repeat(48),
        )
    };

    for commission_bps in ["0", "10", "260", "1000"] {
        assert!(
            build::encode_body(
                &operation_request(&address(&funder), &request(commission_bps)),
                &context,
            )
            .is_ok()
        );
    }
    for commission_bps in ["1", "99", "1001"] {
        assert_eq!(
            build::encode_body(
                &operation_request(&address(&funder), &request(commission_bps)),
                &context,
            ),
            Err(ApiError::Range("commission_bps"))
        );
    }
}

#[test]
fn remaining_staking_operation_requests_keep_their_native_kinds() {
    let context = context(1);
    let funder = key(39);
    let owner = key(40);
    let requests = [
        (
            format!(
                r#"{{"type":"exit","data":{{"validator_id":"{}","expected_owner_nonce":"3"}}}}"#,
                "d7".repeat(48),
            ),
            TransactionType::Exit,
        ),
        (
            format!(
                r#"{{"type":"withdraw","data":{{"position_id":"{}","expected_position_nonce":"3"}}}}"#,
                "d8".repeat(48),
            ),
            TransactionType::Withdraw,
        ),
        (
            format!(
                r#"{{"type":"reward_lock","data":{{"position_id":"{}","expected_position_nonce":"3","new_reward_address":"{}"}}}}"#,
                "d9".repeat(48),
                address(&owner),
            ),
            TransactionType::RewardLock,
        ),
        (
            format!(
                r#"{{"type":"heartbeat","data":{{"validator_id":"{}","expected_consensus_key_version":"2","expected_heartbeat_epoch":"5"}}}}"#,
                "da".repeat(48),
            ),
            TransactionType::Heartbeat,
        ),
    ];

    for (operation, kind) in requests {
        let body = build::encode_body(&operation_request(&address(&funder), &operation), &context)
            .unwrap();
        assert_eq!(
            build::decode_body(&body, &context)
                .unwrap()
                .transaction_type(),
            kind
        );
    }
}

#[test]
fn a_payment_has_no_operation_message() {
    let context = context(1);
    let funder = key(26);
    let body = build::encode_body(&operation_request(&address(&funder), "null"), &context).unwrap();
    assert_eq!(
        authorize::operation_message(&body, &context),
        Err(ApiError::Operation)
    );
}

#[test]
fn consensus_operations_require_the_possession_domain() {
    let context = context(1);
    let funder = key(27);
    let owner = key(28);
    let root = hd::wallet_root(&[29; 32], "").unwrap();
    let register_key = hd::derive_wallet_public_key(&root, "0", "receive", "0")
        .unwrap()
        .to_bytes();
    let rotate_key = hd::derive_wallet_public_key(&root, "0", "receive", "1")
        .unwrap()
        .to_bytes();
    let register_endpoint = overlay_endpoint_hex(30);

    let register = format!(
        r#"{{"type":"register","data":{{"consensus_public_key":"{}","overlay_endpoint_hex":"{}","owner_address":"{}","reward_address":"{}","self_bond":"900","commission_bps":"100"}}}}"#,
        hex::encode(register_key),
        register_endpoint,
        address(&owner),
        address(&owner),
    );
    let register_body =
        build::encode_body(&operation_request(&address(&funder), &register), &context).unwrap();
    let parsed_register = build::decode_body(&register_body, &context).unwrap();
    let register_signature =
        hd::sign_possession(&root, "0", "receive", "0", &parsed_register).unwrap();
    let register_wire = signed_with_possession(
        &register_body,
        &funder,
        &owner,
        &register_key,
        &register_signature,
    );
    let anchors = format!(r#"[{{"address":"{}","amount":"1000"}}]"#, address(&funder));
    assert_eq!(
        authorize::verify(&register_wire, &anchors, None, &context),
        Ok(())
    );
    assert_eq!(
        hd::sign_possession(&root, "0", "receive", "1", &parsed_register),
        Err(ApiError::Authorization)
    );

    let rotate = format!(
        r#"{{"type":"rotate","data":{{"validator_id":"{}","expected_owner_nonce":"3","new_consensus_public_key":"{}","overlay_endpoint_hex":"{}"}}}}"#,
        "b5".repeat(48),
        hex::encode(rotate_key),
        overlay_endpoint_hex(31),
    );
    let rotate_body =
        build::encode_body(&operation_request(&address(&funder), &rotate), &context).unwrap();
    let possession = authorize::possession_message(&rotate_body, &context).unwrap();
    let rotate_signature = hd::sign_wallet_authorization(
        &root,
        "0",
        "receive",
        "1",
        &possession,
        hd::SigningPurpose::Possession,
    )
    .unwrap();
    let rotate_wire = signed_with_possession(
        &rotate_body,
        &funder,
        &owner,
        &rotate_key,
        &rotate_signature,
    );
    assert_eq!(
        authorize::verify(&rotate_wire, &anchors, Some(&address(&owner)), &context),
        Ok(())
    );

    let wrong_context_signature = hd::sign_wallet_authorization(
        &root,
        "0",
        "receive",
        "1",
        &possession,
        hd::SigningPurpose::Operation,
    )
    .unwrap();
    let wrong_context_wire = signed_with_possession(
        &rotate_body,
        &funder,
        &owner,
        &rotate_key,
        &wrong_context_signature,
    );
    assert_eq!(
        authorize::verify(
            &wrong_context_wire,
            &anchors,
            Some(&address(&owner)),
            &context
        ),
        Err(ApiError::Authorization)
    );

    let endpoint = format!(
        r#"{{"type":"endpoint","data":{{"validator_id":"{}","expected_owner_nonce":"4","expected_consensus_key_version":"2","consensus_public_key":"{}","overlay_endpoint_hex":"{}"}}}}"#,
        "b6".repeat(48),
        hex::encode(rotate_key),
        overlay_endpoint_hex(32),
    );
    let endpoint_body =
        build::encode_body(&operation_request(&address(&funder), &endpoint), &context).unwrap();
    let endpoint_possession = authorize::possession_message(&endpoint_body, &context).unwrap();
    let endpoint_signature = hd::sign_wallet_authorization(
        &root,
        "0",
        "receive",
        "1",
        &endpoint_possession,
        hd::SigningPurpose::Possession,
    )
    .unwrap();
    let endpoint_wire = signed_with_possession(
        &endpoint_body,
        &funder,
        &owner,
        &rotate_key,
        &endpoint_signature,
    );
    assert_eq!(
        authorize::verify(&endpoint_wire, &anchors, Some(&address(&owner)), &context),
        Ok(())
    );
    let inspected: serde_json::Value =
        serde_json::from_str(&view::inspect_transaction(&endpoint_wire, &context).unwrap())
            .unwrap();
    assert_eq!(inspected["body"]["kind"], "endpoint");
    assert_eq!(
        inspected["body"]["operation"]["data"]["expected_consensus_key_version"],
        2
    );
}

#[test]
fn validator_operations_require_a_canonical_overlay_endpoint() {
    let context = context(1);
    let funder = key(32);
    let owner = key(33);
    let request = format!(
        r#"{{"type":"register","data":{{"consensus_public_key":"{}","overlay_endpoint_hex":"00","owner_address":"{}","reward_address":"{}","self_bond":"900","commission_bps":"100"}}}}"#,
        hex::encode(key(34).public_key().as_bytes()),
        address(&owner),
        address(&owner),
    );
    assert_eq!(
        build::encode_body(&operation_request(&address(&funder), &request), &context),
        Err(ApiError::Field("overlay_endpoint_hex"))
    );

    let endpoint = format!(
        r#"{{"type":"endpoint","data":{{"validator_id":"{}","expected_owner_nonce":"3","expected_consensus_key_version":"2","consensus_public_key":"{}","overlay_endpoint_hex":"00"}}}}"#,
        "b7".repeat(48),
        hex::encode(key(35).public_key().as_bytes()),
    );
    assert_eq!(
        build::encode_body(&operation_request(&address(&funder), &endpoint), &context),
        Err(ApiError::Field("overlay_endpoint_hex"))
    );
}
