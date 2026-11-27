use super::{address, context, key};
use crate::{authorize, build, error::ApiError, multisig, text, view};
use serde_json::json;
use tenrai_auth::ML_DSA65_SIGNING_RANDOMNESS_BYTES;
use tenrai_multisig::{
    MultisigError as CoreMultisigError, MultisigPackage as CoreMultisigPackage,
    MultisigWitnessProfile,
};
use tenrai_primitives::{Address, AddressNetwork, ThresholdDescriptor};
use tenrai_wire::{MLDSA65_SIGNATURE_BYTES, SPEND_CONTEXT, WireTransaction, Witness};

fn members_json(signers: &[&tenrai_auth::MlDsa65KeygenSeed]) -> String {
    serde_json::to_string(
        &signers
            .iter()
            .map(|signer| hex::encode(signer.public_key().as_bytes()))
            .collect::<Vec<_>>(),
    )
    .unwrap()
}

fn descriptor_for(signers: &[&tenrai_auth::MlDsa65KeygenSeed]) -> String {
    descriptor_for_threshold("2", signers)
}

fn descriptor_for_threshold(
    threshold: &str,
    signers: &[&tenrai_auth::MlDsa65KeygenSeed],
) -> String {
    multisig::create_descriptor(threshold, &members_json(signers)).unwrap()
}

fn signature_package(
    descriptor: &str,
    message: &[u8],
    signers: &[&tenrai_auth::MlDsa65KeygenSeed],
) -> String {
    let descriptor: serde_json::Value = serde_json::from_str(descriptor).unwrap();
    let members = descriptor["members"].as_array().unwrap();
    let mut signatures = signers
        .iter()
        .enumerate()
        .map(|(randomness, signer)| {
            let public_key = hex::encode(signer.public_key().as_bytes());
            let member_index = members
                .iter()
                .position(|member| member == &public_key)
                .unwrap();
            let signature = signer
                .sign(
                    message,
                    SPEND_CONTEXT,
                    [u8::try_from(randomness + 1).unwrap(); ML_DSA65_SIGNING_RANDOMNESS_BYTES],
                )
                .unwrap();
            json!({
                "member_index": member_index.to_string(),
                "signature": hex::encode(signature.as_bytes()),
            })
        })
        .collect::<Vec<_>>();
    signatures.sort_by_key(|signature| {
        signature["member_index"]
            .as_str()
            .unwrap()
            .parse::<u8>()
            .unwrap()
    });
    serde_json::to_string(&signatures).unwrap()
}

fn add_core_member_signatures(
    package: CoreMultisigPackage,
    signer: &tenrai_auth::MlDsa65KeygenSeed,
    randomness: [u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
) -> CoreMultisigPackage {
    let public_key = signer.public_key().to_bytes();
    let signatures = package
        .member_signing_messages(public_key)
        .unwrap()
        .into_iter()
        .map(|message| {
            signer
                .sign(message.as_bytes(), SPEND_CONTEXT, randomness)
                .unwrap()
                .to_bytes()
        })
        .collect();
    package
        .add_member_signatures(public_key, signatures)
        .unwrap()
}

#[test]
fn descriptor_construction_returns_one_canonical_threshold_address() {
    let first = key(61);
    let second = key(62);
    let third = key(63);
    let descriptor = descriptor_for(&[&third, &first, &second]);
    let parsed: serde_json::Value = serde_json::from_str(&descriptor).unwrap();
    let members = parsed["members"].as_array().unwrap();

    assert_eq!(parsed["threshold"], "2");
    assert!(
        members
            .windows(2)
            .all(|pair| pair[0].as_str() < pair[1].as_str())
    );
    assert_eq!(
        multisig::validate_descriptor(&descriptor),
        Ok(descriptor.clone())
    );

    let address = multisig::address(&descriptor, "testnet100").unwrap();
    assert!(address.starts_with("ttrai1"));
    assert_eq!(text::parse_address(&address, "testnet100"), Ok(address));

    let unsorted = json!({
        "threshold": "2",
        "members": [members[1].clone(), members[0].clone(), members[2].clone()],
    })
    .to_string();
    assert_eq!(
        multisig::validate_descriptor(&unsorted),
        Err(ApiError::Field("multisig.descriptor"))
    );
}

#[test]
fn complete_inline_threshold_witness_assembles_verifies_and_inspects() {
    let context = context(1);
    let first = key(71);
    let second = key(72);
    let third = key(73);
    let descriptor = descriptor_for(&[&first, &second, &third]);
    let threshold_address = multisig::address(&descriptor, "testnet100").unwrap();
    let recipient = address(&key(74));
    let request = format!(
        r#"{{
            "valid_from_height": "41",
            "valid_until_height": "140",
            "inputs": [{{"transaction_id": "{}", "output_index": "0"}}],
            "outputs": [{{"address": "{recipient}", "amount": "700"}}]
        }}"#,
        "ab".repeat(48),
    );
    let body = build::encode_body(&request, &context).unwrap();
    let previous = format!(r#"{{"address":"{threshold_address}","amount":"900"}}"#);
    let message = authorize::spend_message(&body, "0", &previous, &context).unwrap();
    let signatures = signature_package(&descriptor, &message, &[&first, &third]);
    let witness = multisig::encode_inline_witness(&descriptor, &signatures).unwrap();

    let quote: serde_json::Value =
        serde_json::from_str(&authorize::quote_with_witnesses(&body, &witness, &context).unwrap())
            .unwrap();
    let wire = authorize::assemble(&body, &witness, &context).unwrap();
    assert_eq!(
        authorize::verify(&wire, &format!("[{previous}]"), None, &context),
        Ok(())
    );

    let descriptor_view: serde_json::Value = serde_json::from_str(&descriptor).unwrap();
    let inspected: serde_json::Value =
        serde_json::from_str(&view::inspect_transaction(&wire, &context).unwrap()).unwrap();
    assert_eq!(
        inspected["witnesses"][0]["profile"],
        "threshold-ml-dsa-65-inline"
    );
    assert_eq!(inspected["witnesses"][0]["threshold"], "2");
    assert_eq!(
        inspected["witnesses"][0]["members"],
        descriptor_view["members"]
    );
    assert_eq!(
        inspected["witnesses"][0]["signature_indices"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(inspected["mass"], quote["mass"]);
    assert_eq!(inspected["minimum_fee"], quote["minimum_fee"]);
}

#[test]
fn threshold_witness_requires_a_complete_canonical_signature_set() {
    let first = key(81);
    let second = key(82);
    let third = key(83);
    let descriptor = descriptor_for(&[&first, &second, &third]);
    let one_signature = signature_package(&descriptor, &[4; 48], &[&first]);
    assert_eq!(
        multisig::encode_inline_witness(&descriptor, &one_signature),
        Err(ApiError::Field("multisig.signatures"))
    );

    let complete = signature_package(&descriptor, &[4; 48], &[&first, &second]);
    let mut signature_values: serde_json::Value = serde_json::from_str(&complete).unwrap();
    let signatures = signature_values.as_array_mut().unwrap();
    signatures[1]["member_index"] = signatures[0]["member_index"].clone();
    assert_eq!(
        multisig::encode_inline_witness(&descriptor, &signature_values.to_string()),
        Err(ApiError::Field("multisig.signatures"))
    );
}

#[test]
fn three_of_five_witness_stays_within_the_manifest_budget() {
    let context = context(1);
    let first = key(91);
    let second = key(92);
    let third = key(93);
    let fourth = key(94);
    let fifth = key(95);
    let descriptor = descriptor_for_threshold("3", &[&fifth, &third, &first, &fourth, &second]);
    let threshold_address = multisig::address(&descriptor, "testnet100").unwrap();
    let recipient = address(&key(96));
    let request = format!(
        r#"{{
            "valid_from_height": "41",
            "valid_until_height": "140",
            "inputs": [{{"transaction_id": "{}", "output_index": "0"}}],
            "outputs": [{{"address": "{recipient}", "amount": "700"}}]
        }}"#,
        "cd".repeat(48),
    );
    let body = build::encode_body(&request, &context).unwrap();
    let signatures = json!([
        {"member_index": "0", "signature": hex::encode([1_u8; MLDSA65_SIGNATURE_BYTES])},
        {"member_index": "2", "signature": hex::encode([2_u8; MLDSA65_SIGNATURE_BYTES])},
        {"member_index": "4", "signature": hex::encode([3_u8; MLDSA65_SIGNATURE_BYTES])},
    ])
    .to_string();
    let witness = multisig::encode_inline_witness(&descriptor, &signatures).unwrap();
    let quote: serde_json::Value =
        serde_json::from_str(&authorize::quote_with_witnesses(&body, &witness, &context).unwrap())
            .unwrap();
    let wire = authorize::assemble(&body, &witness, &context).unwrap();
    let transaction = tenrai_wire::WireTransaction::from_bytes(&wire, context.limits).unwrap();

    assert_eq!(transaction.authorization_count(), 3);
    assert_eq!(quote["witnesses"], "1");
    assert!(
        quote["wire_bytes"]
            .as_str()
            .unwrap()
            .parse::<usize>()
            .unwrap()
            <= context.limits.max_wire_bytes
    );
    assert!(
        quote["mass"].as_str().unwrap().parse::<u64>().unwrap()
            <= context.manifest.max_transaction_mass
    );
    assert_ne!(threshold_address, recipient);
}

#[test]
fn partial_packages_bind_each_signature_to_the_reviewed_payment() {
    let context = context(1);
    let first = key(101);
    let second = key(102);
    let third = key(103);
    let descriptor = descriptor_for(&[&first, &second, &third]);
    let threshold_address = multisig::address(&descriptor, "testnet100").unwrap();
    let recipient = address(&key(104));
    let request = format!(
        r#"{{
            "valid_from_height": "41",
            "valid_until_height": "140",
            "inputs": [{{"transaction_id": "{}", "output_index": "0"}}],
            "outputs": [{{"address": "{recipient}", "amount": "20000"}}]
        }}"#,
        "ef".repeat(48),
    );
    let body = build::encode_body(&request, &context).unwrap();
    let package = multisig::create_package(&descriptor, &body, r#"["50000"]"#, &context).unwrap();
    let review: serde_json::Value =
        serde_json::from_str(&multisig::review_package(&package, &context).unwrap()).unwrap();
    let template = review["template_digest"].as_str().unwrap().to_owned();

    assert_eq!(
        review["transaction_id"],
        view::transaction_id(&body, &context).unwrap()
    );
    assert_eq!(review["fee"], "30000");
    assert_eq!(review["input_count"], "1");
    assert_eq!(review["outputs"][0]["address"], recipient);
    assert_eq!(review["outputs"][0]["amount"], "20000");
    assert_eq!(review["descriptor"]["threshold"], "2");
    assert_eq!(review["witness_profile"], "threshold-ml-dsa-65-inline");
    assert!(
        multisig::signing_messages(
            &package,
            &"00".repeat(48),
            first.public_key().as_bytes(),
            &context,
        )
        .is_err()
    );

    let sign_member = |signer: &tenrai_auth::MlDsa65KeygenSeed, randomness| {
        let messages: serde_json::Value = serde_json::from_str(
            &multisig::signing_messages(
                &package,
                &template,
                signer.public_key().as_bytes(),
                &context,
            )
            .unwrap(),
        )
        .unwrap();
        let signatures = messages["messages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|message| {
                let message =
                    tenrai_primitives::Hash384::from_hex(message.as_str().unwrap()).unwrap();
                hex::encode(
                    signer
                        .sign(message.as_bytes(), SPEND_CONTEXT, randomness)
                        .unwrap()
                        .as_bytes(),
                )
            })
            .collect::<Vec<_>>();
        serde_json::to_string(&signatures).unwrap()
    };
    let first_partial = multisig::add_member_signatures(
        &package,
        &template,
        first.public_key().as_bytes(),
        &sign_member(&first, [11; ML_DSA65_SIGNING_RANDOMNESS_BYTES]),
        &context,
    )
    .unwrap();
    let second_partial = multisig::add_member_signatures(
        &package,
        &template,
        second.public_key().as_bytes(),
        &sign_member(&second, [12; ML_DSA65_SIGNING_RANDOMNESS_BYTES]),
        &context,
    )
    .unwrap();
    let combined = multisig::combine_packages(&first_partial, &second_partial, &context).unwrap();
    let completed = multisig::complete_package(&combined, &context).unwrap();
    let combined_review: serde_json::Value =
        serde_json::from_str(&multisig::review_package(&combined, &context).unwrap()).unwrap();
    assert_eq!(combined_review["template_digest"], template);
    assert_eq!(combined_review["complete"], true);

    let previous = format!(r#"{{"address":"{threshold_address}","amount":"50000"}}"#);
    assert_eq!(
        authorize::verify(&completed, &format!("[{previous}]"), None, &context),
        Ok(())
    );
}

#[test]
fn referenced_packages_complete_with_the_descriptor_keys_locally() {
    let context = context(1);
    let first = key(111);
    let second = key(112);
    let third = key(113);
    let descriptor = ThresholdDescriptor::new(
        2,
        vec![
            first.public_key().to_bytes(),
            second.public_key().to_bytes(),
            third.public_key().to_bytes(),
        ],
    )
    .unwrap();
    let threshold_address =
        Address::from_threshold_descriptor(&descriptor).to_text(AddressNetwork::Testnet);
    let recipient = address(&key(114));
    let request = format!(
        r#"{{
            "valid_from_height": "41",
            "valid_until_height": "140",
            "inputs": [{{"transaction_id": "{}", "output_index": "0"}}],
            "outputs": [{{"address": "{recipient}", "amount": "20000"}}]
        }}"#,
        "de".repeat(48),
    );
    let body_wire = build::encode_body(&request, &context).unwrap();
    let body = build::decode_body(&body_wire, &context).unwrap();
    let body_id = body.transaction_id();
    let profile = MultisigWitnessProfile::referenced(&descriptor);
    let package =
        CoreMultisigPackage::new_with_profile(descriptor, profile, body, vec![50_000]).unwrap();
    let package =
        add_core_member_signatures(package, &first, [41; ML_DSA65_SIGNING_RANDOMNESS_BYTES]);
    let package =
        add_core_member_signatures(package, &second, [42; ML_DSA65_SIGNING_RANDOMNESS_BYTES]);
    assert!(matches!(
        package.complete(context.limits),
        Err(CoreMultisigError::ReferencedResolverRequired)
    ));

    let package_wire = package.canonical_bytes().unwrap();
    let review: serde_json::Value =
        serde_json::from_str(&multisig::review_package(&package_wire, &context).unwrap()).unwrap();
    assert_eq!(review["witness_profile"], "threshold-ml-dsa-65-referenced");
    assert_eq!(review["outputs"][0]["address"], recipient);
    assert_eq!(review["complete"], true);

    let completed = multisig::complete_package(&package_wire, &context).unwrap();
    let transaction = WireTransaction::from_bytes(&completed, context.limits).unwrap();
    assert_eq!(transaction.body().transaction_id(), body_id);
    assert!(matches!(
        transaction.witnesses()[0],
        Witness::ThresholdReferenced { .. }
    ));
    assert_eq!(
        Address::from_threshold_descriptor(package.descriptor()).to_text(AddressNetwork::Testnet),
        threshold_address
    );
}
