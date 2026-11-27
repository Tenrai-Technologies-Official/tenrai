use super::{context, manifest};
use crate::{authorize, build, text, view};
use serde_json::{Value, json};
use std::{fs, path::PathBuf};
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::{Address, AddressNetwork};
use tenrai_wire::{OPERATION_CONTEXT, SPEND_CONTEXT};

const RANDOMNESS: [u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES] =
    [0x52; ML_DSA65_SIGNING_RANDOMNESS_BYTES];
const TRAI: u128 = 100_000_000;

pub(super) fn vector_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../wallet/tests/vectors")
        .join(name)
}

/// Writes the vectors when `TENRAI_REGENERATE_VECTORS` is set, otherwise compares with the stored file.
pub(super) fn pin(name: &str, produced: &Value) {
    let path = vector_path(name);
    let text = format!("{}\n", serde_json::to_string_pretty(produced).unwrap());
    if std::env::var_os("TENRAI_REGENERATE_VECTORS").is_some() {
        fs::write(&path, text).unwrap();
    }
    let stored: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(&stored, produced, "{name}");
}

struct Key {
    name: &'static str,
    seed: MlDsa65KeygenSeed,
}

impl Key {
    fn new(name: &'static str, marker: u8) -> Self {
        Self {
            name,
            seed: MlDsa65KeygenSeed::from_bytes([marker; 32]),
        }
    }

    fn address(&self) -> String {
        Address::from_mldsa65_public_key(self.seed.public_key().as_bytes())
            .to_text(AddressNetwork::Testnet)
    }

    fn describe(&self, marker: u8) -> Value {
        json!({
            "name": self.name,
            "keygen_seed": hex::encode([marker; 32]),
            "public_key": hex::encode(self.seed.public_key().as_bytes()),
            "address": self.address(),
        })
    }

    fn sign(&self, message: &[u8], signing_context: &[u8]) -> Vec<u8> {
        self.seed
            .sign(message, signing_context, RANDOMNESS)
            .unwrap()
            .as_bytes()
            .to_vec()
    }
}

fn previous(key: &Key, atoms: u128) -> Value {
    json!({ "address": key.address(), "amount": atoms.to_string() })
}

enum Witness<'a> {
    Inline(&'a Key),
    Referenced(&'a Key),
}

struct Case<'a> {
    name: &'static str,
    request: Value,
    previous: Vec<Value>,
    inputs: Vec<Witness<'a>>,
    owner: Option<&'a Key>,
}

fn evaluate(case: &Case) -> Value {
    let context = context(1);
    let body = build::encode_body(&case.request.to_string(), &context).unwrap();
    let profiles: Vec<&str> = case
        .inputs
        .iter()
        .map(|witness| match witness {
            Witness::Inline(_) => "inline",
            Witness::Referenced(_) => "referenced",
        })
        .collect();
    let quote: Value = serde_json::from_str(
        &authorize::quote_with_input_profiles(
            &body,
            &serde_json::to_string(&profiles).unwrap(),
            &context,
        )
        .unwrap(),
    )
    .unwrap();
    let mut spend_messages = Vec::new();
    let mut witnesses = Vec::new();
    let mut referenced = Vec::new();
    for (index, (witness, previous)) in case.inputs.iter().zip(&case.previous).enumerate() {
        let message =
            authorize::spend_message(&body, &index.to_string(), &previous.to_string(), &context)
                .unwrap();
        spend_messages.push(hex::encode(&message));
        witnesses.extend(match witness {
            Witness::Inline(key) => authorize::encode_witness(
                key.seed.public_key().as_bytes(),
                &key.sign(&message, SPEND_CONTEXT),
            )
            .unwrap(),
            Witness::Referenced(key) => {
                referenced.push(hex::encode(key.seed.public_key().as_bytes()));
                authorize::encode_witness_with_profile(
                    "referenced",
                    None,
                    &key.sign(&message, SPEND_CONTEXT),
                )
                .unwrap()
            }
        });
    }
    let operation_message = case.owner.map(|owner| {
        let message = authorize::operation_message(&body, &context).unwrap();
        witnesses.extend(
            authorize::encode_witness(
                owner.seed.public_key().as_bytes(),
                &owner.sign(&message, OPERATION_CONTEXT),
            )
            .unwrap(),
        );
        hex::encode(message)
    });
    let wire = authorize::assemble(&body, &witnesses, &context).unwrap();
    let anchors = Value::Array(case.previous.clone()).to_string();
    let keys = serde_json::to_string(&referenced).unwrap();
    assert_eq!(
        authorize::verify_with_referenced_keys(&wire, &anchors, None, &keys, &context),
        Ok(())
    );
    let inspected: Value =
        serde_json::from_str(&view::inspect_transaction(&wire, &context).unwrap()).unwrap();
    json!({
        "name": case.name,
        "request": case.request,
        "previous_outputs": case.previous,
        "input_profiles": profiles,
        "referenced_public_keys": referenced,
        "body": hex::encode(&body),
        "transaction_id": view::transaction_id(&body, &context).unwrap(),
        "quote": quote,
        "spend_messages": spend_messages,
        "operation_message": operation_message,
        "wire": hex::encode(&wire),
        "wire_bytes": wire.len(),
        "inspected": inspected,
    })
}

fn request(
    inputs: &[(&str, u32)],
    outputs: &[(String, u128)],
    payload_hex: Option<&str>,
    operation: Option<Value>,
) -> Value {
    let mut request = json!({
        "valid_from_height": "41",
        "valid_until_height": "140",
        "inputs": inputs
            .iter()
            .map(|(id, index)| json!({ "transaction_id": id.repeat(48), "output_index": index.to_string() }))
            .collect::<Vec<_>>(),
        "outputs": outputs
            .iter()
            .map(|(address, atoms)| json!({ "address": address, "amount": atoms.to_string() }))
            .collect::<Vec<_>>(),
    });
    if let Some(payload) = payload_hex {
        request["payload_hex"] = json!(payload);
    }
    if let Some(operation) = operation {
        request["operation"] = operation;
    }
    request
}

#[test]
fn transactions_match_the_pinned_vectors() {
    let keys = [
        (Key::new("alice", 0x11), 0x11),
        (Key::new("bob", 0x22), 0x22),
        (Key::new("carol", 0x33), 0x33),
    ];
    let (alice, bob, carol) = (&keys[0].0, &keys[1].0, &keys[2].0);
    let burn = text::burn_address("testnet").unwrap();
    let payment = Case {
        name: "payment-two-inputs-with-payload",
        request: request(
            &[("aa", 0), ("bb", 1)],
            &[
                (bob.address(), 3 * TRAI),
                (alice.address(), 2 * TRAI - 60_000),
            ],
            Some(&hex::encode("invoice 42")),
            None,
        ),
        previous: vec![previous(alice, 2 * TRAI), previous(alice, 3 * TRAI)],
        inputs: vec![Witness::Inline(alice), Witness::Inline(alice)],
        owner: None,
    };
    let referenced = Case {
        name: "payment-referenced-key",
        request: request(
            &[("cc", 0)],
            &[(carol.address(), TRAI), (bob.address(), 4 * TRAI - 20_000)],
            None,
            None,
        ),
        previous: vec![previous(bob, 5 * TRAI)],
        inputs: vec![Witness::Referenced(bob)],
        owner: None,
    };
    let burned = Case {
        name: "burn",
        request: request(
            &[("dd", 2)],
            &[(burn, TRAI), (carol.address(), TRAI - 30_000)],
            None,
            None,
        ),
        previous: vec![previous(carol, 2 * TRAI)],
        inputs: vec![Witness::Inline(carol)],
        owner: None,
    };
    let bond = Case {
        name: "bond",
        request: request(
            &[("ee", 0)],
            &[(alice.address(), 200 * TRAI - 80_000)],
            None,
            Some(json!({
                "type": "bond",
                "data": {
                    "validator_id": "a1".repeat(48),
                    "owner_address": alice.address(),
                    "reward_address": alice.address(),
                    "amount": (1_000 * TRAI).to_string(),
                },
            })),
        ),
        previous: vec![previous(alice, 1_200 * TRAI)],
        inputs: vec![Witness::Inline(alice)],
        owner: Some(alice),
    };
    let manifest: Value = serde_json::from_str(&manifest(1)).unwrap();
    let cases: Vec<Value> = [payment, referenced, burned, bond]
        .iter()
        .map(evaluate)
        .collect();
    let produced = json!({
        "version": 1,
        "description": "Transactions built from the JSON requests of the WASM API: body, transaction ID, quote, the messages each witness signs, and the signed wire that verifies. ML-DSA-65 signatures use the FIPS 204 hedged randomness given here.",
        "manifest": manifest,
        "signing_randomness": hex::encode(RANDOMNESS),
        "spend_context": String::from_utf8(SPEND_CONTEXT.to_vec()).unwrap(),
        "operation_context": String::from_utf8(OPERATION_CONTEXT.to_vec()).unwrap(),
        "keys": keys.iter().map(|(key, marker)| key.describe(*marker)).collect::<Vec<_>>(),
        "cases": cases,
    });
    pin("transaction-v1.json", &produced);
}
