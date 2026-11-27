use serde_json::Value;
use std::{fs, path::PathBuf};
use tenrai_primitives::{RecipientPayload, decode_recipient_payloads, encode_recipient_payloads};

fn vectors() -> Value {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/recipient-payloads-v1.json");
    serde_json::from_str(&fs::read_to_string(path).expect("vectors are committed")).unwrap()
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

#[test]
fn every_layout_encodes_and_reads_back_as_listed() {
    let vectors = vectors();
    for case in vectors["valid"].as_array().unwrap() {
        let entries: Vec<RecipientPayload> = case["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| RecipientPayload {
                output: u8::try_from(entry["output"].as_u64().unwrap()).unwrap(),
                payload: bytes(&entry["payload_hex"]),
            })
            .collect();
        let payload = bytes(&case["payload_hex"]);
        assert_eq!(
            encode_recipient_payloads(&entries).unwrap(),
            payload,
            "{}",
            case["name"]
        );
        assert_eq!(
            decode_recipient_payloads(&payload),
            Some(entries),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn anything_else_is_one_payload_for_the_whole_transaction() {
    let vectors = vectors();
    for case in vectors["invalid"].as_array().unwrap() {
        assert_eq!(
            decode_recipient_payloads(&bytes(&case["payload_hex"])),
            None,
            "{}",
            case["name"]
        );
    }
}
