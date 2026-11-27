use std::{fs, path::PathBuf};

use serde_json::{Value, json};
use tenrai_auth::{
    WalletRoot,
    messenger::{
        ChatKeys, Frame, MessengerIdentity, NONCE_BYTES, Observed, Side, accept_frame, build_chats,
        message_frame, request_frame,
    },
};
use tenrai_primitives::Hash384;

const ALICE: [u8; 32] = [0x11; 32];
const BOB: [u8; 32] = [0x22; 32];
const REQUEST: Hash384 = Hash384([0xA1; 48]);
const ACCEPT: Hash384 = Hash384([0xA2; 48]);
const FROM_ALICE: Hash384 = Hash384([0xA3; 48]);
const FROM_BOB: Hash384 = Hash384([0xA4; 48]);

fn vector_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/messenger-v1.json")
}

fn identity(entropy: &[u8; 32]) -> MessengerIdentity {
    MessengerIdentity::derive(&WalletRoot::new(entropy, "").unwrap()).unwrap()
}

fn observed(transaction: Hash384, payload: &[u8], sent: bool, inputs: &str, to: &str) -> Observed {
    Observed {
        transaction,
        payload: payload.to_vec(),
        sent,
        inputs: vec![inputs.to_owned()],
        to: Some(to.to_owned()),
        height: None,
        time: None,
    }
}

#[test]
fn messenger_frames_match_the_committed_vectors() {
    let (alice, bob) = (identity(&ALICE), identity(&BOB));
    let request = request_frame(&alice, "Hi Bob".as_bytes()).unwrap();
    let accept_nonce = [0x01; NONCE_BYTES];
    let accept = accept_frame(
        &bob,
        &REQUEST,
        alice.public_key(),
        "Hello Alice".as_bytes(),
        accept_nonce,
    )
    .unwrap();
    let Frame::Accept { capsule, .. } = Frame::decode(&accept).unwrap() else {
        panic!("an accept frame");
    };
    let keys = ChatKeys::join(&alice, &REQUEST, &capsule).unwrap();
    let alice_nonce = [0x02; NONCE_BYTES];
    let bob_nonce = [0x03; NONCE_BYTES];
    let from_alice = message_frame(
        &keys,
        Side::Requester,
        "How are you?".as_bytes(),
        alice_nonce,
    )
    .unwrap();
    let from_bob = message_frame(
        &keys,
        Side::Accepter,
        "Fine \u{1F44D}".as_bytes(),
        bob_nonce,
    )
    .unwrap();

    let read = build_chats(
        &alice,
        &[
            observed(REQUEST, &request, true, "alice", "bob"),
            observed(ACCEPT, &accept, false, "bob", "alice"),
            observed(FROM_ALICE, &from_alice, true, "alice", "bob"),
            observed(FROM_BOB, &from_bob, false, "bob", "alice"),
        ],
    );
    assert!(read.rejected.is_empty());
    let texts = read.chats[0]
        .messages
        .iter()
        .map(|message| message.text.clone().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        texts,
        ["Hi Bob", "Hello Alice", "How are you?", "Fine \u{1F44D}"]
    );

    let produced = json!({
        "format": "TRM-v1",
        "marker": "0054524d01",
        "alice": {
            "entropy": hex::encode(ALICE),
            "passphrase": "",
            "messenger_id": alice.id(),
            "address": "alice",
        },
        "bob": {
            "entropy": hex::encode(BOB),
            "passphrase": "",
            "messenger_id": bob.id(),
            "address": "bob",
        },
        "chat_id": hex::encode(keys.chat_id()),
        "frames": [
            frame(REQUEST, "alice", "bob", "Hi Bob", None, &request),
            frame(ACCEPT, "bob", "alice", "Hello Alice", Some(accept_nonce), &accept),
            frame(FROM_ALICE, "alice", "bob", "How are you?", Some(alice_nonce), &from_alice),
            frame(FROM_BOB, "bob", "alice", "Fine \u{1F44D}", Some(bob_nonce), &from_bob),
        ],
    });

    let path = vector_path();
    if std::env::var_os("TENRAI_REGENERATE_VECTORS").is_some() {
        fs::write(
            &path,
            format!("{}\n", serde_json::to_string_pretty(&produced).unwrap()),
        )
        .unwrap();
        return;
    }
    let stored: Value =
        serde_json::from_str(&fs::read_to_string(&path).expect("messenger vectors are committed"))
            .expect("messenger vectors are valid JSON");
    assert_eq!(stored, produced, "TRM-v1");
}

fn frame(
    transaction: Hash384,
    from: &str,
    to: &str,
    text: &str,
    nonce: Option<[u8; NONCE_BYTES]>,
    payload: &[u8],
) -> Value {
    json!({
        "transaction": transaction.to_hex(),
        "from": from,
        "to": to,
        "text": text,
        "nonce": nonce.map(hex::encode),
        "payload_hex": hex::encode(payload),
    })
}
