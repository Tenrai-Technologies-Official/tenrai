use serde_json::{Value, json};
use tenrai_auth::WalletRoot;

use crate::messenger;

fn root(byte: u8) -> WalletRoot {
    WalletRoot::new(&[byte; 32], "").unwrap()
}

fn observed(transaction: u8, payload: &str, sent: bool, from: &str, to: &str) -> Value {
    json!({
        "transaction": format!("{transaction:02x}").repeat(48),
        "payload_hex": payload,
        "sent": sent,
        "inputs": [from],
        "to": to,
        "height": transaction,
        "time": null,
    })
}

fn chats(root: &WalletRoot, observed: &[Value]) -> Value {
    let observed = Value::Array(observed.to_vec()).to_string();
    serde_json::from_str(&messenger::chats(root, &observed).unwrap()).unwrap()
}

#[test]
fn two_wallets_talk_through_the_json_interface() {
    let (alice, bob) = (root(0x11), root(0x22));
    let request = messenger::request(&alice, "Hi").unwrap();
    let accept = messenger::accept(&bob, &"01".repeat(48), &request, "Hello").unwrap();
    let mut alice_seen = vec![
        observed(1, &request, true, "alice", "bob"),
        observed(2, &accept, false, "bob", "alice"),
    ];
    let alice_view = chats(&alice, &alice_seen);
    let chat = &alice_view["chats"][0];
    assert_eq!(chat["side"], "requester");
    assert!(chat["chat_id"].is_string());
    let from_alice = messenger::message(&alice, &chat.to_string(), "How are you?").unwrap();

    let bob_view = chats(
        &bob,
        &[
            observed(1, &request, false, "alice", "bob"),
            observed(2, &accept, true, "bob", "alice"),
            observed(3, &from_alice, false, "alice", "bob"),
        ],
    );
    let bob_chat = &bob_view["chats"][0];
    assert_eq!(bob_chat["peer_id"], messenger::id(&alice).unwrap());
    let from_bob = messenger::message(&bob, &bob_chat.to_string(), "Fine").unwrap();

    alice_seen.push(observed(3, &from_alice, true, "alice", "bob"));
    alice_seen.push(observed(4, &from_bob, false, "bob", "alice"));
    let view = chats(&alice, &alice_seen);
    let texts = view["chats"][0]["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|message| {
            (
                message["text"].as_str().unwrap().to_owned(),
                message["mine"].as_bool().unwrap(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        texts,
        [
            ("Hi", true),
            ("Hello", false),
            ("How are you?", true),
            ("Fine", false)
        ]
        .map(|(text, mine)| (text.to_owned(), mine))
    );
    assert!(messenger::is_messenger(&from_bob));
    assert!(!messenger::is_messenger("496e766f696365"));
}

#[test]
fn messenger_input_is_checked() {
    let alice = root(0x11);
    assert!(messenger::request(&alice, &"a".repeat(219)).is_err());
    assert!(messenger::chats(&alice, r#"[{"transaction":"zz"}]"#).is_err());
    assert!(messenger::accept(&alice, &"01".repeat(48), "0054524d0103", "x").is_err());
    let limits: Value = serde_json::from_str(&messenger::limits()).unwrap();
    assert_eq!(limits, json!({ "note": 218, "accept": 202, "text": 970 }));
}
