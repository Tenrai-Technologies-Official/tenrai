use super::*;
use serde_json::{Value, json};

fn row(details: Option<&Details>) -> Value {
    serde_json::to_value(put(Doc::new(), details, false)).unwrap()
}

#[test]
fn ignored_payloads_are_neither_decoded_nor_shown_but_senders_stay() {
    let details = Details {
        payload: hex::decode("005452500100000452656e7403000200ff").unwrap(),
        senders: vec!["dtrai1a".to_owned()],
        outputs: vec![(0, "dtrai1zero".to_owned())],
    };
    let shown = serde_json::to_value(put(Doc::new(), Some(&details), true)).unwrap();
    assert!(shown["payload_hex"].is_null());
    assert!(shown["payload_text"].is_null());
    assert_eq!(shown["recipient_payloads"], json!([]));
    assert_eq!(shown["senders"], json!(["dtrai1a"]));
    assert_eq!(shown["payload_ignored"], true);
    assert_eq!(row(Some(&details))["payload_ignored"], false);
}

#[test]
fn a_text_payload_shows_as_hex_and_as_text() {
    let details = Details {
        payload: b"customer 42".to_vec(),
        senders: vec!["dtrai1a".to_owned(), "dtrai1b".to_owned()],
        outputs: Vec::new(),
    };
    let row = row(Some(&details));
    assert_eq!(row["payload_hex"], hex::encode("customer 42"));
    assert_eq!(row["payload_text"], "customer 42");
    assert_eq!(row["senders"], json!(["dtrai1a", "dtrai1b"]));
    assert_eq!(row["payload_read"], true);
}

#[test]
fn escapes_and_binary_bytes_show_only_as_hex() {
    for (bytes, hex) in [
        (b"\x1b[2Jwipe".to_vec(), "1b5b324a77697065"),
        (vec![0x4d, 0x5a, 0x90, 0x00], "4d5a9000"),
        ("pay\u{202e}lp".as_bytes().to_vec(), "706179e280ae6c70"),
    ] {
        let details = Details {
            payload: bytes,
            senders: Vec::new(),
            outputs: Vec::new(),
        };
        let row = row(Some(&details));
        assert_eq!(row["payload_hex"], hex);
        assert!(row["payload_text"].is_null(), "{hex}");
    }
}

#[test]
fn no_payload_and_an_unread_transaction_differ() {
    let empty = row(Some(&Details::default()));
    assert!(empty["payload_hex"].is_null());
    assert_eq!(empty["payload_read"], true);
    let unread = row(None);
    assert!(unread["payload_hex"].is_null());
    assert_eq!(unread["senders"], json!([]));
    assert_eq!(unread["payload_read"], false);
}

#[test]
fn a_payload_per_recipient_names_each_output_and_its_address() {
    let details = Details {
        payload: hex::decode("005452500100000452656e7403000200ff").unwrap(),
        senders: Vec::new(),
        outputs: vec![(0, "dtrai1zero".to_owned()), (3, "dtrai1three".to_owned())],
    };
    let shown = row(Some(&details));
    assert!(shown["payload_text"].is_null());
    assert_eq!(
        shown["recipient_payloads"],
        json!([
            { "output": 0, "address": "dtrai1zero", "payload_hex": "52656e74", "payload_text": "Rent" },
            { "output": 3, "address": "dtrai1three", "payload_hex": "00ff", "payload_text": null },
        ])
    );
    assert_eq!(
        row(Some(&Details::default()))["recipient_payloads"],
        json!([])
    );
}

#[test]
fn a_messenger_frame_is_marked_and_never_shown() {
    let details = Details {
        payload: hex::decode("0054524d0103aabbccddeeff0011").unwrap(),
        senders: vec!["dtrai1a".to_owned()],
        outputs: Vec::new(),
    };
    let row = row(Some(&details));
    assert_eq!(row["messenger"], true);
    assert!(row["payload_hex"].is_null());
    assert!(row["payload_text"].is_null());
    assert_eq!(row["senders"], json!(["dtrai1a"]));
    let plain = serde_json::to_value(put(
        Doc::new(),
        Some(&Details {
            payload: b"order 7".to_vec(),
            ..Details::default()
        }),
        false,
    ))
    .unwrap();
    assert_eq!(plain["messenger"], false);
}
