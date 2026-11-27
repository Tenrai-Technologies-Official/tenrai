use super::*;

fn entry(output: u8, payload: &[u8]) -> RecipientPayload {
    RecipientPayload {
        output,
        payload: payload.to_vec(),
    }
}

#[test]
fn entries_round_trip_and_bad_layouts_read_as_ordinary_payloads() {
    let entries = vec![entry(0, b"Rent"), entry(3, &[0, 255])];
    let encoded = encode_recipient_payloads(&entries).unwrap();
    assert_eq!(hex::encode(&encoded), "005452500100000452656e7403000200ff");
    assert_eq!(decode_recipient_payloads(&encoded), Some(entries));
    assert_eq!(decode_recipient_payloads(b"Rent"), None);
    assert_eq!(decode_recipient_payloads(&RECIPIENT_PAYLOADS_MARKER), None);
}

#[test]
fn encoding_refuses_what_reading_would_refuse() {
    assert_eq!(
        encode_recipient_payloads(&[]),
        Err(RecipientPayloadsError::NoEntries)
    );
    assert_eq!(
        encode_recipient_payloads(&[entry(1, b"a"), entry(1, b"b")]),
        Err(RecipientPayloadsError::Unordered(1))
    );
    assert_eq!(
        encode_recipient_payloads(&[entry(2, b"")]),
        Err(RecipientPayloadsError::Empty(2))
    );
    assert_eq!(
        encode_recipient_payloads(&[entry(0, &vec![b'a'; 65_536])]),
        Err(RecipientPayloadsError::TooLong(0))
    );
}
