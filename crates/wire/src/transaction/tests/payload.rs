use super::*;

#[test]
fn payload_limit_is_inclusive() {
    assert!(OpaquePayload::new(vec![7; MAX_TRANSPARENT_PAYLOAD_BYTES]).is_ok());
    assert_eq!(
        OpaquePayload::new(vec![7; MAX_TRANSPARENT_PAYLOAD_BYTES + 1]),
        Err(TransactionError::PayloadTooLarge)
    );
}

#[test]
fn encoded_payload_round_trips() {
    let payload = OpaquePayload::new(vec![1, 2, 3]).unwrap();
    let mut encoder = Encoder::default();
    payload.encode(&mut encoder);
    let bytes = encoder.finish();
    let mut decoder = Decoder::new(&bytes);
    assert_eq!(OpaquePayload::decode(&mut decoder), Ok(payload));
    assert!(decoder.is_finished());
}
