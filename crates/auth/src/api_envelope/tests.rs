use super::*;

fn signer(seed: u8) -> ResponseSigner {
    ResponseSigner::new(MlDsa65KeygenSeed::from_bytes([seed; 32]))
}

fn envelope<'a>(
    signer: &'a ResponseSigner,
    nonce: [u8; REQUEST_NONCE_BYTES],
) -> ResponseEnvelope<'a> {
    ResponseEnvelope {
        chain_id: Hash384([3; 48]),
        method: "GET",
        target: "/v1/chain/head",
        request_digest: body_digest(b""),
        status: 200,
        response_digest: body_digest(b"{\"height\":\"7\"}"),
        identity: *signer.identity(),
        nonce,
        tip_height: 7,
    }
}

#[test]
fn a_signed_response_verifies_under_its_own_identity() {
    let node = signer(1);
    let envelope = envelope(&node, [9; REQUEST_NONCE_BYTES]);
    let signature = node.sign(&envelope).unwrap();

    verify(node.public_key(), &envelope, &signature).unwrap();
}

#[test]
fn a_replayed_response_does_not_match_a_new_nonce() {
    let node = signer(2);
    let first = envelope(&node, [1; REQUEST_NONCE_BYTES]);
    let signature = node.sign(&first).unwrap();

    let replayed = envelope(&node, [2; REQUEST_NONCE_BYTES]);
    assert_eq!(
        verify(node.public_key(), &replayed, &signature),
        Err(EnvelopeError::Signature)
    );
}

#[test]
fn the_signature_covers_every_bound_field() {
    let node = signer(3);
    let base = envelope(&node, [4; REQUEST_NONCE_BYTES]);
    let signature = node.sign(&base).unwrap();

    let mut other_body = base;
    other_body.response_digest = body_digest(b"{\"height\":\"8\"}");
    assert!(verify(node.public_key(), &other_body, &signature).is_err());

    let mut other_target = base;
    other_target.target = "/v1/chain/genesis";
    assert!(verify(node.public_key(), &other_target, &signature).is_err());

    let mut other_method = base;
    other_method.method = "POST";
    assert!(verify(node.public_key(), &other_method, &signature).is_err());

    let mut other_status = base;
    other_status.status = 404;
    assert!(verify(node.public_key(), &other_status, &signature).is_err());

    let mut other_chain = base;
    other_chain.chain_id = Hash384([4; 48]);
    assert!(verify(node.public_key(), &other_chain, &signature).is_err());

    let mut other_height = base;
    other_height.tip_height = 8;
    assert!(verify(node.public_key(), &other_height, &signature).is_err());

    let mut other_request = base;
    other_request.request_digest = body_digest(b"payload");
    assert!(verify(node.public_key(), &other_request, &signature).is_err());
}

#[test]
fn another_node_cannot_present_a_foreign_identity() {
    let node = signer(5);
    let other = signer(6);
    let mut envelope = envelope(&node, [7; REQUEST_NONCE_BYTES]);
    let signature = other.sign(&envelope).unwrap();

    assert_eq!(
        verify(other.public_key(), &envelope, &signature),
        Err(EnvelopeError::Signature)
    );

    envelope.identity = *other.identity();
    let signature = other.sign(&envelope).unwrap();
    verify(other.public_key(), &envelope, &signature).unwrap();
    assert!(verify(node.public_key(), &envelope, &signature).is_err());
}

#[test]
fn concatenation_cannot_be_shifted_between_method_and_target() {
    let node = signer(7);
    let mut left = envelope(&node, [8; REQUEST_NONCE_BYTES]);
    left.method = "GE";
    left.target = "T/v1/chain/head";
    let right = envelope(&node, [8; REQUEST_NONCE_BYTES]);
    assert_ne!(left.signable().unwrap(), right.signable().unwrap());
}

#[test]
fn oversized_methods_and_targets_are_rejected() {
    let node = signer(8);
    let long = "x".repeat(MAX_TARGET_BYTES + 1);
    let mut oversized = envelope(&node, [1; REQUEST_NONCE_BYTES]);
    oversized.target = &long;
    assert_eq!(oversized.signable(), Err(EnvelopeError::Bounds));

    let mut empty = envelope(&node, [1; REQUEST_NONCE_BYTES]);
    empty.method = "";
    assert_eq!(empty.signable(), Err(EnvelopeError::Bounds));
}

#[test]
fn a_response_cannot_be_moved_between_two_requests_for_the_same_path() {
    let node = signer(9);
    let first_nonce = fresh_nonce().unwrap();
    let second_nonce = fresh_nonce().unwrap();
    assert_ne!(first_nonce, second_nonce);

    let first = envelope(&node, first_nonce);
    let captured = node.sign(&first).unwrap();

    let second = envelope(&node, second_nonce);
    assert_eq!(
        verify(node.public_key(), &second, &captured),
        Err(EnvelopeError::Signature)
    );
    verify(node.public_key(), &first, &captured).unwrap();
}

#[test]
fn a_stale_balance_cannot_be_served_under_a_fresh_nonce() {
    let node = signer(10);
    let nonce = fresh_nonce().unwrap();
    let mut stale = envelope(&node, nonce);
    stale.response_digest = body_digest(b"{\"balance\":\"0\"}");
    stale.tip_height = 100;
    let signature = node.sign(&stale).unwrap();

    let mut presented = stale;
    presented.tip_height = 500;
    assert_eq!(
        verify(node.public_key(), &presented, &signature),
        Err(EnvelopeError::Signature)
    );
}

#[test]
fn fresh_nonces_do_not_repeat() {
    let mut seen = std::collections::HashSet::new();
    for _ in 0..64 {
        assert!(seen.insert(fresh_nonce().unwrap()));
    }
}
