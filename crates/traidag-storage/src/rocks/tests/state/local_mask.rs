use super::*;

#[test]
fn framed_values_round_trip_only_in_their_context() {
    let mask = LocalMask::new([7; 32]);
    let value = b"TENRAI_AV_TEST_MARKER_2026";
    let framed = mask.frame(b"state-node-a", value).unwrap();
    assert!(!framed.windows(value.len()).any(|window| window == value));
    assert_eq!(mask.unframe(b"state-node-a", &framed).unwrap(), value);
    assert_eq!(
        mask.unframe(b"state-node-b", &framed),
        Err(LocalMaskError::Authentication)
    );
}

#[test]
fn rejects_malformed_and_tampered_frames() {
    let mask = LocalMask::new([3; 32]);
    assert_eq!(mask.unframe(b"node", b"raw"), Err(LocalMaskError::Format));

    let mut framed = mask.frame(b"node", b"value").unwrap();
    *framed.last_mut().unwrap() ^= 1;
    assert_eq!(
        mask.unframe(b"node", &framed),
        Err(LocalMaskError::Authentication)
    );
}

#[test]
fn content_frames_hide_the_value_and_never_pass_as_tagged_ones() {
    let mask = LocalMask::new([9; 32]);
    let value = b"TENRAI_CONTENT_FRAME_MARKER_2026";
    let framed = mask.frame_content(b"node-a", value).unwrap();
    assert_eq!(framed.len(), FRAME_HEADER_BYTES + value.len());
    assert!(!framed.windows(value.len()).any(|window| window == value));
    assert!(LocalMask::is_content_frame(&framed));
    assert_eq!(mask.unframe_content(b"node-a", &framed).unwrap(), value);
    assert_ne!(
        mask.unframe_content(b"node-b", &framed).unwrap(),
        value,
        "another key's stream yields other bytes, which its key check then refuses"
    );
    assert_eq!(
        mask.unframe(b"node-a", &framed),
        Err(LocalMaskError::Format)
    );

    let tagged = mask.frame(b"node-a", value).unwrap();
    assert!(!LocalMask::is_content_frame(&tagged));
    assert_eq!(
        mask.unframe_content(b"node-a", &tagged),
        Err(LocalMaskError::Format)
    );
    let mut short = framed.clone();
    short.pop();
    assert_eq!(
        mask.unframe_content(b"node-a", &short),
        Err(LocalMaskError::Length)
    );
}

#[test]
fn chunked_stream_matches_the_continuous_xof() {
    let mask = LocalMask::new([5; 32]);
    let context = b"large-state-node";
    let plaintext = (0..(STREAM_CHUNK_BYTES * 2 + 17))
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    let framed = mask.frame(context, &plaintext).unwrap();

    let mut expected = plaintext.clone();
    let mut hasher = Hasher::new_keyed(&mask.key);
    hasher.update(STREAM_DOMAIN);
    hasher.update(&(context.len() as u64).to_be_bytes());
    hasher.update(context);
    hasher.update(&(plaintext.len() as u32).to_be_bytes());
    let mut stream = vec![0_u8; expected.len()];
    hasher.finalize_xof().fill(&mut stream);
    for (byte, mask) in expected.iter_mut().zip(stream) {
        *byte ^= mask;
    }

    let ciphertext = &framed[FRAME_HEADER_BYTES..framed.len() - FRAME_TAG_BYTES];
    assert_eq!(ciphertext, expected);
    assert_eq!(mask.unframe(context, &framed).unwrap(), plaintext);
}
