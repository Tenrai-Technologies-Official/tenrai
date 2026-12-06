use super::super::schema::{CF_TSP2_HISTORY_META, CF_TSP2_NOTE_BRANCH, CF_TSP2_NOTE_ENTRY};
use super::*;

fn values() -> LocalMaskedValues {
    LocalMaskedValues::new(
        LocalValueMaskKey::new([7; OWNER_BYTES]),
        LocalValueMaskOwner::new([9; OWNER_BYTES]),
    )
}

#[test]
fn framed_value_hides_the_plaintext_and_round_trips() {
    let values = values();
    let key = b"work/001";
    let payload = b"TENRAI_LOCAL_DISK_PAYLOAD_MARKER_2026";
    let frame = values.frame_value("work_body", key, payload).unwrap();

    assert!(!frame.windows(payload.len()).any(|window| window == payload));
    assert_eq!(
        values.unframe_value("work_body", key, &frame).unwrap(),
        payload
    );
}

#[test]
fn rejects_a_frame_bound_to_another_column_family_key_or_store() {
    let values = values();
    let frame = values
        .frame_value("work_body", b"work/001", b"payload")
        .unwrap();

    assert_eq!(
        values.unframe_value("work_header", b"work/001", &frame),
        Err(LocalMaskedValueError::Mask(LocalMaskError::Authentication))
    );
    assert_eq!(
        values.unframe_value("work_body", b"work/002", &frame),
        Err(LocalMaskedValueError::Mask(LocalMaskError::Authentication))
    );

    let other_store = LocalMaskedValues::new(
        LocalValueMaskKey::new([7; OWNER_BYTES]),
        LocalValueMaskOwner::new([8; OWNER_BYTES]),
    );
    assert_eq!(
        other_store.unframe_value("work_body", b"work/001", &frame),
        Err(LocalMaskedValueError::Mask(LocalMaskError::Authentication))
    );
}

#[test]
fn rejects_a_tampered_value_frame() {
    let values = values();
    let mut frame = values
        .frame_value("work_body", b"work/001", b"payload")
        .unwrap();
    let middle = frame.len() / 2;
    frame[middle] ^= 1;

    assert_eq!(
        values.unframe_value("work_body", b"work/001", &frame),
        Err(LocalMaskedValueError::Mask(LocalMaskError::Authentication))
    );
}

#[test]
fn compact_utxo_leaf_preserves_canonical_bytes_and_rejects_tampering() {
    let values = values();
    let record = UtxoRecord::new(
        tenrai_traidag::OutPoint {
            transaction_id: Hash384([3; 48]),
            output_index: 4,
        },
        123,
        tenrai_primitives::SpendLock::key_mldsa65([4; 40]).unwrap(),
        5,
        tenrai_traidag::UtxoSource::WorkReward,
    )
    .unwrap();
    let node = Node::Leaf {
        key: record.map_key().0,
        value: record.encode().to_vec(),
        subtotal: record.amount(),
    };
    let id = node.id(UTXO_MAP).unwrap();
    let key = id.as_bytes();
    let node = node.encode();
    assert_eq!(compact_utxo_leaf(key, &node), Some(record));
    let context = values.context(CF_STATE_NODE, key).unwrap();
    let legacy = values.mask.frame_content(&context, &node).unwrap();
    let mut compact = values
        .mask
        .frame_utxo_leaf(&context, &record.encode())
        .unwrap();
    assert_eq!(legacy.len() - compact.len(), 69);
    for frame in [&legacy, &compact] {
        assert_eq!(
            values.unframe_value(CF_STATE_NODE, key, frame).unwrap(),
            node
        );
    }
    assert!(values.unframe_value(CF_STATE_VALUE, key, &compact).is_err());
    assert!(
        values
            .unframe_value(CF_STATE_NODE, &[8; 48], &compact)
            .is_err()
    );
    *compact.last_mut().unwrap() ^= 1;
    assert!(values.unframe_value(CF_STATE_NODE, key, &compact).is_err());
}

#[test]
fn context_is_deterministic_and_length_delimited() {
    let values = values();
    let first = values.context("ab", b"c").unwrap();
    let second = values.context("ab", b"c").unwrap();
    let distinct = values.context("a", b"bc").unwrap();

    assert_eq!(first, second);
    assert_ne!(first, distinct);
    assert_eq!(
        values.frame_value("ab", b"c", b"payload").unwrap(),
        values.frame_value("ab", b"c", b"payload").unwrap()
    );
}

#[test]
fn mode_and_owner_records_are_fixed_and_checked() {
    let mode = LocalValueMaskMode::current();
    assert_eq!(LocalValueMaskMode::decode(&mode.encode()), Ok(mode));
    assert_eq!(
        LocalValueMaskMode::decode(b"TMV3\x01"),
        Err(LocalValueMaskModeError::Format)
    );

    let owner = LocalValueMaskOwner::new([3; OWNER_BYTES]);
    assert_eq!(LocalValueMaskOwner::decode(&owner.bytes()), Ok(owner));
    assert_eq!(
        LocalValueMaskOwner::decode(&owner.bytes()[..OWNER_BYTES - 1]),
        Err(LocalValueMaskOwnerError::Length)
    );
}

#[test]
fn opaque_tsp2_capsules_are_locally_masked_but_hash_history_is_not() {
    assert!(masks_column(CF_TSP2_ENVELOPE));
    assert!(masks_column(CF_TSP2_CAPSULE));
    assert!(!masks_column(CF_TSP2_NOTE_ENTRY));
    assert!(!masks_column(CF_TSP2_NOTE_BRANCH));
    assert!(!masks_column(CF_TSP2_HISTORY_META));
    assert!(!masks_column("tsp2_envelope_index"));
}
