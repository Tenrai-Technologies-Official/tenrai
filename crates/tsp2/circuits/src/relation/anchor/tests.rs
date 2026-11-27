use super::*;

fn membership(index: u64, marker: u8) -> RecipientMembershipWitness {
    RecipientMembershipWitness {
        record_index: index,
        owner_spend_lock: std::array::from_fn(|offset| marker.wrapping_add(offset as u8)),
        ml_kem768_public_key: std::array::from_fn(|offset| marker.wrapping_add(offset as u8)),
        owner_authorization_commitment: [marker.wrapping_add(3); SHA384_DIGEST_BYTES],
        siblings: std::array::from_fn(|level| {
            [marker.wrapping_add(level as u8); SHA384_DIGEST_BYTES]
        }),
    }
}

fn anchor() -> AnchorWitness {
    AnchorWitness {
        note_tree_cursor: 9,
        note_tree_frontier: [[0x11; SHA384_DIGEST_BYTES]; TREE_DEPTH],
        recovery_log_state_commitment: [0x12; SHA384_DIGEST_BYTES],
        recipient_registry_index_root: [0x13; SHA384_DIGEST_BYTES],
        recipient_record_log_cursor: 11,
        recipient_record_log_frontier: [[0x14; SHA384_DIGEST_BYTES]; TREE_DEPTH],
        permanent_nullifier_root: [0x15; SHA384_DIGEST_BYTES],
        inbox_root: [0x16; SHA384_DIGEST_BYTES],
        compute_root: [0x17; SHA384_DIGEST_BYTES],
        source_recipients: [membership(2, 0x21), membership(3, 0x31)],
        output_recipients: [membership(4, 0x41), membership(5, 0x51)],
    }
}

#[test]
fn empty_recipient_log_state_matches_node_canonical_commitment() {
    // Independent known-answer vector from the node's empty frontier and
    // single-part canonical state encoding, computed with SHA-384.
    let mut anchor = anchor();
    anchor.recipient_record_log_cursor = 0;
    let mut empty = domain_hash_reference(
        b"TRAI_TSP2_RECIPIENT_RECORD_LOG_V4_EMPTY_LEAF_V1",
        &[&RECIPIENT_RECORD_LOG_LEAF_VERSION.to_be_bytes()],
    );
    for height in 1..=TREE_DEPTH {
        anchor.recipient_record_log_frontier[height - 1] = empty;
        empty = recipient_record_branch_reference(height as u8, empty, empty);
    }
    assert_eq!(
        empty,
        [
            0x30, 0x48, 0x59, 0x25, 0x2a, 0xde, 0xc7, 0x9c, 0x10, 0xbb, 0xf8, 0x18, 0xa1, 0x07,
            0x33, 0x95, 0xb5, 0xf6, 0x00, 0x71, 0xc7, 0x34, 0xb4, 0x74, 0xd0, 0x27, 0xe4, 0x92,
            0xe0, 0x21, 0x6c, 0x57, 0x82, 0x06, 0xf9, 0x72, 0xed, 0x93, 0x76, 0xc3, 0x0f, 0xc5,
            0xf0, 0xb1, 0x1f, 0x7a, 0xc8, 0x32,
        ]
    );
    let parts = recipient_record_log_state_parts(empty, &anchor);
    assert_eq!(parts.len(), 1);
    assert_eq!(parts[0].len(), RECIPIENT_LOG_STATE_BYTES);
    assert_eq!(
        &parts[0][RECIPIENT_LOG_ROOT_OFFSET..RECIPIENT_LOG_CURSOR_OFFSET],
        &empty,
    );
    assert_eq!(
        domain_hash_reference(RECIPIENT_RECORD_LOG_STATE_DOMAIN, &[&parts[0]]),
        [
            0x68, 0x21, 0xef, 0x37, 0x2d, 0x78, 0xcb, 0x35, 0x5f, 0x74, 0xd5, 0x88, 0x69, 0xee,
            0x43, 0x33, 0xf2, 0x2b, 0x89, 0xc5, 0xa2, 0xa4, 0x65, 0x16, 0x4c, 0xaf, 0xdf, 0xcd,
            0x9f, 0xf6, 0xbc, 0xf5, 0xf5, 0x67, 0x1e, 0x6c, 0x33, 0x5e, 0xb9, 0x88, 0x51, 0x8e,
            0xe6, 0xdb, 0xc3, 0x81, 0x03, 0x4b,
        ]
    );
}

#[test]
fn recipient_membership_binds_record_key_owner_index_and_path() {
    let witness = membership(0x0102_0304_0506_0708, 0x31);
    let original = recipient_record_membership_root_reference(&witness);
    let mut changed = witness;
    changed.owner_spend_lock[1] ^= 1;
    assert_ne!(
        recipient_record_membership_root_reference(&changed),
        original
    );
    let mut changed = witness;
    changed.ml_kem768_public_key[17] ^= 1;
    assert_ne!(
        recipient_record_membership_root_reference(&changed),
        original
    );
    let mut changed = witness;
    changed.owner_authorization_commitment[3] ^= 1;
    assert_ne!(
        recipient_record_membership_root_reference(&changed),
        original
    );
    let mut changed = witness;
    changed.record_index ^= 1_u64 << 41;
    assert_ne!(
        recipient_record_membership_root_reference(&changed),
        original
    );
    let mut changed = witness;
    changed.siblings[63][0] ^= 1;
    assert_ne!(
        recipient_record_membership_root_reference(&changed),
        original
    );
}

#[test]
fn anchor_root_binds_all_state_children_and_frontiers() {
    let anchor = anchor();
    let note_root = [0x71; SHA384_DIGEST_BYTES];
    let recipient_root = [0x72; SHA384_DIGEST_BYTES];
    let original = state_extension_root_reference(note_root, recipient_root, &anchor);
    let mut changed = anchor;
    changed.note_tree_frontier[7][0] ^= 1;
    assert_ne!(
        state_extension_root_reference(note_root, recipient_root, &changed),
        original
    );
    let mut changed = anchor;
    changed.recipient_record_log_frontier[61][0] ^= 1;
    assert_ne!(
        state_extension_root_reference(note_root, recipient_root, &changed),
        original
    );
    let mut changed = anchor;
    changed.permanent_nullifier_root[0] ^= 1;
    assert_ne!(
        state_extension_root_reference(note_root, recipient_root, &changed),
        original
    );
    assert_ne!(
        state_extension_root_reference([0x73; SHA384_DIGEST_BYTES], recipient_root, &anchor),
        original
    );
    assert_ne!(
        state_extension_root_reference(note_root, [0x74; SHA384_DIGEST_BYTES], &anchor),
        original
    );
}
