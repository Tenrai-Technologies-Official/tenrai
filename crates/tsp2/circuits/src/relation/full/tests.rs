use super::*;
use crate::hash::sha384::note_leaf_hash_reference;

mod air;
mod batch;
mod bindings;
mod outputs;

fn limbs(value: u16) -> [u16; LIMBS] {
    [value, 0, 0, 0, 0, 0, 0, 0]
}

fn hexadecimal(bytes: [u8; SHA384_DIGEST_BYTES]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn source(
    leaf_index: u64,
    marker: u8,
    amount: u16,
    chain_id: [u8; SHA384_DIGEST_BYTES],
) -> FullRelationSourceWitness {
    let mut source = FullRelationSourceWitness {
        membership: NoteMembershipWitness {
            leaf: NoteLeafWitness {
                leaf_index,
                note_commitment: [0; SHA384_DIGEST_BYTES],
                capsule_digest: [marker.wrapping_add(1); SHA384_DIGEST_BYTES],
                creation_lineage_commitment: [0; SHA384_DIGEST_BYTES],
            },
            siblings: [[0; SHA384_DIGEST_BYTES]; NOTE_TREE_MEMBERSHIP_LEVELS],
        },
        creation_chain_id: chain_id,
        creation_suite_binding_digest: [marker.wrapping_add(3); SHA384_DIGEST_BYTES],
        note_id: [marker.wrapping_add(4); SHA384_DIGEST_BYTES],
        value_atoms: limbs(amount),
        recipient_record_digest: [marker.wrapping_add(5); SHA384_DIGEST_BYTES],
        owner_authorization_commitment: [marker.wrapping_add(6); SHA384_DIGEST_BYTES],
        note_blinding: [marker.wrapping_add(7); NOTE_BLINDING_BYTES],
        owner_authorization_secret: [marker.wrapping_add(8); OWNER_AUTHORIZATION_SECRET_BYTES],
        owner_spend_lock: std::array::from_fn(|index| {
            if index == 0 {
                1
            } else {
                marker.wrapping_add(index as u8)
            }
        }),
        ml_kem768_public_key: std::array::from_fn(|index| {
            let offset = u8::try_from(index % usize::from(u8::MAX))
                .expect("fixed ML-KEM-768 key width fits the test offset");
            marker.wrapping_add(offset)
        }),
        creation_admission_anchor_height: u64::from(marker) + 101,
        creation_admission_anchor_digest: [marker.wrapping_add(9); SHA384_DIGEST_BYTES],
    };
    source.owner_authorization_commitment = owner_authorization_commitment_reference(source);
    source.membership.leaf.note_commitment = note_commitment_reference(source);
    source.membership.leaf.creation_lineage_commitment =
        creation_lineage_commitment_reference(source);
    source
}

fn output(
    note_id: [u8; SHA384_DIGEST_BYTES],
    amount: u16,
    marker: u8,
    creation_suite_binding_digest: [u8; SHA384_DIGEST_BYTES],
    recipient: RecipientMembershipWitness,
    minimum_note_value_atoms: [u16; LIMBS],
) -> FullRelationOutputWitness {
    assert!(value_at_least_floor_reference(
        limbs(amount),
        minimum_note_value_atoms,
    ));
    let mut capsule_bytes = [marker; TSP2_CAPSULE_BYTES];
    capsule_bytes[..2].copy_from_slice(&TSP2_CAPSULE_VERSION.to_be_bytes());
    capsule_bytes[2..4].copy_from_slice(&TSP2_CAPSULE_SUITE_ID.to_be_bytes());
    capsule_bytes[TSP2_CAPSULE_CREATION_SUITE_OFFSET..TSP2_CAPSULE_CREATION_SUITE_END]
        .copy_from_slice(&creation_suite_binding_digest);
    FullRelationOutputWitness {
        note_id,
        value_atoms: limbs(amount),
        recipient_record_digest: recipient_record_digest_reference(&recipient),
        owner_authorization_commitment: recipient.owner_authorization_commitment,
        note_blinding: [marker.wrapping_add(3); NOTE_BLINDING_BYTES],
        capsule_bytes,
        floor_remainder: limbs(amount - minimum_note_value_atoms[0]),
        floor_borrow_bits: [0; LIMBS],
    }
}

fn resource_schedule_fixture(
    minimum_note_value_atoms: [u16; LIMBS],
) -> FullRelationResourceScheduleWitness {
    // Use positive transfer caps and fit proof bytes within wire bytes.
    // Queue capacity must cover a full frame.
    // Each cut limit must cover its corresponding transfer limit.
    const U64_FIELDS: [u64; 24] = [
        100, 80, 40, 200, 100, 2, 2, 3_244, // transfer limits
        200, 160, 80, 400, 200, 4, 4, 6_488, // cut limits
        1, 2, 3, 4, 5, 6, 7, 8, // mass weights
    ];
    let mut canonical_bytes = [0_u8; TSP2_RESOURCE_SCHEDULE_BYTES];
    canonical_bytes[..2].copy_from_slice(&TSP2_RESOURCE_SCHEDULE_VERSION.to_be_bytes());
    let mut offset = 2;
    for value in U64_FIELDS[..16].iter().copied() {
        canonical_bytes[offset..offset + 8].copy_from_slice(&value.to_be_bytes());
        offset += 8;
    }
    canonical_bytes[offset..offset + LIMBS * 2]
        .copy_from_slice(&value_bytes(minimum_note_value_atoms));
    offset += LIMBS * 2;
    for value in U64_FIELDS[16..].iter().copied() {
        canonical_bytes[offset..offset + 8].copy_from_slice(&value.to_be_bytes());
        offset += 8;
    }
    canonical_bytes[offset..offset + 16].copy_from_slice(&1_u128.to_be_bytes());
    offset += 16;
    assert_eq!(offset, TSP2_RESOURCE_SCHEDULE_BYTES);
    FullRelationResourceScheduleWitness { canonical_bytes }
}

fn source_recipient(
    record_index: u64,
    source: FullRelationSourceWitness,
) -> RecipientMembershipWitness {
    RecipientMembershipWitness {
        record_index,
        owner_spend_lock: source.owner_spend_lock,
        ml_kem768_public_key: source.ml_kem768_public_key,
        owner_authorization_commitment: source.owner_authorization_commitment,
        siblings: [[0; SHA384_DIGEST_BYTES]; TREE_DEPTH],
    }
}

fn output_recipient(record_index: u64, marker: u8) -> RecipientMembershipWitness {
    RecipientMembershipWitness {
        record_index,
        owner_spend_lock: std::array::from_fn(|offset| {
            marker.wrapping_add(u8::try_from(offset).expect("fixed owner-lock width fits u8"))
        }),
        ml_kem768_public_key: std::array::from_fn(|offset| {
            marker.wrapping_add(
                u8::try_from(offset % usize::from(u8::MAX))
                    .expect("fixed ML-KEM-768 key width fits the test offset"),
            )
        }),
        owner_authorization_commitment: [marker.wrapping_add(3); SHA384_DIGEST_BYTES],
        siblings: [[0; SHA384_DIGEST_BYTES]; TREE_DEPTH],
    }
}

fn bind_source_recipient(
    source: &mut FullRelationSourceWitness,
    recipient: &RecipientMembershipWitness,
) {
    source.recipient_record_digest = recipient_record_digest_reference(recipient);
    source.membership.leaf.note_commitment = note_commitment_reference(*source);
}

/// Builds four fixed recipient-record paths for adjacent record indices.
/// The first two belong to the source slots and the latter two to output
/// slots.  The shared upper path makes all four prove against precisely
/// one private record-log root.
fn bind_recipient_membership_paths(records: &mut [RecipientMembershipWitness; 4]) {
    for (expected, record) in records.iter().enumerate() {
        assert_eq!(record.record_index, expected as u64);
    }

    let leaves = records.map(|record| recipient_record_leaf_reference(&record));
    let first_parent = recipient_record_branch_reference(1, leaves[0], leaves[1]);
    let second_parent = recipient_record_branch_reference(1, leaves[2], leaves[3]);
    records[0].siblings[0] = leaves[1];
    records[1].siblings[0] = leaves[0];
    records[2].siblings[0] = leaves[3];
    records[3].siblings[0] = leaves[2];
    records[0].siblings[1] = second_parent;
    records[1].siblings[1] = second_parent;
    records[2].siblings[1] = first_parent;
    records[3].siblings[1] = first_parent;
    for level in 2..TREE_DEPTH {
        let sibling = std::array::from_fn(|byte| {
            (level as u8)
                .wrapping_mul(29)
                .wrapping_add(byte as u8)
                .wrapping_add(0x81)
        });
        for record in records.iter_mut() {
            record.siblings[level] = sibling;
        }
    }

    let root = recipient_record_membership_root_reference(&records[0]);
    assert!(
        records[1..]
            .iter()
            .all(|record| recipient_record_membership_root_reference(record) == root)
    );
}

pub(super) fn fixture() -> FullRelationWitness {
    // The leaves differ only in the low bit and share their first parent.
    // The next 63 directions exercise the remaining bits
    // of the full path index.
    const FIRST_LEAF_INDEX: u64 = 0xa5c3_7e19_d842_b60e;
    const CHAIN_ID: [u8; SHA384_DIGEST_BYTES] = [0x51; SHA384_DIGEST_BYTES];
    let mut sources = [
        source(FIRST_LEAF_INDEX, 0x11, 1_000, CHAIN_ID),
        source(FIRST_LEAF_INDEX | 1, 0x31, 2_000, CHAIN_ID),
    ];
    let mut source_recipients = [
        source_recipient(0, sources[0]),
        source_recipient(1, sources[1]),
    ];
    bind_source_recipient(&mut sources[0], &source_recipients[0]);
    bind_source_recipient(&mut sources[1], &source_recipients[1]);
    let mut output_recipients = [output_recipient(2, 0x61), output_recipient(3, 0x71)];
    let mut all_recipients = [
        source_recipients[0],
        source_recipients[1],
        output_recipients[0],
        output_recipients[1],
    ];
    bind_recipient_membership_paths(&mut all_recipients);
    source_recipients = [all_recipients[0], all_recipients[1]];
    output_recipients = [all_recipients[2], all_recipients[3]];
    if nullifier_reference(sources[0]) > nullifier_reference(sources[1]) {
        sources.swap(0, 1);
        source_recipients.swap(0, 1);
    }
    let shared_siblings = std::array::from_fn(|level| {
        std::array::from_fn(|byte| {
            (level as u8)
                .wrapping_mul(37)
                .wrapping_add(byte as u8)
                .wrapping_add(0x41)
        })
    });
    sources[0].membership.siblings = shared_siblings;
    sources[1].membership.siblings = shared_siblings;
    sources[0].membership.siblings[0] = note_leaf_hash_reference(sources[1].membership.leaf);
    sources[1].membership.siblings[0] = note_leaf_hash_reference(sources[0].membership.leaf);
    let [note_tree_root, other_note_tree_root] =
        sources.map(|source| note_membership_root_reference(source.membership));
    assert_eq!(note_tree_root, other_note_tree_root);
    let recipient_record_root = recipient_record_membership_root_reference(&source_recipients[0]);
    let anchor = AnchorWitness {
        note_tree_cursor: u128::from(FIRST_LEAF_INDEX | 1) + 1,
        note_tree_frontier: [[0x91; SHA384_DIGEST_BYTES]; TREE_DEPTH],
        recovery_log_state_commitment: [0x92; SHA384_DIGEST_BYTES],
        recipient_registry_index_root: [0x93; SHA384_DIGEST_BYTES],
        recipient_record_log_cursor: 4,
        recipient_record_log_frontier: [[0x94; SHA384_DIGEST_BYTES]; TREE_DEPTH],
        permanent_nullifier_root: [0x95; SHA384_DIGEST_BYTES],
        inbox_root: [0x96; SHA384_DIGEST_BYTES],
        compute_root: [0x97; SHA384_DIGEST_BYTES],
        source_recipients,
        output_recipients,
    };
    let resource_schedule = resource_schedule_fixture(RESOURCE_SCHEDULE_MINIMUM_NOTE_VALUE_ATOMS);
    let statement = FullRelationStatementContext {
        chain_id: CHAIN_ID,
        suite_binding_digest: [0x52; SHA384_DIGEST_BYTES],
        protocol_version: 4,
        rules_hash: [0x53; SHA384_DIGEST_BYTES],
        resource_schedule_digest: resource_schedule_digest_reference(resource_schedule),
        valid_from_height: 500,
        valid_until_height: 507,
        intent_nonce: [0x55; 32],
        historic_anchor: FullRelationHistoricAnchor {
            height: 499,
            cut_id: [0x56; SHA384_DIGEST_BYTES],
            state_root: [0x57; SHA384_DIGEST_BYTES],
            private_state_root: state_extension_root_reference(
                note_tree_root,
                recipient_record_root,
                &anchor,
            ),
        },
    };
    let fee = limbs(100);
    let intent_id = transfer_intent_reference(
        statement,
        value_bytes(fee),
        sources.map(nullifier_reference),
    );
    FullRelationWitness {
        sources,
        statement,
        resource_schedule,
        outputs: [
            output(
                output_note_id_reference(intent_id, 0),
                1_900,
                0x61,
                statement.suite_binding_digest,
                anchor.output_recipients[0],
                resource_schedule.minimum_note_value_atoms(),
            ),
            output(
                output_note_id_reference(intent_id, 1),
                1_000,
                0x71,
                statement.suite_binding_digest,
                anchor.output_recipients[1],
                resource_schedule.minimum_note_value_atoms(),
            ),
        ],
        anchor,
        fee,
        carry_codes: [crate::balance::BALANCE_CARRY_ZERO; LIMBS],
    }
}

fn membership_roots(witness: FullRelationWitness) -> [[u8; SHA384_DIGEST_BYTES]; 2] {
    witness
        .sources
        .map(|source| note_membership_root_reference(source.membership))
}
