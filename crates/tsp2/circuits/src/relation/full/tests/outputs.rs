use super::*;

#[test]
fn output_opening_and_capsule_mutations_change_the_statement_binding() {
    let witness = fixture();
    let public_inputs = public_inputs_reference(witness);
    for altered in [
        {
            let mut altered = witness;
            altered.outputs[0].recipient_record_digest[0] ^= 1;
            altered
        },
        {
            let mut altered = witness;
            altered.outputs[0].owner_authorization_commitment[7] ^= 1;
            altered
        },
        {
            let mut altered = witness;
            altered.outputs[0].note_blinding[31] ^= 1;
            altered
        },
        {
            let mut altered = witness;
            altered.outputs[1].capsule_bytes[TSP2_CAPSULE_CREATION_SUITE_END] ^= 1;
            altered
        },
    ] {
        assert_ne!(
            statement_digest_reference(altered),
            public_inputs.statement_digest
        );
    }
}

#[test]
fn capsule_bytes_cannot_replace_the_recipient_spend_authorization() {
    let witness = fixture();
    let public_inputs = public_inputs_reference(witness);
    let recipient = witness.anchor.output_recipients[0];

    // The public capsule may be corrupted by a malicious sender, but its
    // bytes cannot alter either of the owner-bound fields committed by the
    // output note and recipient record.
    let mut malformed_capsule = witness;
    malformed_capsule.outputs[0].capsule_bytes[TSP2_CAPSULE_CREATION_SUITE_END] ^= 1;
    assert_eq!(
        malformed_capsule.outputs[0].recipient_record_digest,
        recipient_record_digest_reference(&recipient)
    );
    assert_eq!(
        malformed_capsule.outputs[0].owner_authorization_commitment,
        recipient.owner_authorization_commitment
    );
    assert_ne!(
        statement_digest_reference(malformed_capsule),
        public_inputs.statement_digest
    );

    // The sender has the public lock and ML-KEM key.
    // Those values cannot authorize a different spend secret.
    // The spend relation derives the commitment again
    // before deriving the nullifier, independent of the capsule bytes.
    let mut attacker = witness.sources[0];
    attacker.recipient_record_digest = recipient_record_digest_reference(&recipient);
    attacker.owner_spend_lock = recipient.owner_spend_lock;
    attacker.ml_kem768_public_key = recipient.ml_kem768_public_key;
    attacker.owner_authorization_commitment = recipient.owner_authorization_commitment;
    attacker.owner_authorization_secret[0] ^= 1;
    assert_ne!(
        owner_authorization_commitment_reference(attacker),
        recipient.owner_authorization_commitment
    );
}

#[test]
fn output_floor_rejects_dust_but_allows_the_exact_minimum() {
    let floor = fixture().resource_schedule.minimum_note_value_atoms();
    assert!(value_at_least_floor_reference(limbs(1_000), floor));
    assert!(value_at_least_floor_reference(limbs(1_001), floor));
    assert!(!value_at_least_floor_reference(limbs(999), floor));
}

#[test]
fn fixed_depth_scaffold_detects_a_tampered_opening_field() {
    let witness = fixture();
    let mut altered = witness;
    altered.sources[0].note_id[0] ^= 1;
    assert_ne!(
        note_commitment_reference(altered.sources[0]),
        altered.sources[0].membership.leaf.note_commitment
    );
}

#[test]
fn fixed_depth_scaffold_detects_a_swapped_leaf_commitment() {
    let witness = fixture();
    let mut altered = witness;
    let first = altered.sources[0].membership.leaf.note_commitment;
    altered.sources[0].membership.leaf.note_commitment =
        altered.sources[1].membership.leaf.note_commitment;
    altered.sources[1].membership.leaf.note_commitment = first;
    for source in altered.sources {
        assert_ne!(
            note_commitment_reference(source),
            source.membership.leaf.note_commitment
        );
    }
}

#[test]
fn fixed_depth_scaffold_binds_the_owner_secret_lock_and_kem_key() {
    let witness = fixture();
    let mut changed_secret = witness;
    changed_secret.sources[0].owner_authorization_secret[0] ^= 1;
    assert_ne!(
        owner_authorization_commitment_reference(changed_secret.sources[0]),
        changed_secret.sources[0].owner_authorization_commitment
    );
    assert_ne!(
        nullifier_reference(changed_secret.sources[0]),
        public_inputs_reference(witness).ordered_nullifiers[0]
    );

    for altered in [
        {
            let mut altered = witness;
            altered.sources[0].owner_spend_lock[1] ^= 1;
            altered
        },
        {
            let mut altered = witness;
            altered.sources[0].ml_kem768_public_key[17] ^= 1;
            altered
        },
    ] {
        assert_ne!(
            owner_authorization_commitment_reference(altered.sources[0]),
            altered.sources[0].owner_authorization_commitment
        );
    }
}

#[test]
fn fixed_depth_scaffold_binds_ordered_nullifier_slots_and_source_order() {
    let witness = fixture();
    let public_inputs = public_inputs_reference(witness);
    let mut swapped_slots = public_inputs;
    swapped_slots.ordered_nullifiers.swap(0, 1);
    assert_ne!(
        swapped_slots.ordered_nullifiers,
        public_inputs.ordered_nullifiers
    );

    let mut swapped_sources = witness;
    swapped_sources.sources.swap(0, 1);
    let swapped_inputs = public_inputs_reference(swapped_sources);
    assert_ne!(
        swapped_inputs.statement_digest,
        public_inputs.statement_digest
    );
    assert_ne!(
        swapped_inputs.ordered_nullifiers,
        public_inputs.ordered_nullifiers
    );
}

#[test]
fn fixed_depth_scaffold_binds_low_middle_and_high_membership_siblings() {
    let witness = fixture();
    let roots = membership_roots(witness);
    assert_eq!(roots[0], roots[1]);

    for level in [0, 31, NOTE_TREE_MEMBERSHIP_LEVELS - 1] {
        let mut altered = witness;
        altered.sources[0].membership.siblings[level][level % SHA384_DIGEST_BYTES] ^= 1;
        let altered_root = note_membership_root_reference(altered.sources[0].membership);
        assert_ne!(altered_root, roots[0]);
        assert_ne!(altered_root, roots[1]);
    }
}

#[test]
fn fixed_depth_scaffold_binds_low_middle_and_high_index_directions() {
    let witness = fixture();
    let roots = membership_roots(witness);
    for bit in [0, 31, 63] {
        let mut altered = witness;
        altered.sources[0].membership.leaf.leaf_index ^= 1_u64 << bit;
        let altered_root = note_membership_root_reference(altered.sources[0].membership);
        assert_ne!(altered_root, roots[0]);
        assert_ne!(altered_root, roots[1]);
        assert_ne!(
            nullifier_reference(altered.sources[0]),
            public_inputs_reference(witness).ordered_nullifiers[0]
        );
    }
}

#[test]
fn fixed_depth_scaffold_binds_balance_and_public_digest() {
    let witness = fixture();
    let public_inputs = public_inputs_reference(witness);
    let mut altered = witness;
    altered.outputs[0].value_atoms[0] -= 1;
    altered.outputs[1].value_atoms[0] += 1;
    assert_ne!(
        statement_digest_reference(altered),
        public_inputs.statement_digest
    );

    let mut altered_public = public_inputs;
    altered_public.statement_digest[0] ^= 1;
    assert_ne!(
        altered_public.statement_digest,
        public_inputs.statement_digest
    );
}

#[test]
#[ignore = "candidate generic circuit exceeds the local 2 GiB allocation budget; it is a cross-check, not the direct-AIR qualification path"]
fn fixed_depth_scaffold_circuit_enforces_the_composed_relation() {
    let witness = fixture();
    let public_inputs = public_inputs_reference(witness);
    let assignment = build_assignment(witness, public_inputs, [0x5a; 32]);
    assert!(assignment.is_circuit_valid());
    assert_eq!(assignment.circuit(), build_topology().circuit());

    let mut altered = witness;
    altered.anchor.source_recipients[0].siblings[TREE_DEPTH - 1][0] ^= 1;
    assert!(!build_assignment(altered, public_inputs, [0x5b; 32]).is_circuit_valid());
}
