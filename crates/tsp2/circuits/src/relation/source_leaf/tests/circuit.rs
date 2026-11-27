use super::*;

/// This uses a real core-exported capsule and membership path but checks
/// only the source-core circuit assignment. It neither proves the full
/// transaction nor establishes network finality or a ZK proof.
#[test]
#[ignore = "qualification-only: constructs the source-core circuit three times"]
fn core_recovery_vector_source_circuit_rejects_foreign_owner() {
    let ([source, _], _, _, _) = recovery_vector_sources();
    let public = core_public(
        source,
        [0x7b; SHA384_DIGEST_BYTES],
        [0xbc; SHA384_DIGEST_BYTES],
    );
    let valid = |source, expected_public| {
        let mut context = Context::<QM31>::new(N_RESERVED);
        let claim = source_spend_core_claim(&mut context, source, expected_public);
        context.set_outputs(&claim);
        context.finalize(false).is_circuit_valid()
    };
    assert!(
        valid(source, public),
        "the original core source must satisfy the circuit"
    );

    // Bypass the host rejection: the circuit must reject a
    // different owner even if the attacker changes the public nullifier.
    let mut foreign = source;
    foreign.owner_authorization_secret[0] ^= 1;
    assert!(
        !valid(foreign, public),
        "a foreign secret cannot use the original nullifier"
    );
    let mut changed_public = public;
    changed_public.nullifier = source_nullifier_reference(foreign);
    assert_ne!(changed_public.nullifier, public.nullifier);
    assert!(
        !valid(foreign, changed_public),
        "a foreign secret cannot use a new nullifier"
    );
}

#[test]
#[ignore = "qualification-only: constructs the source-core circuit twice"]
fn received_source_owner_binding_is_enforced_by_the_source_circuit() {
    let (capsule, key_pair, secret, context) = received_fixture();
    let source = open_received_source(&capsule, &key_pair, &secret, context).unwrap();
    let public = core_public(
        source,
        [0x7b; SHA384_DIGEST_BYTES],
        [0xbc; SHA384_DIGEST_BYTES],
    );
    let valid = |source, expected_public| {
        let mut context = Context::<QM31>::new(N_RESERVED);
        let claim = source_spend_core_claim(&mut context, source, expected_public);
        context.set_outputs(&claim);
        context.finalize(false).is_circuit_valid()
    };
    assert!(valid(source, public));
    let mut foreign = source;
    foreign.owner_authorization_secret[0] ^= 1;
    let mut changed_public = public;
    changed_public.nullifier = source_nullifier_reference(foreign);
    assert!(!valid(foreign, changed_public));
}

#[test]
fn source_leaf_fixture_binds_owner_note_registry_and_nullifier() {
    let (witness, public) = fixture();
    assert_eq!(validate_source_spend_witness(witness, public), Ok(()));
    assert_ne!(public.nullifier, [0; SHA384_DIGEST_BYTES]);
    assert_ne!(public.note_tree_root, [0; SHA384_DIGEST_BYTES]);
    assert_ne!(public.recipient_record_log_root, [0; SHA384_DIGEST_BYTES]);
}

#[test]
fn source_leaf_rejects_detached_owner_secret() {
    let (mut witness, public) = fixture();
    witness.owner_authorization_secret[0] ^= 1;
    assert_eq!(
        validate_source_spend_witness(witness, public),
        Err(SourceSpendWitnessError::OwnerAuthorizationCommitmentMismatch)
    );
}

#[test]
fn source_preflights_reject_a_coherent_all_zero_owner_secret() {
    // Rebuild all dependent hashes and roots so this tests the explicit
    // zero-secret rule, not an accidental commitment mismatch.
    let (mut witness, mut public) = fixture();
    witness.owner_authorization_secret = [0; OWNER_AUTHORIZATION_SECRET_BYTES];
    witness.owner_authorization_commitment =
        source_owner_authorization_commitment_reference(witness);
    witness.recipient_membership.owner_authorization_commitment =
        witness.owner_authorization_commitment;
    witness.recipient_record_digest =
        recipient_record_digest_reference(&witness.recipient_membership);
    witness.membership.leaf.note_commitment = source_note_commitment_reference(witness);
    public.note_tree_root = note_membership_root_reference(witness.membership);
    public.recipient_record_log_root =
        recipient_record_membership_root_reference(&witness.recipient_membership);
    public.nullifier = source_nullifier_reference(witness);
    let core = core_public(
        witness,
        public.transfer_statement_digest,
        [0xbc; SHA384_DIGEST_BYTES],
    );

    assert_eq!(
        validate_source_spend_witness(witness, public),
        Err(SourceSpendWitnessError::ZeroOwnerAuthorizationSecret)
    );
    assert_eq!(
        validate_source_spend_core_witness(witness, core),
        Err(SourceSpendCoreWitnessError::ZeroOwnerAuthorizationSecret)
    );
}

#[test]
fn owner_secret_nonzero_rule_is_a_circuit_constraint() {
    fn valid(secret: [u8; OWNER_AUTHORIZATION_SECRET_BYTES]) -> bool {
        let mut context = Context::<QM31>::new(N_RESERVED);
        let secret = private_bytes(&mut context, &secret);
        constrain_nonzero_owner_secret(&mut context, &secret);
        let zero = context.zero();
        context.set_outputs(&[zero; N_RESERVED]);
        context.finalize(false).is_circuit_valid()
    }

    let mut first_bit = [0; OWNER_AUTHORIZATION_SECRET_BYTES];
    first_bit[0] = 1;
    let mut last_bit = [0; OWNER_AUTHORIZATION_SECRET_BYTES];
    last_bit[OWNER_AUTHORIZATION_SECRET_BYTES - 1] = 1;
    assert!(valid(first_bit));
    assert!(valid(last_bit));
    assert!(!valid([0; OWNER_AUTHORIZATION_SECRET_BYTES]));
}

#[test]
fn source_preflights_reject_a_coherent_zero_note_blinding() {
    let (mut witness, mut public) = fixture();
    witness.note_blinding = [0; NOTE_BLINDING_BYTES];
    // Rebuild the note and its nullifier, so the failure really comes
    // from the blind rather than from a detached commitment.
    witness.membership.leaf.note_commitment = source_note_commitment_reference(witness);
    public.note_tree_root = note_membership_root_reference(witness.membership);
    public.nullifier = source_nullifier_reference(witness);
    let core = core_public(
        witness,
        public.transfer_statement_digest,
        [0xbc; SHA384_DIGEST_BYTES],
    );

    assert_eq!(
        validate_source_spend_witness(witness, public),
        Err(SourceSpendWitnessError::ZeroNoteBlinding)
    );
    assert_eq!(
        validate_source_spend_core_witness(witness, core),
        Err(SourceSpendCoreWitnessError::ZeroNoteBlinding)
    );
}

#[test]
fn note_blinding_nonzero_rule_is_a_circuit_constraint() {
    fn valid(blinding: [u8; NOTE_BLINDING_BYTES]) -> bool {
        let mut context = Context::<QM31>::new(N_RESERVED);
        let blinding = private_bytes(&mut context, &blinding);
        constrain_nonzero_note_blinding(&mut context, &blinding);
        let zero = context.zero();
        context.set_outputs(&[zero; N_RESERVED]);
        context.finalize(false).is_circuit_valid()
    }

    let mut first = [0; NOTE_BLINDING_BYTES];
    first[0] = 1;
    let mut last = [0; NOTE_BLINDING_BYTES];
    last[NOTE_BLINDING_BYTES - 1] = 1;
    assert!(valid(first));
    assert!(valid(last));
    assert!(!valid([0; NOTE_BLINDING_BYTES]));
}

#[test]
fn note_opening_nonzero_fields_are_individually_constrained() {
    fn valid(fields: [[u8; SHA384_DIGEST_BYTES]; 6]) -> bool {
        let mut context = Context::<QM31>::new(N_RESERVED);
        let wires: Vec<_> = fields
            .iter()
            .map(|field| private_bytes(&mut context, field))
            .collect();
        constrain_nonzero_note_opening_fields(
            &mut context,
            &wires[0],
            &wires[1],
            &wires[2],
            &wires[3],
            &wires[4],
            &wires[5],
        );
        let zero = context.zero();
        context.set_outputs(&[zero; N_RESERVED]);
        context.finalize(false).is_circuit_valid()
    }

    let mut fields = [[0; SHA384_DIGEST_BYTES]; 6];
    // Alternate the first and last byte so neither end of a field can be
    // silently omitted by a short-circuit or wrong-width implementation.
    for (index, field) in fields.iter_mut().enumerate() {
        field[if index % 2 == 0 {
            0
        } else {
            SHA384_DIGEST_BYTES - 1
        }] = 1;
    }
    assert!(valid(fields));
    for index in 0..fields.len() {
        let mut changed = fields;
        changed[index] = [0; SHA384_DIGEST_BYTES];
        assert!(!valid(changed), "field {index} must be nonzero");
    }
}

#[test]
fn source_value_and_nullifier_nonzero_rules_are_circuit_constraints() {
    fn valid(value: [u8; LIMBS * 2], nullifier: [u8; SHA384_DIGEST_BYTES]) -> bool {
        let mut context = Context::<QM31>::new(N_RESERVED);
        let value = private_bytes(&mut context, &value);
        let nullifier = private_bytes(&mut context, &nullifier);
        constrain_nonzero_source_note_value(&mut context, &value);
        constrain_nonzero_source_nullifier(&mut context, &nullifier);
        let zero = context.zero();
        context.set_outputs(&[zero; N_RESERVED]);
        context.finalize(false).is_circuit_valid()
    }

    let mut value = [0; LIMBS * 2];
    value[LIMBS * 2 - 1] = 1;
    let mut nullifier = [0; SHA384_DIGEST_BYTES];
    nullifier[SHA384_DIGEST_BYTES - 1] = 1;
    assert!(valid(value, nullifier));
    assert!(!valid([0; LIMBS * 2], nullifier));
    assert!(!valid(value, [0; SHA384_DIGEST_BYTES]));
    value[0] = 1;
    value[LIMBS * 2 - 1] = 0;
    nullifier[0] = 1;
    nullifier[SHA384_DIGEST_BYTES - 1] = 0;
    assert!(valid(value, nullifier));
}

#[test]
fn source_preflights_reject_each_zero_note_field_and_nullifier() {
    let (witness, public) = fixture();
    let core = core_public(witness, public.transfer_statement_digest, [0xbc; 48]);
    for field in 0..7 {
        let mut changed = witness;
        match field {
            0 => changed.creation_chain_id.fill(0),
            1 => changed.creation_suite_binding_digest.fill(0),
            2 => changed.note_id.fill(0),
            3 => changed.value_atoms.fill(0),
            4 => changed.recipient_record_digest.fill(0),
            5 => changed.owner_authorization_commitment.fill(0),
            6 => changed.membership.leaf.note_commitment.fill(0),
            _ => unreachable!(),
        }
        assert_eq!(
            validate_source_spend_witness(changed, public),
            Err(SourceSpendWitnessError::ZeroNoteOpeningField),
            "field {field}"
        );
        assert_eq!(
            validate_source_spend_core_witness(changed, core),
            Err(SourceSpendCoreWitnessError::ZeroNoteOpeningField),
            "field {field}"
        );
    }
    let mut zero_public = public;
    zero_public.nullifier.fill(0);
    let mut zero_core = core;
    zero_core.nullifier.fill(0);
    assert_eq!(
        validate_source_spend_witness(witness, zero_public),
        Err(SourceSpendWitnessError::ZeroNullifier)
    );
    assert_eq!(
        validate_source_spend_core_witness(witness, zero_core),
        Err(SourceSpendCoreWitnessError::ZeroNullifier)
    );
}

#[test]
fn source_leaf_rejects_substituted_recipient_identity() {
    let (mut witness, public) = fixture();
    witness.recipient_membership.owner_spend_lock[0] ^= 1;
    assert_eq!(
        validate_source_spend_witness(witness, public),
        Err(SourceSpendWitnessError::RecipientOwnerSpendLockMismatch)
    );
}

#[test]
fn source_leaf_rejects_note_and_registry_path_substitution() {
    let (witness, public) = fixture();
    let mut changed_note = witness;
    changed_note.membership.siblings[7][0] ^= 1;
    assert_eq!(
        validate_source_spend_witness(changed_note, public),
        Err(SourceSpendWitnessError::NoteTreeRootMismatch)
    );

    let mut changed_registry = witness;
    changed_registry.recipient_membership.siblings[9][0] ^= 1;
    assert_eq!(
        validate_source_spend_witness(changed_registry, public),
        Err(SourceSpendWitnessError::RecipientRecordLogRootMismatch)
    );
}

#[test]
fn source_leaf_rejects_nullifier_substitution() {
    let (witness, mut public) = fixture();
    public.nullifier[0] ^= 1;
    assert_eq!(
        validate_source_spend_witness(witness, public),
        Err(SourceSpendWitnessError::NullifierMismatch)
    );
}

#[test]
fn source_leaf_claim_commits_every_public_component() {
    let (_, public) = fixture();
    let _assignment_builder = build_blinded_source_spend_assignment;
    let claim = SourceSpendPublicClaim::from_inputs(public);
    let mut changed = public;
    changed.transfer_statement_digest[0] ^= 1;
    assert_ne!(claim, SourceSpendPublicClaim::from_inputs(changed));
    changed = public;
    changed.note_tree_root[0] ^= 1;
    assert_ne!(claim, SourceSpendPublicClaim::from_inputs(changed));
    changed = public;
    changed.recipient_record_log_root[0] ^= 1;
    assert_ne!(claim, SourceSpendPublicClaim::from_inputs(changed));
    changed = public;
    changed.nullifier[0] ^= 1;
    assert_ne!(claim, SourceSpendPublicClaim::from_inputs(changed));
}

#[test]
fn segmented_source_core_binds_the_real_owner_to_both_segment_zero_links() {
    let (witness, full_public) = fixture();
    let public = core_public(
        witness,
        full_public.transfer_statement_digest,
        [0xBC; SHA384_DIGEST_BYTES],
    );
    assert_eq!(validate_source_spend_core_witness(witness, public), Ok(()));
    assert_ne!(
        public.note_segment_input_link_commitment,
        public.recipient_segment_input_link_commitment
    );

    let mut detached_secret = witness;
    detached_secret.owner_authorization_secret[0] ^= 1;
    assert_eq!(
        validate_source_spend_core_witness(detached_secret, public),
        Err(SourceSpendCoreWitnessError::OwnerAuthorizationCommitmentMismatch)
    );

    let mut altered_note_link = public;
    altered_note_link.note_segment_input_link_commitment[0] ^= 1;
    assert_eq!(
        validate_source_spend_core_witness(witness, altered_note_link),
        Err(SourceSpendCoreWitnessError::NoteSegmentInputLinkMismatch)
    );

    let mut altered_recipient_link = public;
    altered_recipient_link.recipient_segment_input_link_commitment[0] ^= 1;
    assert_eq!(
        validate_source_spend_core_witness(witness, altered_recipient_link),
        Err(SourceSpendCoreWitnessError::RecipientSegmentInputLinkMismatch)
    );
}

#[test]
fn source_core_bound_recipient_fields_reconstruct_the_exact_registry_leaf() {
    let (witness, _) = fixture();
    let bound_record = RecipientMembershipWitness {
        record_index: witness.recipient_membership.record_index,
        owner_spend_lock: witness.owner_spend_lock,
        ml_kem768_public_key: witness.ml_kem768_public_key,
        owner_authorization_commitment: witness.owner_authorization_commitment,
        siblings: witness.recipient_membership.siblings,
    };

    assert_eq!(
        recipient_record_digest_reference(&bound_record),
        witness.recipient_record_digest,
        "the source-bound record must keep the exact digest used by the note opening"
    );
    assert_eq!(
        recipient_record_leaf_reference(&bound_record),
        recipient_record_leaf_reference(&witness.recipient_membership),
        "aliasing the already-bound fields must preserve the recipient-log leaf"
    );
}

#[test]
#[ignore = "qualification-only: constructs the SHA-384 source-core circuit three times"]
fn source_core_circuit_rejects_foreign_spend_secret_for_the_same_note_and_nullifier() {
    let (witness, full_public) = fixture();
    let public = core_public(
        witness,
        full_public.transfer_statement_digest,
        [0xBC; SHA384_DIGEST_BYTES],
    );
    let mut foreign = witness;
    foreign.owner_authorization_secret = [0xa9; OWNER_AUTHORIZATION_SECRET_BYTES];
    assert_ne!(
        foreign.owner_authorization_secret,
        witness.owner_authorization_secret
    );

    // Change only the private spend secret: both membership witnesses,
    // the original commitment and the verifier-selected nullifier stay fixed.
    assert_eq!(
        note_membership_root_reference(foreign.membership),
        note_membership_root_reference(witness.membership)
    );
    assert_eq!(
        recipient_record_membership_root_reference(&foreign.recipient_membership),
        recipient_record_membership_root_reference(&witness.recipient_membership)
    );
    assert_eq!(
        foreign.membership.leaf.note_commitment,
        witness.membership.leaf.note_commitment
    );

    // Exercise the actual circuit constraints directly.
    let valid = |source, expected_public| {
        let mut context = Context::<QM31>::new(N_RESERVED);
        let claim = source_spend_core_claim(&mut context, source, expected_public);
        context.set_outputs(&claim);
        context.finalize(false).is_circuit_valid()
    };
    assert!(
        valid(witness, public),
        "the legitimate source must satisfy the circuit"
    );
    assert!(
        !valid(foreign, public),
        "a foreign spend secret must not satisfy the same public claim"
    );

    // An attacker may choose a new nullifier rather than reuse the
    // legitimate one.  That must still fail the owner-commitment check.
    let mut foreign_public = public;
    foreign_public.nullifier = source_nullifier_reference(foreign);
    assert_ne!(foreign_public.nullifier, public.nullifier);
    assert!(
        !valid(foreign, foreign_public),
        "a foreign secret must not spend the note under a new nullifier"
    );
}

#[test]
fn source_core_and_both_fixed_membership_chains_share_exact_edge_zero_links() {
    let (witness, full_public) = fixture();
    let shared_opaque_k = [0xBC; SHA384_DIGEST_BYTES];
    let core_public = core_public(
        witness,
        full_public.transfer_statement_digest,
        shared_opaque_k,
    );
    assert_eq!(
        validate_source_spend_core_witness(witness, core_public),
        Ok(())
    );

    let mut note_blinds = std::array::from_fn(|edge| {
        [0x21_u8.wrapping_add(u8::try_from(edge).unwrap()); SEGMENT_LINK_BLINDING_BYTES]
    });
    note_blinds[0] = witness.note_segment_input_link_blinding;
    let note_chain = build_merkle_segment_chain(
        MerkleSegmentChainWitness {
            leaf_index: witness.membership.leaf.leaf_index,
            input_node: note_leaf_hash_reference(witness.membership.leaf),
            siblings: witness.membership.siblings,
            edge_link_blindings: note_blinds,
        },
        MerkleSegmentChainBinding {
            tree: MerkleSegmentTree::Note,
            transfer_statement_digest: core_public.transfer_statement_digest,
            shared_opaque_k,
        },
    );
    assert_eq!(
        note_chain.public_inputs[0].input_link_commitment,
        core_public.note_segment_input_link_commitment
    );
    assert_eq!(
        validate_merkle_segment_chain(note_chain, full_public.note_tree_root),
        Ok(())
    );
    let note_last = note_chain.witnesses.len() - 1;
    assert_eq!(
        validate_merkle_segment_terminal_anchor(
            MerkleSegmentTerminalAnchorWitness {
                leaf_index: note_chain.witnesses[note_last].leaf_index,
                final_link_blinding: note_chain.witnesses[note_last].output_link_blinding,
            },
            MerkleSegmentTerminalAnchorPublicInputs {
                tree: MerkleSegmentTree::Note,
                transfer_statement_digest: core_public.transfer_statement_digest,
                shared_opaque_k,
                root: full_public.note_tree_root,
                final_link_commitment: note_chain.public_inputs[note_last].output_link_commitment,
            },
        ),
        Ok(())
    );

    let mut recipient_blinds = std::array::from_fn(|edge| {
        [0x72_u8.wrapping_add(u8::try_from(edge).unwrap()); SEGMENT_LINK_BLINDING_BYTES]
    });
    recipient_blinds[0] = witness.recipient_segment_input_link_blinding;
    let recipient_chain = build_merkle_segment_chain(
        MerkleSegmentChainWitness {
            leaf_index: witness.recipient_membership.record_index,
            input_node: recipient_record_leaf_reference(&witness.recipient_membership),
            siblings: witness.recipient_membership.siblings,
            edge_link_blindings: recipient_blinds,
        },
        MerkleSegmentChainBinding {
            tree: MerkleSegmentTree::RecipientRecordLog,
            transfer_statement_digest: core_public.transfer_statement_digest,
            shared_opaque_k,
        },
    );
    assert_eq!(
        recipient_chain.public_inputs[0].input_link_commitment,
        core_public.recipient_segment_input_link_commitment
    );
    assert_eq!(
        validate_merkle_segment_chain(recipient_chain, full_public.recipient_record_log_root),
        Ok(())
    );
    let recipient_last = recipient_chain.witnesses.len() - 1;
    assert_eq!(
        validate_merkle_segment_terminal_anchor(
            MerkleSegmentTerminalAnchorWitness {
                leaf_index: recipient_chain.witnesses[recipient_last].leaf_index,
                final_link_blinding: recipient_chain.witnesses[recipient_last].output_link_blinding,
            },
            MerkleSegmentTerminalAnchorPublicInputs {
                tree: MerkleSegmentTree::RecipientRecordLog,
                transfer_statement_digest: core_public.transfer_statement_digest,
                shared_opaque_k,
                root: full_public.recipient_record_log_root,
                final_link_commitment: recipient_chain.public_inputs[recipient_last]
                    .output_link_commitment,
            },
        ),
        Ok(())
    );
}

#[test]
fn segmented_source_core_claim_commits_statement_nullifier_bundle_and_both_links() {
    let (witness, full_public) = fixture();
    let public = core_public(
        witness,
        full_public.transfer_statement_digest,
        [0xBC; SHA384_DIGEST_BYTES],
    );
    let _assignment_builder = build_blinded_source_spend_core_assignment;
    let claim = SourceSpendCorePublicClaim::from_inputs(public);
    let mut changed = public;
    changed.transfer_statement_digest[0] ^= 1;
    assert_ne!(claim, SourceSpendCorePublicClaim::from_inputs(changed));
    changed = public;
    changed.shared_opaque_k[0] ^= 1;
    assert_ne!(claim, SourceSpendCorePublicClaim::from_inputs(changed));
    changed = public;
    changed.nullifier[0] ^= 1;
    assert_ne!(claim, SourceSpendCorePublicClaim::from_inputs(changed));
    changed = public;
    changed.note_segment_input_link_commitment[0] ^= 1;
    assert_ne!(claim, SourceSpendCorePublicClaim::from_inputs(changed));
    changed = public;
    changed.recipient_segment_input_link_commitment[0] ^= 1;
    assert_ne!(claim, SourceSpendCorePublicClaim::from_inputs(changed));
}

#[test]
#[ignore = "qualification-only: builds the full 137-SHA generic source leaf topology"]
fn source_leaf_generic_zk_topology_is_explicitly_bounded() {
    let (_, public) = fixture();
    let _topology = build_blinded_source_spend_topology(public);
}

#[test]
#[ignore = "qualification-only: measures the bounded generic source-opening core before segmented membership"]
fn segmented_source_core_generic_zk_topology_is_explicitly_bounded() {
    let (witness, full_public) = fixture();
    let public = core_public(
        witness,
        full_public.transfer_statement_digest,
        [0xBC; SHA384_DIGEST_BYTES],
    );
    let _topology = build_blinded_source_spend_core_topology(public);
}
