use super::*;

#[test]
fn batch_preflight_rejects_zero_owner_secrets_and_note_blindings() {
    let witness = fixture();
    let public = public_inputs_reference(witness);
    for index in 0..2 {
        let mut bad_secret = witness;
        bad_secret.sources[index].owner_authorization_secret =
            [0; OWNER_AUTHORIZATION_SECRET_BYTES];
        assert_eq!(
            full_relation_sha384_batch_witness(bad_secret, public),
            Err(FullRelationHashBatchError::ZeroSourceOwnerSecret {
                source: index as u8,
            })
        );
        let mut bad_source_blind = witness;
        bad_source_blind.sources[index].note_blinding = [0; NOTE_BLINDING_BYTES];
        assert_eq!(
            full_relation_sha384_batch_witness(bad_source_blind, public),
            Err(FullRelationHashBatchError::ZeroSourceNoteBlinding {
                source: index as u8,
            })
        );
        let mut bad_output_blind = witness;
        bad_output_blind.outputs[index].note_blinding = [0; NOTE_BLINDING_BYTES];
        assert_eq!(
            full_relation_sha384_batch_witness(bad_output_blind, public),
            Err(FullRelationHashBatchError::ZeroOutputNoteBlinding {
                output: index as u8,
            })
        );
    }
}

#[test]
fn batch_preflight_rejects_each_zero_source_value_even_when_balance_is_preserved() {
    let witness = fixture();
    let public = public_inputs_reference(witness);
    let total = witness.sources[0].value_atoms[0] + witness.sources[1].value_atoms[0];
    for source in 0..2 {
        let mut zero_source = witness;
        zero_source.sources[source].value_atoms = [0; LIMBS];
        zero_source.sources[1 - source].value_atoms = limbs(total);
        assert_eq!(
            full_relation_sha384_batch_witness(zero_source, public),
            Err(FullRelationHashBatchError::ZeroSourceNoteValue {
                source: source as u8,
            })
        );
    }
}

#[test]
fn batch_preflight_rejects_a_sorted_zero_public_nullifier() {
    let witness = fixture();
    let mut public = public_inputs_reference(witness);
    public.ordered_nullifiers[0] = [0; SHA384_DIGEST_BYTES];
    assert!(public.ordered_nullifiers[0] < public.ordered_nullifiers[1]);
    assert_eq!(
        full_relation_sha384_batch_witness(witness, public),
        Err(FullRelationHashBatchError::ZeroPublicNullifier)
    );
}

#[test]
fn direct_air_binds_packed_recipient_log_state_at_node_offsets() {
    let witness = fixture();
    let public_inputs = public_inputs_reference(witness);
    let input = FullRelationDirectAirInput::from_relation(witness, public_inputs)
        .expect("the coherent TSP-2 fixture builds one canonical input");
    let log = Sha384BatchCallKind::AnchorRecipientRecordLogState;
    let ordinal = input
        .sha384_batch
        .plan()
        .calls()
        .iter()
        .position(|call| call.kind == log)
        .expect("the fixed plan contains the recipient log state");
    assert_eq!(
        input.sha384_batch.plan().calls()[ordinal].part_lengths,
        [RECIPIENT_LOG_STATE_BYTES],
    );

    let source_root = Sha384BatchCallKind::SourceRecipientBranch {
        source: 0,
        height: TREE_DEPTH as u8,
    };
    let registry = Sha384BatchCallKind::AnchorRecipientRegistryBundle;
    for (offset, expected) in [
        (
            0,
            FullRelationDirectAirInputError::FixedHashConstantMismatch {
                selector: log.selector(),
            },
        ),
        (
            2,
            FullRelationDirectAirInputError::FixedHashConstantMismatch {
                selector: log.selector(),
            },
        ),
        (
            RECIPIENT_LOG_ROOT_OFFSET,
            FullRelationDirectAirInputError::BatchCopyConstraintMismatch {
                producer_selector: source_root.selector(),
                consumer_selector: log.selector(),
            },
        ),
        (
            RECIPIENT_LOG_CURSOR_OFFSET,
            FullRelationDirectAirInputError::NonHashCopyConstraintMismatch {
                consumer_selector: log.selector(),
            },
        ),
        (
            RECIPIENT_LOG_CURSOR_OFFSET + 16,
            FullRelationDirectAirInputError::BatchCopyConstraintMismatch {
                producer_selector: log.selector(),
                consumer_selector: registry.selector(),
            },
        ),
    ] {
        let mut parts = input
            .sha384_batch
            .calls()
            .iter()
            .map(|call| call.parts.clone())
            .collect::<Vec<_>>();
        parts[ordinal][0][offset] ^= 1;
        let changed = Sha384BatchWitness::from_parts(input.sha384_batch.plan().clone(), parts)
            .expect("the changed canonical-width log-state call still hashes");
        assert_eq!(
            validate_direct_air_copy_constraints(&input.non_hash, input.public_inputs, &changed),
            Err(expected),
            "detached recipient log state at byte offset {offset}",
        );
    }
}

#[test]
fn fixed_sha384_batch_rejects_detached_source_and_public_bindings() {
    let witness = fixture();
    let public_inputs = public_inputs_reference(witness);

    let mut changed_opening = witness;
    changed_opening.sources[0].note_id[0] ^= 1;
    assert_eq!(
        full_relation_sha384_batch_witness(changed_opening, public_inputs),
        Err(FullRelationHashBatchError::SourceOpeningMismatch { source: 0 })
    );

    let mut foreign_source_chain = witness;
    foreign_source_chain.sources[0].creation_chain_id[0] ^= 1;
    assert_eq!(
        full_relation_sha384_batch_witness(foreign_source_chain, public_inputs),
        Err(FullRelationHashBatchError::SourceCreationChainMismatch { source: 0 })
    );

    let mut zero_intent_nonce = witness;
    zero_intent_nonce.statement.intent_nonce = [0; 32];
    assert_eq!(
        full_relation_sha384_batch_witness(zero_intent_nonce, public_inputs),
        Err(FullRelationHashBatchError::ZeroIntentNonce)
    );

    let mut changed_slots = public_inputs;
    changed_slots.ordered_nullifiers[0][0] ^= 1;
    assert_eq!(
        full_relation_sha384_batch_witness(witness, changed_slots),
        Err(FullRelationHashBatchError::PublicNullifierMismatch { source: 0 })
    );

    // Public nullifier ordering is a consensus-facing anti-double-spend
    // precondition. A repeated source cannot be hidden in the two fixed
    // source slots, even before a proof backend is asked to verify it.
    let mut repeated_nullifier = public_inputs;
    repeated_nullifier.ordered_nullifiers[1] = repeated_nullifier.ordered_nullifiers[0];
    assert_eq!(
        full_relation_sha384_batch_witness(witness, repeated_nullifier),
        Err(FullRelationHashBatchError::PublicNullifiersNotStrictlyAscending)
    );

    let mut reversed_nullifiers = public_inputs;
    reversed_nullifiers.ordered_nullifiers.swap(0, 1);
    assert_eq!(
        full_relation_sha384_batch_witness(witness, reversed_nullifiers),
        Err(FullRelationHashBatchError::PublicNullifiersNotStrictlyAscending)
    );

    let mut changed_statement = public_inputs;
    changed_statement.statement_digest[0] ^= 1;
    assert_eq!(
        full_relation_sha384_batch_witness(witness, changed_statement),
        Err(FullRelationHashBatchError::PublicStatementMismatch)
    );
}

#[test]
fn fixed_sha384_batch_rejects_invalid_non_hash_relation_witnesses() {
    let witness = fixture();
    let public_inputs = public_inputs_reference(witness);

    let mut duplicate_source_leaf = witness;
    duplicate_source_leaf.sources[1].membership.leaf.leaf_index =
        duplicate_source_leaf.sources[0].membership.leaf.leaf_index;
    assert_eq!(
        validate_non_hash_relation_witness(duplicate_source_leaf),
        Err(FullRelationHashBatchError::DuplicateSourceLeaf)
    );

    let mut unfinalized_recipient = witness;
    unfinalized_recipient.anchor.output_recipients[1].record_index =
        u64::try_from(unfinalized_recipient.anchor.recipient_record_log_cursor)
            .expect("fixture cursor fits u64");
    assert_eq!(
        full_relation_sha384_batch_witness(unfinalized_recipient, public_inputs),
        Err(FullRelationHashBatchError::RecipientRecordOutsideHistoricAnchor { recipient: 3 })
    );

    let mut zero_fee = witness;
    zero_fee.fee = [0; LIMBS];
    assert_eq!(
        full_relation_sha384_batch_witness(zero_fee, public_inputs),
        Err(FullRelationHashBatchError::ZeroPublicFee)
    );

    let mut dust_output = witness;
    dust_output.outputs[0].value_atoms = limbs(999);
    assert_eq!(
        full_relation_sha384_batch_witness(dust_output, public_inputs),
        Err(FullRelationHashBatchError::OutputBelowMinimum { output: 0 })
    );

    let mut invalid_floor_witness = witness;
    invalid_floor_witness.outputs[1].floor_remainder[0] ^= 1;
    assert_eq!(
        full_relation_sha384_batch_witness(invalid_floor_witness, public_inputs),
        Err(FullRelationHashBatchError::OutputFloorWitnessMismatch { output: 1 })
    );

    let mut invalid_carry_code = witness;
    invalid_carry_code.carry_codes[3] = 4;
    assert_eq!(
        full_relation_sha384_batch_witness(invalid_carry_code, public_inputs),
        Err(FullRelationHashBatchError::InvalidBalanceCarryCode { limb: 3 })
    );

    let mut unbalanced = witness;
    unbalanced.carry_codes[0] = crate::balance::BALANCE_CARRY_ZERO + 1;
    assert_eq!(
        full_relation_sha384_batch_witness(unbalanced, public_inputs),
        Err(FullRelationHashBatchError::ValueConservationMismatch { limb: 0 })
    );

    let mut final_carry = witness;
    final_carry.sources[0].value_atoms[7] = u16::MAX;
    final_carry.sources[1].value_atoms[7] = 1;
    final_carry.carry_codes[7] = crate::balance::BALANCE_CARRY_ZERO + 1;
    assert_eq!(
        full_relation_sha384_batch_witness(final_carry, public_inputs),
        Err(FullRelationHashBatchError::ValueConservationFinalCarry)
    );
}

#[test]
fn non_hash_relation_witness_allows_a_canonical_limb_carry_and_floor_borrow() {
    let mut witness = fixture();
    witness.sources[0].value_atoms = [u16::MAX, 2_000, 0, 0, 0, 0, 0, 0];
    witness.sources[1].value_atoms = [2_000, 0, 0, 0, 0, 0, 0, 0];
    witness.outputs[0].value_atoms = [1_000, 0, 0, 0, 0, 0, 0, 0];
    witness.outputs[0].floor_remainder = [0; LIMBS];
    witness.outputs[0].floor_borrow_bits = [0; LIMBS];
    witness.outputs[1].value_atoms = [998, 2_001, 0, 0, 0, 0, 0, 0];
    witness.outputs[1].floor_remainder = [u16::MAX - 1, 2_000, 0, 0, 0, 0, 0, 0];
    witness.outputs[1].floor_borrow_bits = [1, 0, 0, 0, 0, 0, 0, 0];
    witness.fee = limbs(1);
    witness.carry_codes = [3, 2, 2, 2, 2, 2, 2, 2];

    assert_eq!(validate_non_hash_relation_witness(witness), Ok(()));
}

#[test]
fn fixed_sha384_batch_rejects_detached_registry_and_historic_anchor_bindings() {
    let witness = fixture();
    let public_inputs = public_inputs_reference(witness);

    let mut changed_source_owner = witness;
    changed_source_owner.anchor.source_recipients[0].owner_spend_lock[0] ^= 1;
    assert_eq!(
        full_relation_sha384_batch_witness(changed_source_owner, public_inputs),
        Err(FullRelationHashBatchError::SourceRecipientWitnessMismatch { source: 0 })
    );

    let mut changed_output_owner = witness;
    changed_output_owner.anchor.output_recipients[1].owner_authorization_commitment[0] ^= 1;
    assert_eq!(
        full_relation_sha384_batch_witness(changed_output_owner, public_inputs),
        Err(FullRelationHashBatchError::OutputRecipientWitnessMismatch { output: 1 })
    );

    let mut changed_registry_path = witness;
    changed_registry_path.anchor.source_recipients[0].siblings[17][0] ^= 1;
    assert_eq!(
        full_relation_sha384_batch_witness(changed_registry_path, public_inputs),
        Err(FullRelationHashBatchError::RecipientRecordRootMismatch)
    );

    let mut changed_cursor = witness;
    changed_cursor.anchor.note_tree_cursor = 0;
    assert_eq!(
        full_relation_sha384_batch_witness(changed_cursor, public_inputs),
        Err(FullRelationHashBatchError::SourceLeafOutsideHistoricAnchor { source: 0 })
    );

    let mut changed_anchor = witness;
    changed_anchor.statement.historic_anchor.private_state_root[0] ^= 1;
    assert_eq!(
        full_relation_sha384_batch_witness(changed_anchor, public_inputs),
        Err(FullRelationHashBatchError::HistoricRootMismatch)
    );
}

#[test]
fn output_notes_use_fixed_positions_and_bind_openings_capsules_and_floor() {
    let witness = fixture();
    let nullifiers = witness.sources.map(nullifier_reference);
    let intent_id =
        transfer_intent_reference(witness.statement, value_bytes(witness.fee), nullifiers);
    let commitments = witness.outputs.map(|output| {
        output_note_commitment_reference(
            witness.statement.chain_id,
            witness.statement.suite_binding_digest,
            output,
        )
    });
    let capsules: [[u8; SHA384_DIGEST_BYTES]; 2] = std::array::from_fn(|index| {
        output_capsule_digest_reference(
            witness.statement.chain_id,
            witness.statement.suite_binding_digest,
            commitments[index],
            witness.outputs[index],
        )
    });

    for index in 0..2 {
        let output = witness.outputs[index];
        assert_eq!(
            output.note_id,
            output_note_id_reference(intent_id, u8::try_from(index).unwrap())
        );
        assert!(value_at_least_floor_reference(
            output.value_atoms,
            witness.resource_schedule.minimum_note_value_atoms(),
        ));
        assert_eq!(
            output.capsule_bytes[..2],
            TSP2_CAPSULE_VERSION.to_be_bytes()
        );
        assert_eq!(
            output.capsule_bytes[2..4],
            TSP2_CAPSULE_SUITE_ID.to_be_bytes()
        );
        assert_eq!(
            output.capsule_bytes
                [TSP2_CAPSULE_CREATION_SUITE_OFFSET..TSP2_CAPSULE_CREATION_SUITE_END],
            witness.statement.suite_binding_digest
        );
    }
    assert_ne!(commitments[0], commitments[1]);
    assert_ne!(capsules[0], capsules[1]);
}

#[test]
fn output_note_id_reference_matches_the_core_identity_vector() {
    let statement = FullRelationStatementContext {
        chain_id: [0x11; SHA384_DIGEST_BYTES],
        suite_binding_digest: [0x13; SHA384_DIGEST_BYTES],
        protocol_version: 0x1234,
        rules_hash: [0x12; SHA384_DIGEST_BYTES],
        resource_schedule_digest: [0x17; SHA384_DIGEST_BYTES],
        valid_from_height: 100,
        valid_until_height: 107,
        intent_nonce: [0x14; 32],
        historic_anchor: FullRelationHistoricAnchor {
            height: 99,
            cut_id: [0x18; SHA384_DIGEST_BYTES],
            state_root: [0x19; SHA384_DIGEST_BYTES],
            private_state_root: [0x1a; SHA384_DIGEST_BYTES],
        },
    };
    let intent_id = transfer_intent_reference_for_statement_version(
        2,
        statement,
        value_bytes([0x02d2, 0x4996, 0, 0, 0, 0, 0, 0]),
        [[0x15; SHA384_DIGEST_BYTES], [0x16; SHA384_DIGEST_BYTES]],
    );
    assert_eq!(
        hexadecimal(intent_id),
        "52905c16ec7291b2e6a435dc14bdfa7d4c2041950453893b4430ed51acb8e38258bd0f4e7b1ec573a0e8a027a8f77fc3"
    );
    assert_eq!(
        hexadecimal(output_note_id_reference(intent_id, 0)),
        "6b6c729de65ce4e52e08822479bd570eec32e4a2b191e10abe0d96159f9e94c2f268576afcb742f4fb1f10565ccad230"
    );
    assert_eq!(
        hexadecimal(output_note_id_reference(intent_id, 1)),
        "411d6e45e26234e8bb6bc349e7563209044b859251fa08a851aff0be126d73cf15f9364f5f03e4f5ce6ebd9ef729bc52"
    );
}

#[test]
fn canonical_statement_digest_uses_the_exact_v3_field_order() {
    let witness = fixture();
    let public_inputs = public_inputs_reference(witness);
    let nullifiers = public_inputs.ordered_nullifiers;
    assert!(nullifiers[0] < nullifiers[1]);
    let commitments = witness.outputs.map(|output| {
        output_note_commitment_reference(
            witness.statement.chain_id,
            witness.statement.suite_binding_digest,
            output,
        )
    });
    let capsules: [[u8; SHA384_DIGEST_BYTES]; 2] = std::array::from_fn(|index| {
        output_capsule_digest_reference(
            witness.statement.chain_id,
            witness.statement.suite_binding_digest,
            commitments[index],
            witness.outputs[index],
        )
    });
    let bytes = canonical_statement_bytes_reference(
        witness.statement,
        value_bytes(witness.fee),
        nullifiers,
        commitments,
        capsules,
    );

    assert_eq!(bytes.len(), TSP2_PUBLIC_TRANSFER_STATEMENT_BYTES);
    assert_eq!(
        &bytes[0..2],
        &TSP2_PUBLIC_TRANSFER_STATEMENT_VERSION.to_be_bytes()
    );
    assert_eq!(&bytes[4..52], &witness.statement.chain_id);
    assert_eq!(&bytes[52..100], &witness.statement.rules_hash);
    assert_eq!(&bytes[100..148], &witness.statement.suite_binding_digest);
    assert_eq!(
        &bytes[148..196],
        &witness.statement.resource_schedule_digest
    );
    assert_eq!(
        &bytes[260..268],
        &witness.statement.historic_anchor.height.to_be_bytes()
    );
    assert_eq!(&bytes[268..316], &witness.statement.historic_anchor.cut_id);
    assert_eq!(
        &bytes[316..364],
        &witness.statement.historic_anchor.state_root
    );
    assert_eq!(
        &bytes[364..412],
        &witness.statement.historic_anchor.private_state_root
    );
    assert_eq!(&bytes[412..460], &nullifiers[0]);
    assert_eq!(&bytes[460..508], &nullifiers[1]);
    assert_eq!(&bytes[508..556], &commitments[0]);
    assert_eq!(&bytes[556..604], &capsules[0]);
    assert_eq!(&bytes[604..652], &commitments[1]);
    assert_eq!(&bytes[652..700], &capsules[1]);
    assert_eq!(
        domain_hash_reference(TSP2_PUBLIC_TRANSFER_STATEMENT_DOMAIN, &[&bytes]),
        public_inputs.statement_digest
    );
}

#[test]
fn canonical_statement_digest_binds_schedule_and_historic_anchor_fields() {
    let witness = fixture();
    let public_inputs = public_inputs_reference(witness);
    for altered in [
        {
            let mut altered = witness;
            altered.statement.resource_schedule_digest[0] ^= 1;
            altered
        },
        {
            let mut altered = witness;
            altered.statement.historic_anchor.height ^= 1;
            altered
        },
        {
            let mut altered = witness;
            altered.statement.historic_anchor.cut_id[0] ^= 1;
            altered
        },
        {
            let mut altered = witness;
            altered.statement.historic_anchor.state_root[0] ^= 1;
            altered
        },
        {
            let mut altered = witness;
            altered.statement.historic_anchor.private_state_root[0] ^= 1;
            altered
        },
    ] {
        assert_ne!(
            statement_digest_reference(altered),
            public_inputs.statement_digest
        );
    }
}
