use super::*;

pub(super) fn core_encrypted_fixture_with_recipients(
    sources: [SourceSpendWitness; 2],
    anchor: crate::relation::anchor::AnchorWitness,
    chain_id: [u8; SHA384_DIGEST_BYTES],
    expected_private_state_root: [u8; SHA384_DIGEST_BYTES],
    recipients: [RecipientMembershipWitness; 2],
) -> (
    SegmentedFullRelationWitness,
    FullRelationDirectPublicBoundary,
) {
    core_encrypted_fixture_with_recipients_and_encapsulation_seeds(
        sources,
        anchor,
        chain_id,
        expected_private_state_root,
        recipients,
        ENCAPSULATION_SEEDS,
    )
}

pub(super) fn core_encrypted_fixture_with_recipients_and_encapsulation_seeds(
    sources: [SourceSpendWitness; 2],
    mut anchor: crate::relation::anchor::AnchorWitness,
    chain_id: [u8; SHA384_DIGEST_BYTES],
    expected_private_state_root: [u8; SHA384_DIGEST_BYTES],
    recipients: [RecipientMembershipWitness; 2],
    encapsulation_seeds: [[u8; ML_KEM768_ENCAPSULATION_SEED_BYTES]; 2],
) -> (
    SegmentedFullRelationWitness,
    FullRelationDirectPublicBoundary,
) {
    let (mut witness, _) = fixture();

    // The immutable records supply public keys and owner commitments;
    // capsule construction does not choose the receiver's spending secret.
    anchor.source_recipients = sources.map(|source| source.recipient_membership);
    anchor.output_recipients = recipients;
    witness.relation.sources = sources.map(|source| FullRelationSourceWitness {
        membership: source.membership,
        creation_chain_id: source.creation_chain_id,
        creation_suite_binding_digest: source.creation_suite_binding_digest,
        note_id: source.note_id,
        value_atoms: source.value_atoms,
        recipient_record_digest: source.recipient_record_digest,
        owner_authorization_commitment: source.owner_authorization_commitment,
        note_blinding: source.note_blinding,
        owner_authorization_secret: source.owner_authorization_secret,
        owner_spend_lock: source.owner_spend_lock,
        ml_kem768_public_key: source.ml_kem768_public_key,
        creation_admission_anchor_height: source.creation_admission_anchor_height,
        creation_admission_anchor_digest: source.creation_admission_anchor_digest,
    });
    witness.note_input_link_blindings =
        sources.map(|source| source.note_segment_input_link_blinding);
    witness.recipient_input_link_blindings =
        sources.map(|source| source.recipient_segment_input_link_blinding);
    witness.relation.anchor = anchor;
    witness.relation.statement.chain_id = chain_id;
    witness
        .relation
        .statement
        .historic_anchor
        .private_state_root = expected_private_state_root;

    let note_root = note_membership_root_reference(sources[0].membership);
    assert_eq!(
        note_root,
        note_membership_root_reference(sources[1].membership)
    );
    let registry_root = recipient_record_membership_root_reference(&anchor.source_recipients[0]);
    for record in anchor
        .source_recipients
        .iter()
        .chain(&anchor.output_recipients)
    {
        assert_eq!(
            recipient_record_membership_root_reference(record),
            registry_root
        );
    }
    assert_eq!(
        state_extension_root_reference(note_root, registry_root, &anchor),
        expected_private_state_root,
        "the core paths must remain bound to the same TSP-2 test root"
    );

    // Keep the fixture amounts and fee within one 16-bit limb.
    // Preserve their value balance and get the floor
    // from the existing test schedule.
    assert!(
        sources
            .iter()
            .all(|source| source.value_atoms[1..].iter().all(|v| *v == 0))
    );
    assert!(witness.relation.fee[1..].iter().all(|v| *v == 0));
    let fee = witness.relation.fee[0];
    let amounts = [
        sources[0].value_atoms[0]
            .checked_sub(fee)
            .expect("test input covers fee"),
        sources[1].value_atoms[0],
    ];
    let minimum = witness
        .relation
        .resource_schedule
        .minimum_note_value_atoms();
    assert!(minimum[1..].iter().all(|v| *v == 0));
    for (index, amount) in amounts.into_iter().enumerate() {
        let output = &mut witness.relation.outputs[index];
        let recipient = anchor.output_recipients[index];
        output.value_atoms = [0; LIMBS];
        output.value_atoms[0] = amount;
        output.floor_remainder = [0; LIMBS];
        output.floor_remainder[0] = amount
            .checked_sub(minimum[0])
            .expect("test output meets floor");
        output.floor_borrow_bits = [0; LIMBS];
        output.recipient_record_digest = recipient_record_digest_reference(&recipient);
        output.owner_authorization_commitment = recipient.owner_authorization_commitment;
    }
    witness.relation.carry_codes = [crate::balance::BALANCE_CARRY_ZERO; LIMBS];

    // The chain and recovered nullifiers determine the new intent and
    // hence both output note IDs. Reuse the existing reference functions.
    let nullifiers = public_inputs_reference(witness.relation).ordered_nullifiers;
    assert!(nullifiers[0] < nullifiers[1]);
    let intent = transfer_intent_reference(
        witness.relation.statement,
        value_bytes(witness.relation.fee),
        nullifiers,
    );
    for (index, output) in witness.relation.outputs.iter_mut().enumerate() {
        output.note_id = output_note_id_reference(intent, index as u8);
    }

    encrypt_output_capsules_with_seeds(&mut witness, encapsulation_seeds);
    let boundary = boundary_from_relation(witness.relation);
    (witness, boundary)
}

/// Simulates the receiver using only its own deterministic test key.
fn recover_output(
    witness: &SegmentedFullRelationWitness,
    index: usize,
    key_index: usize,
) -> Option<Vec<u8>> {
    let relation = &witness.relation;
    let output = relation.outputs[index];
    let capsule = &output.capsule_bytes;
    let kem_bytes: [u8; TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES] = capsule
        [TSP2_CAPSULE_KEM_CIPHERTEXT_OFFSET..TSP2_CAPSULE_NONCE_OFFSET]
        .try_into()
        .unwrap();
    let nonce: [u8; TSP2_CAPSULE_NONCE_BYTES] = capsule
        [TSP2_CAPSULE_NONCE_OFFSET..TSP2_CAPSULE_SEALED_OPENING_OFFSET]
        .try_into()
        .unwrap();
    let creation_suite: [u8; SHA384_DIGEST_BYTES] = capsule
        [TSP2_CAPSULE_CREATION_SUITE_OFFSET..TSP2_CAPSULE_KEM_CIPHERTEXT_OFFSET]
        .try_into()
        .unwrap();
    let (private_key, _) = mlkem768::generate_key_pair(KEY_SEEDS[key_index]).into_parts();
    let kem_ciphertext = mlkem768::MlKem768Ciphertext::from(kem_bytes);
    let secret = mlkem768::decapsulate(&private_key, &kem_ciphertext);
    let commitment = output_note_commitment_reference(
        relation.statement.chain_id,
        relation.statement.suite_binding_digest,
        output,
    );
    let capsule_context = capsule_context_reference(
        &relation.statement.chain_id,
        &creation_suite,
        &commitment,
        &kem_bytes,
        &nonce,
    );
    let aad = capsule_aad_reference(&capsule_context);
    let key = capsule_aead_key_reference(&secret, &capsule_context);
    XChaCha20Poly1305::new((&key).into())
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &capsule[TSP2_CAPSULE_SEALED_OPENING_OFFSET..],
                aad: &aad,
            },
        )
        .ok()
}

#[test]
fn encrypted_fixture_decrypts_only_with_its_recipient_key() {
    let (witness, boundary) = encrypted_fixture();
    assert_eq!(
        boundary.statement_digest(),
        &public_inputs_reference(witness.relation).statement_digest
    );
    for index in 0..2 {
        assert_eq!(
            recover_output(&witness, index, index).as_deref(),
            Some(&output_opening(&witness.relation, index)[..])
        );
        assert!(recover_output(&witness, index, 1 - index).is_none());
    }
}

#[test]
fn encrypted_fixture_owner_commitments_match_their_recipient_secrets() {
    let (witness, _) = encrypted_fixture();
    for index in 0..2 {
        let record = witness.relation.anchor.output_recipients[index];
        assert_eq!(record.owner_spend_lock[0], 1);
        assert!(record.owner_spend_lock[1..].iter().any(|byte| *byte != 0));
        let expected = recipient_owner_commitment(&record, &RECIPIENT_SPEND_SECRETS[index]);
        assert_eq!(record.owner_authorization_commitment, expected);
        assert_eq!(
            witness.relation.outputs[index].owner_authorization_commitment,
            expected
        );
        assert_ne!(
            recipient_owner_commitment(&record, &RECIPIENT_SPEND_SECRETS[1 - index]),
            expected
        );
        let mut wrong_key = record;
        wrong_key.ml_kem768_public_key[0] ^= 1;
        assert_ne!(
            recipient_owner_commitment(&wrong_key, &RECIPIENT_SPEND_SECRETS[index]),
            expected
        );
    }
}

#[test]
fn encrypted_fixture_rejects_kem_and_aead_modifications_on_recovery() {
    let (witness, _) = encrypted_fixture();
    let mut changed_kem = witness;
    changed_kem.relation.outputs[0].capsule_bytes[TSP2_CAPSULE_KEM_CIPHERTEXT_OFFSET + 27] ^= 1;
    assert!(recover_output(&changed_kem, 0, 0).is_none());
    let mut changed_tag = witness;
    changed_tag.relation.outputs[0].capsule_bytes[TSP2_CAPSULE_BYTES - 1] ^= 1;
    assert!(recover_output(&changed_tag, 0, 0).is_none());
    let mut changed_nonce = witness;
    changed_nonce.relation.outputs[0].capsule_bytes[TSP2_CAPSULE_NONCE_OFFSET] ^= 1;
    assert!(recover_output(&changed_nonce, 0, 0).is_none());
    let mut changed_value = witness;
    changed_value.relation.outputs[0].value_atoms[0] ^= 1;
    assert!(recover_output(&changed_value, 0, 0).is_none());
}

#[test]
fn core_recovered_sources_and_outputs_share_the_exported_anchor() {
    let (sources, _, chain_id, expected_private_state_root) =
        core_recovery_vector_sources_and_anchor();
    let (witness, boundary) = core_encrypted_fixture();
    assert_eq!(witness.relation.statement.chain_id, chain_id);
    assert_eq!(
        witness
            .relation
            .statement
            .historic_anchor
            .private_state_root,
        expected_private_state_root
    );
    assert_eq!(
        boundary.statement_digest(),
        &public_inputs_reference(witness.relation).statement_digest
    );
    let input_total = u32::from(sources[0].value_atoms[0]) + u32::from(sources[1].value_atoms[0]);
    let output_total = u32::from(witness.relation.outputs[0].value_atoms[0])
        + u32::from(witness.relation.outputs[1].value_atoms[0])
        + u32::from(witness.relation.fee[0]);
    assert_eq!(input_total, output_total);
    for (index, source) in sources.iter().enumerate() {
        assert_eq!(
            witness.relation.sources[index]
                .membership
                .leaf
                .note_commitment,
            source.membership.leaf.note_commitment
        );
        assert_eq!(
            witness.relation.sources[index].membership.siblings,
            source.membership.siblings
        );
        assert_eq!(
            witness.relation.sources[index].owner_authorization_secret,
            source.owner_authorization_secret
        );
        assert_eq!(
            boundary.nullifier(index),
            Some(&public_inputs_reference(witness.relation).ordered_nullifiers[index])
        );
        assert_eq!(
            recover_output(&witness, index, 0).as_deref(),
            Some(&output_opening(&witness.relation, index)[..])
        );
        assert!(
            recover_output(&witness, index, 1).is_none(),
            "the other test key cannot recover this capsule"
        );
    }
    assert_ne!(
        witness.relation.outputs[0].note_id,
        witness.relation.outputs[1].note_id
    );
    assert_ne!(
        witness.relation.outputs[0].capsule_bytes,
        witness.relation.outputs[1].capsule_bytes
    );
}

#[test]
fn core_two_recipient_fixture_sends_to_receiver_and_returns_change_to_sender() {
    let (sources, _, chain_id, expected_private_state_root, receiver) =
        core_two_recipient_recovery_vector_sources_and_anchor();
    let (witness, boundary) = core_two_recipient_encrypted_fixture();
    let sender = sources[0].recipient_membership;
    assert_eq!(witness.relation.statement.chain_id, chain_id);
    assert_eq!(
        witness
            .relation
            .statement
            .historic_anchor
            .private_state_root,
        expected_private_state_root
    );
    assert_eq!(
        witness.relation.anchor.output_recipients[0].record_index,
        receiver.record_index
    );
    assert_eq!(
        witness.relation.anchor.output_recipients[1].record_index,
        sender.record_index
    );
    assert_ne!(sender.record_index, receiver.record_index);
    assert_ne!(sender.ml_kem768_public_key, receiver.ml_kem768_public_key);
    assert_ne!(
        sender.owner_authorization_commitment,
        receiver.owner_authorization_commitment
    );
    assert_eq!(
        witness.relation.outputs[0].owner_authorization_commitment,
        receiver.owner_authorization_commitment
    );
    assert_eq!(
        witness.relation.outputs[1].owner_authorization_commitment,
        sender.owner_authorization_commitment
    );
    assert_eq!(
        recipient_owner_commitment(&receiver, &RECIPIENT_SPEND_SECRETS[1]),
        receiver.owner_authorization_commitment,
        "only the recipient uses its own test spend secret"
    );
    assert_ne!(
        recipient_owner_commitment(&receiver, &sources[0].owner_authorization_secret),
        receiver.owner_authorization_commitment,
        "the sender's input spend secret must not authorize the recipient record"
    );
    for (index, recipient_key) in [1, 0].into_iter().enumerate() {
        assert_eq!(
            recover_output(&witness, index, recipient_key).as_deref(),
            Some(&output_opening(&witness.relation, index)[..])
        );
        assert!(recover_output(&witness, index, 1 - recipient_key).is_none());
    }
    assert_eq!(
        boundary.statement_digest(),
        &public_inputs_reference(witness.relation).statement_digest
    );
}

#[test]
fn qualification_fixture_has_one_typed_boundary_for_the_segmented_relation() {
    let (witness, boundary) = fixture();
    let public = public_inputs_reference(witness.relation);
    assert_eq!(boundary.statement_digest(), &public.statement_digest);
    assert_eq!(boundary.nullifier(0), Some(&public.ordered_nullifiers[0]));
    assert_eq!(boundary.nullifier(1), Some(&public.ordered_nullifiers[1]));
    assert!(public.ordered_nullifiers[0] < public.ordered_nullifiers[1]);
}

#[test]
fn static_preprocessing_cache_binding_is_stable_and_nonzero() {
    let first = full_relation_static_preprocessing_cache_binding();
    assert_eq!(first, full_relation_static_preprocessing_cache_binding());
    assert_ne!(first, [0; SHA384_DIGEST_BYTES]);
}

#[test]
fn changed_topology_rejects_a_legacy_cache_before_loading_columns() {
    use circuit_common::preprocessed::PersistentPreprocessedCacheError;

    let legacy_binding = historical_v2_full_static_preprocessing_cache_binding();
    let current_binding = full_relation_static_preprocessing_cache_binding();
    assert_ne!(legacy_binding, current_binding);
    assert_ne!(
        StaticPreprocessingDirectory::root().file_name().unwrap(),
        "segmented-v4-2in-2out-v2"
    );
    assert_eq!(
        StaticPreprocessingDirectory::historical_v2_root()
            .file_name()
            .unwrap(),
        "segmented-v4-2in-2out-v2"
    );

    let directory = GateSpillDirectory::create();
    let path = directory.path().join("legacy-static-cache");
    let mut context = Context::<NoValue>::new(N_RESERVED);
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    let preprocessed = PreprocessedCircuit::preprocess_circuit_owned(context.finalize(false));
    let legacy = preprocessed
        .persist_static_preprocessing(&path, &legacy_binding)
        .expect("write the small legacy cache fixture");
    let expected_digest = legacy.metadata().content_digest;
    assert!(
        PersistentPreprocessedCircuit::open_verified(&path, &legacy_binding, &expected_digest,)
            .is_ok()
    );

    // Missing payloads prove the revision check precedes column loading.
    for entry in std::fs::read_dir(&path).unwrap() {
        let entry = entry.unwrap();
        if entry.file_name() != "manifest.bin" {
            std::fs::remove_file(entry.path()).unwrap();
        }
    }
    assert!(matches!(
        PersistentPreprocessedCircuit::open_verified(&path, &current_binding, &expected_digest,),
        Err(PersistentPreprocessedCacheError::BindingMismatch)
    ));
}

#[test]
fn historical_cache_identity_cannot_authorize_the_current_topology() {
    let historical = MeasuredStaticPreprocessingIdentity {
        cache_revision: 2,
        ..LAST_MEASURED_FULL_STATIC_PREPROCESSING_IDENTITY
    };
    assert!(matches!(
        checked_full_static_preprocessing_identity(&historical),
        Err(circuit_common::preprocessed::PersistentPreprocessedCacheError::InvalidFormat(_))
    ));
    if let Ok(current) = current_full_static_preprocessing_identity() {
        assert_ne!(current.content_digest, historical.content_digest);
    }
    let relabeled_old_digest = MeasuredStaticPreprocessingIdentity {
        cache_revision: FULL_RELATION_STATIC_PREPROCESSING_CACHE_REVISION,
        ..historical
    };
    assert!(
        checked_full_static_preprocessing_identity(&relabeled_old_digest).is_err(),
        "changing an artifact revision does not qualify an old measured circuit digest"
    );
}

#[test]
fn cache_integrity_does_not_establish_a_trusted_identity() {
    let directory = GateSpillDirectory::create();
    let path = directory.path().join("candidate-static-cache");
    let mut context = Context::<NoValue>::new(N_RESERVED);
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    let preprocessed = PreprocessedCircuit::preprocess_circuit_owned(context.finalize(false));
    let binding = full_relation_static_preprocessing_cache_binding();
    let produced = preprocessed
        .persist_static_preprocessing(&path, &binding)
        .expect("write the small candidate cache fixture");
    let reopened = PersistentPreprocessedCircuit::open_verified(
        &path,
        &binding,
        &produced.metadata().content_digest,
    )
    .expect("the producer's observed digest verifies candidate integrity");
    assert_eq!(produced.metadata(), reopened.metadata());
    assert_ne!(
        produced.metadata().content_digest,
        LAST_MEASURED_FULL_STATIC_PREPROCESSING_IDENTITY.content_digest
    );
    let unqualified = MeasuredStaticPreprocessingIdentity {
        cache_revision: FULL_RELATION_STATIC_PREPROCESSING_CACHE_REVISION,
        content_digest: produced.metadata().content_digest,
        n_vars: produced.metadata().n_vars,
        columns: produced.metadata().columns.len(),
        trace_log_size: produced.metadata().trace_log_size,
    };
    assert!(checked_full_static_preprocessing_identity(&unqualified).is_err());
}

#[test]
#[ignore = "measurement reference only: verifies historical V2 cache without authorizing the current topology"]
fn historical_v2_cache_remains_readable_as_a_measurement_reference() {
    let cache = reopen_historical_v2_static_preprocessing_reference()
        .expect("historical V2 measurement cache remains independently readable");
    let historical = &LAST_MEASURED_FULL_STATIC_PREPROCESSING_IDENTITY;
    assert_eq!(
        cache.root(),
        StaticPreprocessingDirectory::historical_v2_root()
    );
    assert_eq!(cache.metadata().content_digest, historical.content_digest);
    assert_eq!(cache.metadata().n_vars, historical.n_vars);
    assert_eq!(cache.metadata().columns.len(), historical.columns);
    assert_eq!(cache.metadata().trace_log_size, historical.trace_log_size);
    assert!(checked_full_static_preprocessing_identity(historical).is_err());
}
