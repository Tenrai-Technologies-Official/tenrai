use super::*;

/// Fixed bytes are solely for a reproducible, non-secret test vector.
/// They must never be used as wallet or capsule randomness.
#[derive(Default)]
struct RecoveryVectorRng {
    pub(super) call: usize,
}

impl RngCore for RecoveryVectorRng {
    fn next_u32(&mut self) -> u32 {
        panic!("the recovery vector uses fixed-width randomness only")
    }

    fn next_u64(&mut self) -> u64 {
        panic!("the recovery vector uses fixed-width randomness only")
    }

    fn fill_bytes(&mut self, output: &mut [u8]) {
        // Key generation followed by two independently encapsulated capsules.
        let (length, marker) = [(64, 0x46), (32, 0x49), (24, 0x29), (32, 0x4a), (24, 0x2a)]
            .get(self.call)
            .copied()
            .expect("unexpected recovery-vector randomness request");
        assert_eq!(output.len(), length);
        output.fill(marker);
        self.call += 1;
    }

    fn try_fill_bytes(&mut self, output: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(output);
        Ok(())
    }
}

impl CryptoRng for RecoveryVectorRng {}

/// The checked-in vector `name`, built into the test so it runs wherever the test binary does;
/// `TSP2_WRITE_VECTORS=1` writes `vector` to it instead and hands it back.
fn reproducible_vector(name: &str, vector: &serde_json::Value) -> serde_json::Value {
    if std::env::var_os("TSP2_WRITE_VECTORS").is_some() {
        let path = format!("../../protocol/test-vectors/{name}");
        std::fs::write(&path, serde_json::to_string_pretty(vector).unwrap() + "\n").unwrap();
        return vector.clone();
    }
    let checked_in = match name {
        "tsp2-core-recovery.json" => {
            include_str!("../../../../../../protocol/test-vectors/tsp2-core-recovery.json")
        }
        "tsp2-core-two-recipient-recovery.json" => {
            include_str!(
                "../../../../../../protocol/test-vectors/tsp2-core-two-recipient-recovery.json"
            )
        }
        other => panic!("there is no checked-in vector {other}"),
    };
    serde_json::from_str(checked_in).expect("the checked-in vector is valid JSON")
}

fn recovery_vector_json(fixture: &SourceFixture) -> serde_json::Value {
    let note_log = fixture.predecessor.private_note_log_state();
    let note_state = note_log.note_tree();
    let record_state = fixture.recipient_registry_state.record_log_state();
    let extension = fixture.predecessor.extension();
    note_log.validate().unwrap();
    fixture.recipient_registry_state.validate().unwrap();
    assert_eq!(&fixture.history.state(), note_state);
    assert_eq!(
        extension.private_note_log_state_root(),
        note_log.state_commitment()
    );
    assert_eq!(
        extension.recipient_registry_bundle_root(),
        fixture.recipient_registry_state.root()
    );

    let (record_index, record_siblings) = fixture.recipient_memberships[0].fixture_path();
    fixture.recipient_memberships[0]
        .verify_against_state(record_state)
        .unwrap();
    let mut sources = Vec::new();
    for source in &fixture.sources {
        let witness = fixture
            .history
            .membership_witness(source.leaf_index)
            .unwrap();
        witness.verify_against_state(note_state).unwrap();
        let (leaf_index, note_siblings) = witness.fixture_path();
        assert_eq!(leaf_index, source.leaf_index);
        let entry = source.entry.entry();
        let lineage = entry.creation_lineage();
        let lineage_bytes = lineage.canonical_bytes();
        sources.push(serde_json::json!({
            "leaf_index": leaf_index,
            "note_commitment": hex::encode(entry.note_commitment().as_bytes()),
            "capsule_digest": hex::encode(entry.capsule_digest().as_bytes()),
            "creation_lineage_commitment": hex::encode(lineage.commitment().as_bytes()),
            "creation_admission_anchor_height": lineage.admission_anchor_height(),
            "creation_admission_anchor_digest": hex::encode(&lineage_bytes[10..58]),
            "note_siblings": note_siblings.iter().map(|hash| hex::encode(hash.as_bytes())).collect::<Vec<_>>(),
            "capsule": hex::encode(source.capsule.canonical_bytes()),
            "expected_nullifier": hex::encode(source.nullifier.as_hash384().as_bytes()),
        }));
    }

    serde_json::json!({
        "format": "tenrai-tsp2-core-recovery-test-vector-1",
        "warning": "synthetic test secrets; no network finality or ZK proof",
        "chain_id": hex::encode(fixture.predecessor.chain_id().as_bytes()),
        "expected_private_state_root": hex::encode(extension.root().as_bytes()),
        "test_key_generation_seed": hex::encode([0x46_u8; 64]),
        "test_owner_authorization_secret": hex::encode(fixture.owner_secret_bytes),
        "recipient_membership": {
            "record_index": record_index,
            "owner_spend_lock": hex::encode(fixture.recipient_owner.as_bytes()),
            "ml_kem768_public_key": hex::encode(fixture.recipient_record.ml_kem_public_key()),
            "owner_authorization_commitment": hex::encode(fixture.recipient_record.owner_auth_commitment().as_hash384().as_bytes()),
            "siblings": record_siblings.iter().map(|hash| hex::encode(hash.as_bytes())).collect::<Vec<_>>(),
        },
        "anchor": {
            "note_tree_cursor": note_state.next_leaf_index().to_string(),
            "note_tree_frontier": note_state.frontier().iter().map(|hash| hex::encode(hash.as_bytes())).collect::<Vec<_>>(),
            "recovery_log_state_commitment": hex::encode(note_log.recovery_log().state_commitment().as_bytes()),
            "recipient_registry_index_root": hex::encode(fixture.recipient_registry_state.index_root().as_bytes()),
            "recipient_record_log_cursor": record_state.next_record_index().to_string(),
            "recipient_record_log_frontier": record_state.frontier().iter().map(|hash| hex::encode(hash.as_bytes())).collect::<Vec<_>>(),
            "permanent_nullifier_root": hex::encode(extension.permanent_nullifier_root().as_bytes()),
            "inbox_root": hex::encode(extension.inbox_root().as_bytes()),
            "compute_root": hex::encode(extension.compute_root().as_bytes()),
        },
        "sources": sources,
    })
}

#[test]
fn tsp2_export_canonical_recovery_vector() {
    let mut rng = RecoveryVectorRng::default();
    let fixture = source_fixture_with_rng(&mut rng);
    assert_eq!(rng.call, 5);
    let vector = recovery_vector_json(&fixture);
    let expected = reproducible_vector("tsp2-core-recovery.json", &vector);
    assert_eq!(
        vector, expected,
        "the core recovery vector must stay reproducible"
    );
}

/// Exports a separate synthetic vector with two independent recipient
/// records. The low-level registry fixture assumes registration
/// authorization; its memberships do not establish network finality or
/// prove the encryption relation. All key material here is public test data.
#[test]
fn tsp2_export_two_recipient_recovery_vector() {
    // The sender consumes only B's published record.
    let expected: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../../protocol/test-vectors/tsp2-core-two-recipient-recovery.json"
    ))
    .expect("the checked-in two-recipient recovery vector is valid JSON");
    let public_receiver = &expected["receiver_membership"];
    let receiver_owner = owner(0x82);
    assert_eq!(
        public_receiver["owner_spend_lock"].as_str().unwrap(),
        hex::encode(receiver_owner.as_bytes())
    );
    let receiver_public_key: [u8; ML_KEM768_PUBLIC_KEY_BYTES] =
        hex::decode(public_receiver["ml_kem768_public_key"].as_str().unwrap())
            .unwrap()
            .try_into()
            .expect("the public receiver key has its fixed width");
    let commitment: [u8; 48] = hex::decode(
        public_receiver["owner_authorization_commitment"]
            .as_str()
            .unwrap(),
    )
    .unwrap()
    .try_into()
    .expect("the public receiver commitment has its fixed width");
    let receiver_record = Tsp2RecipientRecord::new(
        receiver_public_key,
        Tsp2OwnerAuthorizationCommitment::from_hash384(Hash384(commitment)).unwrap(),
    )
    .unwrap();

    let mut source_rng = RecoveryVectorRng::default();
    let (fixture, receiver_membership) = source_fixture_with_optional_recipient(
        &mut source_rng,
        Some((receiver_owner, receiver_record.clone())),
    );
    assert_eq!(source_rng.call, 5);
    let receiver_membership = receiver_membership.unwrap();
    let record_state = fixture.recipient_registry_state.record_log_state();
    assert_eq!(record_state.next_record_index(), 2);
    assert_ne!(receiver_owner, fixture.recipient_owner);
    assert_ne!(
        receiver_record.ml_kem_public_key(),
        fixture.recipient_record.ml_kem_public_key()
    );
    assert_eq!(receiver_membership.owner(), receiver_owner);
    assert_eq!(receiver_membership.record(), &receiver_record);
    receiver_membership
        .verify_against_state(record_state)
        .unwrap();
    let (receiver_index, receiver_siblings) = receiver_membership.fixture_path();
    assert_eq!(receiver_index, 1);
    let wrong_secret = Tsp2OwnerAuthorizationSecret::from_bytes([0x72; 32]).unwrap();
    assert_ne!(
        wrong_secret
            .commitment(receiver_owner, receiver_record.ml_kem_public_key())
            .unwrap(),
        receiver_record.owner_auth_commitment()
    );

    // Keep the original fixture and checked-in vector.
    // `recovery_vector_json` verifies membership and recovery
    // against the two-record anchor before exporting its paths.
    let mut vector = recovery_vector_json(&fixture);
    vector["format"] = serde_json::json!("tenrai-tsp2-core-two-recipient-recovery-test-vector-1");
    vector["warning"] = serde_json::json!(
        "synthetic test secrets and assumed registrations; no network finality or ZK proof"
    );
    vector["receiver_membership"] = serde_json::json!({
        "record_index": receiver_index,
        "owner_spend_lock": hex::encode(receiver_owner.as_bytes()),
        "ml_kem768_public_key": hex::encode(receiver_record.ml_kem_public_key()),
        "owner_authorization_commitment": hex::encode(receiver_record.owner_auth_commitment().as_hash384().as_bytes()),
        "siblings": receiver_siblings.iter().map(|hash| hex::encode(hash.as_bytes())).collect::<Vec<_>>(),
    });
    let expected = reproducible_vector("tsp2-core-two-recipient-recovery.json", &vector);
    assert_eq!(
        vector, expected,
        "the core two-recipient recovery vector must stay reproducible"
    );
}

#[test]
fn output_contexts_bind_statement_order_and_canonical_note_ids() {
    let context = context();
    let transfer_statement = statement(context, [output(0x51, 0x52), output(0x53, 0x54)], 0x50);
    let relation = relation_context(transfer_statement, suite_binding(), context).unwrap();

    let outputs = relation.outputs();
    assert_eq!(outputs[0].output_index(), 0);
    assert_eq!(outputs[1].output_index(), 1);
    assert_eq!(
        outputs[0].note_id(),
        tsp2_note_id(transfer_statement.intent_id().unwrap(), 0)
            .unwrap()
            .as_hash384()
    );
    assert_eq!(
        outputs[1].note_id(),
        tsp2_note_id(transfer_statement.intent_id().unwrap(), 1)
            .unwrap()
            .as_hash384()
    );
    assert_eq!(outputs[0].note_commitment(), hash(0x51));
    assert_eq!(outputs[1].capsule_digest(), hash(0x54));

    let reordered = statement(context, [output(0x53, 0x54), output(0x51, 0x52)], 0x50);
    let reordered_relation = relation_context(reordered, suite_binding(), context).unwrap();
    let reordered_outputs = reordered_relation.outputs();
    assert_eq!(outputs[0].note_id(), reordered_outputs[0].note_id());
    assert_ne!(
        outputs[0].note_commitment(),
        reordered_outputs[0].note_commitment()
    );
    assert_ne!(
        outputs[0].capsule_digest(),
        reordered_outputs[0].capsule_digest()
    );
}

#[test]
fn construction_time_commitment_namespace_matches_the_bound_relation() {
    let admission_context = context();
    let binding = suite_binding();
    let construction =
        Tsp2NoteCommitmentContext::from_admission_context(admission_context, binding).unwrap();
    let relation = relation_context(
        statement(
            admission_context,
            [output(0x51, 0x52), output(0x53, 0x54)],
            0x50,
        ),
        binding,
        admission_context,
    )
    .unwrap();
    let relation_context = relation.note_commitment_context().unwrap();

    assert!(construction == relation_context);
    assert_eq!(construction.chain_id(), admission_context.chain_id());
    assert_eq!(construction.suite_binding_digest(), binding.digest());
}

#[test]
fn output_contexts_bind_a_changed_nonce_before_private_witness_work() {
    let context = context();
    let first = statement(context, [output(0x51, 0x52), output(0x53, 0x54)], 0x50);
    let second = statement(context, [output(0x51, 0x52), output(0x53, 0x54)], 0x55);

    let first = relation_context(first, suite_binding(), context).unwrap();
    let second = relation_context(second, suite_binding(), context).unwrap();

    assert_ne!(first.outputs()[0].note_id(), second.outputs()[0].note_id());
}

/// A relation is verified only against the finalized record of its own anchor: the record of
/// another state, cut, height or chain fails, whatever else it shares.
#[test]
fn relation_requires_its_exact_admission_predecessor() {
    let fixture = source_fixture();
    assert_eq!(
        fixture
            .relation
            .require_admission_predecessor(&fixture.predecessor),
        Ok(())
    );

    let other = source_fixture();
    assert_eq!(
        fixture
            .relation
            .require_admission_predecessor(&other.predecessor),
        Err(Tsp2RelationContextError::AnchorRecordMismatch)
    );
}

#[test]
fn relation_instance_binds_statement_suite_and_finality_together() {
    let context = context();
    let transfer_statement = statement(context, [output(0x51, 0x52), output(0x53, 0x54)], 0x50);
    let binding = suite_binding();
    let relation = relation_context(transfer_statement, binding, context).unwrap();

    assert_eq!(relation.statement(), transfer_statement);
    assert_eq!(relation.statement_digest(), transfer_statement.digest());
    assert_eq!(relation.suite_binding(), binding);
    assert_eq!(relation.admission_context(), context);

    let alternate_descriptor = Tsp2SuiteDescriptor::new(
        1,
        4,
        0x0101,
        0x0102,
        0x0103,
        hash(0x81),
        hash(0x82),
        hash(0x83),
        hash(0x84),
        hash(0x85),
        hash(0x86),
    )
    .unwrap();
    let alternate_suite = Tsp2SuiteBinding::new(alternate_descriptor).unwrap();
    assert!(matches!(
        Tsp2TransferRelationContext::new(
            transfer_statement,
            Tsp2BoundSuiteContext::new(alternate_suite, alternate_descriptor).unwrap(),
            context,
        ),
        Err(Tsp2RelationContextError::Statement(
            Tsp2PublicTransferStatementError::SuiteBindingMismatch
        ))
    ));

    let other_context = context_with_registry_bundle_root(
        context.extension().recipient_registry_bundle_root(),
        context.anchor().height() + 1,
    );
    assert!(matches!(
        relation_context(transfer_statement, binding, other_context),
        Err(Tsp2RelationContextError::Statement(
            Tsp2PublicTransferStatementError::AdmissionAnchorMismatch
        ))
    ));
}

#[test]
fn descriptor_declares_the_single_proof_and_privacy_boundaries() {
    let descriptor = std::str::from_utf8(TSP2_TRANSFER_RELATION_DESCRIPTOR).unwrap();
    assert_eq!(TSP2_TRANSFER_RELATION_VERSION, 13);
    assert!(descriptor.contains("shape:transfer:2_confidential_sources:2_confidential_outputs"));
    assert!(descriptor.contains("append_only_note_tree_membership"));
    assert!(descriptor.contains(
        "recipient_membership_layout:exact_recipient_record_log_descriptor_digest+exact_recipient_registry_v4_bundle_descriptor_digest"
    ));
    assert!(descriptor.contains(
        "public_instance:canonical_v4_public_transfer_statement_digest_including_exact_nonzero_resource_schedule_digest"
    ));
    assert!(
        descriptor.contains(
            "resource_schedule_binding:the_verifier_uses_exact_statement_schedule_digest"
        )
    );
    assert!(
        descriptor.contains("suite_pair:exact_v4_binding_plus_matching_generic_suite_descriptor")
    );
    assert!(descriptor.contains(
        "historic_local_finalized_v4_anchor+note_membership+recipient_registry_bundle+recipient_record_log_membership+source_recovery_only"
    ));
    assert!(descriptor.contains(
        "current_local_finalized_descendant_predecessor+candidate_height=predecessor_height+1+bounded_execution_interval_from_historic_anchor+current_permanent_nullifier_set+current_private_note_log"
    ));
    assert!(
        descriptor.contains("source_nullifier:recompute_exact_canonical_secret_derived_nullifier")
    );
    assert!(
        descriptor
            .contains("output_binding:recompute_same_position_note_commitment_and_capsule_digest")
    );
    assert!(descriptor.contains("not_execution_cut_height"));
    assert!(descriptor.contains("source_owner_binding:source_recipient_owner"));
    assert!(descriptor.contains("output_recipient_binding:output_recipient_owner"));
    assert!(descriptor.contains("exact_transitively_bound_v4_capsule_descriptor_digest"));
    assert!(descriptor.contains("no_recipient_only_secret"));
    assert!(descriptor.contains("sender_local_unexported_fips203_encapsulation_seed"));
    assert!(descriptor.contains("exact_owner_bound_recipient_record_digest_from_record_log"));
    assert!(descriptor.contains("requires_consuming_prover_boundary"));
    assert!(descriptor.contains("privacy:no_source_cell_reference_or_leaf_index"));
    assert!(descriptor.contains("activation:rules_with_private_transfers"));
    assert_ne!(tsp2_transfer_relation_descriptor_digest(), Hash384::ZERO);
}
