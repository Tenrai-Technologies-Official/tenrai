use super::*;

fn statement_for(
    context: Tsp2AdmissionAnchorContext,
    suite_binding: Tsp2SuiteBinding,
    nonce_marker: u8,
    nullifiers: [Tsp2NoteNullifier; 2],
    outputs: [Tsp2PublicTransferOutput; 2],
) -> Tsp2PublicTransferStatement {
    let anchor = Tsp2PublicTransferAnchor::from_admission_context(context);
    statement_for_with_window(
        context,
        suite_binding,
        nonce_marker,
        nullifiers,
        outputs,
        anchor.height().saturating_sub(1),
        anchor.height().saturating_add(1),
    )
}

fn statement_for_with_window(
    context: Tsp2AdmissionAnchorContext,
    suite_binding: Tsp2SuiteBinding,
    nonce_marker: u8,
    nullifiers: [Tsp2NoteNullifier; 2],
    outputs: [Tsp2PublicTransferOutput; 2],
    valid_from_height: u64,
    valid_until_height: u64,
) -> Tsp2PublicTransferStatement {
    statement_for_with_window_for_schedule(
        context,
        suite_binding,
        nonce_marker,
        nullifiers,
        outputs,
        valid_from_height,
        valid_until_height,
        schedule_for_transfer_count(1).digest(),
    )
}

#[allow(clippy::too_many_arguments)]
fn statement_for_with_window_for_schedule(
    context: Tsp2AdmissionAnchorContext,
    suite_binding: Tsp2SuiteBinding,
    nonce_marker: u8,
    nullifiers: [Tsp2NoteNullifier; 2],
    outputs: [Tsp2PublicTransferOutput; 2],
    valid_from_height: u64,
    valid_until_height: u64,
    resource_schedule_digest: Hash384,
) -> Tsp2PublicTransferStatement {
    statement_for_with_window_for_schedule_and_fee(
        context,
        suite_binding,
        nonce_marker,
        nullifiers,
        outputs,
        valid_from_height,
        valid_until_height,
        resource_schedule_digest,
        100_000,
    )
}

#[test]
fn historical_anchor_stages_against_the_current_predecessor_within_its_window() {
    let fixture = fixture();
    let anchor = fixture.context.anchor();
    let (relation, capsules) = relation_with_capsules_with_window(
        fixture.context,
        fixture.suite_binding,
        0x80,
        [nullifier(0x81), nullifier(0x82)],
        [40_010, 51_264],
        anchor.height() - 1,
        anchor.height() + 2,
    );

    let mut current_note_log = fixture.record.private_note_log_state().clone();
    current_note_log
        .append(
            Tsp2PrivateNoteLogEntry::new(hash(0x83), hash(0x84), tsp2_test_creation_lineage(0x83))
                .unwrap(),
        )
        .unwrap();
    let admission_extension = fixture.context.extension();
    let current_extension = Tsp2StateExtension::new(
        TSP2_STATE_EXTENSION_FORMAT_VERSION,
        current_note_log.state_commitment(),
        admission_extension.permanent_nullifier_root(),
        hash(0x85),
        admission_extension.recipient_registry_bundle_root(),
        hash(0x86),
    )
    .unwrap();
    let (_, current_record) = context_and_record(
        fixture.context.chain_id(),
        fixture.context.rules_hash(),
        anchor.height() + 1,
        hash(0x87),
        current_extension,
        current_note_log.clone(),
    );

    let prepared = PreparedTsp2PrivateBatch::prepare(
        &[verified_transfer(&relation, capsules)],
        &current_record,
        &fixture.store,
        batch_limits(1),
    )
    .unwrap();

    assert_eq!(
        prepared.nullifier_update().base_root(),
        current_record.extension().permanent_nullifier_root()
    );
    assert_eq!(prepared.ordered_outputs().len(), 2);
    assert_eq!(current_record.private_note_log_state(), &current_note_log);
}

#[test]
fn execution_window_is_checked_at_the_actual_candidate_height() {
    let fixture = fixture();
    let relation = fixture.relation();
    let anchor = fixture.context.anchor();
    let (_, current_record) = context_and_record(
        fixture.context.chain_id(),
        fixture.context.rules_hash(),
        anchor.height() + 1,
        hash(0x88),
        fixture.context.extension(),
        fixture.record.private_note_log_state().clone(),
    );

    assert!(matches!(
        PreparedTsp2PrivateBatch::prepare(
            &[verified_transfer(&relation, fixture.capsules.clone())],
            &current_record,
            &fixture.store,
            batch_limits(1),
        ),
        Err(Tsp2PreparedBatchError::Statement(
            Tsp2PublicTransferStatementError::ExecutionHeightOutsideValidityInterval {
                execution_height,
                valid_from_height,
                valid_until_height,
            }
        )) if execution_height == anchor.height() + 2
            && valid_from_height == anchor.height() - 1
            && valid_until_height == anchor.height() + 1
    ));
}

#[test]
fn execution_cannot_precede_the_historical_admission_anchor() {
    let fixture = fixture();
    let relation = fixture.relation();
    let anchor = fixture.context.anchor();
    let (_, earlier_record) = context_and_record(
        fixture.context.chain_id(),
        fixture.context.rules_hash(),
        anchor.height() - 1,
        hash(0x89),
        fixture.context.extension(),
        fixture.record.private_note_log_state().clone(),
    );

    assert!(matches!(
        PreparedTsp2PrivateBatch::prepare(
            &[verified_transfer(&relation, fixture.capsules.clone())],
            &earlier_record,
            &fixture.store,
            batch_limits(1),
        ),
        Err(Tsp2PreparedBatchError::Statement(
            Tsp2PublicTransferStatementError::ExecutionBeforeAdmissionAnchor {
                execution_height,
                first_execution_height,
            }
        )) if execution_height == anchor.height()
            && first_execution_height == anchor.height() + 1
    ));
}

#[test]
fn equal_height_execution_requires_the_exact_admission_anchor() {
    let fixture = fixture();
    let relation = fixture.relation();
    let anchor = fixture.context.anchor();
    let (_, alternate_record) = context_and_record(
        fixture.context.chain_id(),
        fixture.context.rules_hash(),
        anchor.height(),
        hash(0x8a),
        fixture.context.extension(),
        fixture.record.private_note_log_state().clone(),
    );

    assert!(matches!(
        PreparedTsp2PrivateBatch::prepare(
            &[verified_transfer(&relation, fixture.capsules.clone())],
            &alternate_record,
            &fixture.store,
            batch_limits(1),
        ),
        Err(Tsp2PreparedBatchError::ExecutionPredecessorAnchorMismatch)
    ));
}

#[test]
fn current_nullifier_state_rejects_a_historical_double_spend_without_appending() {
    let mut fixture = fixture();
    let anchor = fixture.context.anchor();
    let spent = fixture.statement.nullifiers()[0];
    let original_note_log = fixture.record.private_note_log_state().clone();
    let original_extension = fixture.context.extension();
    let initial = Tsp2NullifierSet::from_root(original_extension.permanent_nullifier_root());
    let spent_update = initial.insert(&fixture.store, spent).unwrap();
    let spent_set = initial
        .apply_to_memory_store(&mut fixture.store, &spent_update)
        .unwrap();
    let spent_extension = Tsp2StateExtension::new(
        TSP2_STATE_EXTENSION_FORMAT_VERSION,
        original_note_log.state_commitment(),
        spent_set.root(),
        original_extension.inbox_root(),
        original_extension.recipient_registry_bundle_root(),
        original_extension.compute_root(),
    )
    .unwrap();
    let (_, current_record) = context_and_record(
        fixture.context.chain_id(),
        fixture.context.rules_hash(),
        anchor.height() + 1,
        hash(0x8b),
        spent_extension,
        original_note_log.clone(),
    );
    let (relation, capsules) = relation_with_capsules_with_window(
        fixture.context,
        fixture.suite_binding,
        0x8c,
        [spent, nullifier(0x8d)],
        [40_011, 51_263],
        anchor.height() - 1,
        anchor.height() + 2,
    );

    assert!(matches!(
        PreparedTsp2PrivateBatch::prepare(
            &[verified_transfer(&relation, capsules)],
            &current_record,
            &fixture.store,
            batch_limits(1),
        ),
        Err(Tsp2PreparedBatchError::NullifierSet(
            Tsp2NullifierSetError::AlreadySpent
        ))
    ));
    assert_eq!(current_record.private_note_log_state(), &original_note_log);
    assert_eq!(spent_set.contains(&fixture.store, spent), Ok(true));
}

#[test]
fn verified_transfer_capability_cannot_be_rebound_to_another_statement() {
    let fixture = fixture();
    let relation = fixture.relation();
    let other_statement = statement_for(
        fixture.context,
        fixture.suite_binding,
        0x8e,
        fixture.statement.nullifiers(),
        fixture.statement.outputs(),
    );
    let other_relation =
        relation_context(other_statement, fixture.suite_binding, fixture.context).unwrap();

    assert!(matches!(
        Tsp2VerifiedTransfer::new(VerifiedTsp2Proof::for_tests(&relation), &other_relation),
        Err(Tsp2PreparedBatchError::VerifiedProofBindingMismatch)
    ));
}

#[test]
fn batch_order_stays_canonical_across_historical_admission_anchors() {
    let fixture = fixture();
    let anchor = fixture.context.anchor();
    let mut current_note_log = fixture.record.private_note_log_state().clone();
    current_note_log
        .append(
            Tsp2PrivateNoteLogEntry::new(hash(0x8f), hash(0x90), tsp2_test_creation_lineage(0x8f))
                .unwrap(),
        )
        .unwrap();
    let admission_extension = fixture.context.extension();
    let current_extension = Tsp2StateExtension::new(
        TSP2_STATE_EXTENSION_FORMAT_VERSION,
        current_note_log.state_commitment(),
        admission_extension.permanent_nullifier_root(),
        hash(0x91),
        admission_extension.recipient_registry_bundle_root(),
        hash(0x92),
    )
    .unwrap();
    let (current_context, current_record) = context_and_record(
        fixture.context.chain_id(),
        fixture.context.rules_hash(),
        anchor.height() + 1,
        hash(0x93),
        current_extension,
        current_note_log,
    );
    let (historical_relation, historical_capsules) = relation_with_capsules_with_window(
        fixture.context,
        fixture.suite_binding,
        0x94,
        [nullifier(0x95), nullifier(0x96)],
        [40_012, 51_262],
        anchor.height() - 1,
        anchor.height() + 2,
    );
    let (current_relation, current_capsules) = relation_with_capsules_with_window(
        current_context,
        fixture.suite_binding,
        0x97,
        [nullifier(0x98), nullifier(0x99)],
        [40_013, 51_261],
        current_context.anchor().height() - 1,
        current_context.anchor().height() + 1,
    );

    let forward = PreparedTsp2PrivateBatch::prepare(
        &[
            verified_transfer(&historical_relation, historical_capsules.clone()),
            verified_transfer(&current_relation, current_capsules.clone()),
        ],
        &current_record,
        &fixture.store,
        batch_limits(2),
    )
    .unwrap();
    let reverse = PreparedTsp2PrivateBatch::prepare(
        &[
            verified_transfer(&current_relation, current_capsules),
            verified_transfer(&historical_relation, historical_capsules),
        ],
        &current_record,
        &fixture.store,
        batch_limits(2),
    )
    .unwrap();

    assert_eq!(
        forward.ordered_statement_digests(),
        reverse.ordered_statement_digests()
    );
    assert_eq!(
        forward.nullifier_update().root(),
        reverse.nullifier_update().root()
    );
}

#[test]
fn batch_has_one_canonical_order_and_one_shared_double_spend_overlay() {
    let fixture = fixture();
    let first_relation = fixture.relation();
    let (second_relation, second_capsules) = relation_with_capsules(
        fixture.context,
        fixture.suite_binding,
        0x54,
        [nullifier(0x55), nullifier(0x56)],
        [40_001, 51_273],
    );

    let forward = PreparedTsp2PrivateBatch::prepare(
        &[
            verified_transfer(&first_relation, fixture.capsules.clone()),
            verified_transfer(&second_relation, second_capsules.clone()),
        ],
        &fixture.record,
        &fixture.store,
        batch_limits(2),
    )
    .unwrap();
    let reverse = PreparedTsp2PrivateBatch::prepare(
        &[
            verified_transfer(&second_relation, second_capsules.clone()),
            verified_transfer(&first_relation, fixture.capsules.clone()),
        ],
        &fixture.record,
        &fixture.store,
        batch_limits(2),
    )
    .unwrap();

    assert_eq!(forward.ordered_statement_digests().len(), 2);
    assert!(forward.ordered_statement_digests()[0] < forward.ordered_statement_digests()[1]);
    assert_eq!(
        forward.ordered_statement_digests(),
        reverse.ordered_statement_digests()
    );
    assert_eq!(
        forward.nullifier_update().root(),
        reverse.nullifier_update().root()
    );
    let statements = [fixture.statement, second_relation.statement()];
    let expected: Vec<Hash384> = forward
        .ordered_statement_digests()
        .iter()
        .flat_map(|digest| {
            let statement = statements
                .iter()
                .find(|statement| statement.digest() == *digest)
                .unwrap();
            statement.outputs().map(|output| output.note_commitment())
        })
        .collect();
    let ordered: Vec<Hash384> = forward
        .ordered_outputs()
        .map(|output| output.note_commitment())
        .collect();
    assert_eq!(
        ordered, expected,
        "transfers in digest order, outputs in statement order"
    );
    assert_eq!(forward.fee_distribution().total_fee_atoms(), 200_000);
    assert_eq!(
        forward.nullifier_update().base_root(),
        fixture.context.extension().permanent_nullifier_root()
    );
    for nullifier in [
        fixture.statement.nullifiers()[0],
        fixture.statement.nullifiers()[1],
        second_relation.statement().nullifiers()[0],
        second_relation.statement().nullifiers()[1],
    ] {
        assert_eq!(
            Tsp2NullifierSet::from_root(fixture.context.extension().permanent_nullifier_root())
                .contains(&fixture.store, nullifier),
            Ok(false)
        );
    }
}

#[test]
fn batch_rejects_duplicate_statements_nullifiers_and_note_commitments() {
    let fixture = fixture();
    let first_relation = fixture.relation();
    assert!(matches!(
        PreparedTsp2PrivateBatch::prepare(
            &[
                verified_transfer(&first_relation, fixture.capsules.clone()),
                verified_transfer(&first_relation, fixture.capsules.clone()),
            ],
            &fixture.record,
            &fixture.store,
            batch_limits(2),
        ),
        Err(Tsp2PreparedBatchError::DuplicateStatementDigest)
    ));

    let (duplicate_nullifier_relation, duplicate_nullifier_capsules) = relation_with_capsules(
        fixture.context,
        fixture.suite_binding,
        0x54,
        [fixture.statement.nullifiers()[0], nullifier(0x55)],
        [40_002, 51_272],
    );
    assert!(matches!(
        PreparedTsp2PrivateBatch::prepare(
            &[
                verified_transfer(&first_relation, fixture.capsules.clone()),
                verified_transfer(&duplicate_nullifier_relation, duplicate_nullifier_capsules),
            ],
            &fixture.record,
            &fixture.store,
            batch_limits(2),
        ),
        Err(Tsp2PreparedBatchError::DuplicateNullifier)
    ));

    let (other_relation, other_capsules) = relation_with_capsules(
        fixture.context,
        fixture.suite_binding,
        0x5a,
        [nullifier(0x5b), nullifier(0x5c)],
        [40_003, 51_271],
    );
    let duplicate_output_statement = statement_for(
        fixture.context,
        fixture.suite_binding,
        0x5b,
        [nullifier(0x5d), nullifier(0x5e)],
        [
            first_relation.statement().outputs()[0],
            other_relation.statement().outputs()[1],
        ],
    );
    let duplicate_output_relation = relation_context(
        duplicate_output_statement,
        fixture.suite_binding,
        fixture.context,
    )
    .unwrap();
    assert!(matches!(
        PreparedTsp2PrivateBatch::prepare(
            &[
                verified_transfer(&first_relation, fixture.capsules.clone()),
                verified_transfer(
                    &duplicate_output_relation,
                    [fixture.capsules[0].clone(), other_capsules[1].clone()],
                ),
            ],
            &fixture.record,
            &fixture.store,
            batch_limits(2),
        ),
        Err(Tsp2PreparedBatchError::DuplicateOutputNoteCommitment)
    ));
}

#[test]
fn raw_capsule_bytes_are_bound_before_the_batch_and_rechecked_inside_it() {
    let fixture = fixture();
    let relation = fixture.relation();
    let mut tampered_bytes = *fixture.capsules[0].canonical_bytes();
    let last = tampered_bytes.len() - 1;
    tampered_bytes[last] ^= 1;
    let tampered = Tsp2Capsule::from_canonical_bytes(&tampered_bytes).unwrap();

    assert!(matches!(
        Tsp2VerifiedTransfer::new(VerifiedTsp2Proof::for_tests(&relation), &relation)
            .unwrap()
            .bind_output_capsules([tampered, fixture.capsules[1].clone()]),
        Err(Tsp2PreparedBatchError::OutputCapsuleDigestMismatch { output_index: 0 })
    ));
}
