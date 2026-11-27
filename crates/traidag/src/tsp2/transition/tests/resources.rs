use super::*;

const TWO_INPUT_LIMITS: Tsp2NullifierSetOverlayLimits = Tsp2NullifierSetOverlayLimits {
    max_nodes: 2_048,
    max_changes: 2,
};

pub(super) fn relation_with_capsules_for_schedule(
    context: Tsp2AdmissionAnchorContext,
    suite_binding: Tsp2SuiteBinding,
    nonce_marker: u8,
    nullifiers: [Tsp2NoteNullifier; TSP2_PRIVATE_TRANSFER_NULLIFIER_COUNT],
    output_values: [u128; TSP2_PRIVATE_TRANSFER_OUTPUT_COUNT],
    schedule: Tsp2ResourceSchedule,
) -> (
    Tsp2TransferRelationContext,
    [Tsp2Capsule; TSP2_PRIVATE_TRANSFER_OUTPUT_COUNT],
) {
    let anchor = context.anchor();
    relation_with_capsules_with_window_for_schedule(
        context,
        suite_binding,
        nonce_marker,
        nullifiers,
        output_values,
        anchor.height().saturating_sub(1),
        anchor.height().saturating_add(1),
        schedule.digest(),
    )
}

fn schedule_bound_verified_transfer<'a>(
    relation: &'a Tsp2TransferRelationContext,
    schedule: Tsp2ResourceSchedule,
    capsules: [Tsp2Capsule; TSP2_PRIVATE_TRANSFER_OUTPUT_COUNT],
    usage: Tsp2ResourceUsage,
) -> Tsp2ScheduleBoundVerifiedTransferWithOutputCapsules<'a> {
    Tsp2VerifiedTransfer::new(
        VerifiedTsp2Proof::for_schedule_tests(relation, schedule, usage)
            .expect("fixture statement must bind its scheduled resource profile"),
        relation,
    )
    .unwrap()
    .bind_output_capsules(capsules)
    .unwrap()
    .bind_scheduled_resources()
    .unwrap()
}

#[test]
fn batch_enforces_resource_limits_and_the_complete_predecessor_fence() {
    let fixture = fixture();
    let relation = fixture.relation();

    assert!(matches!(
        Tsp2PreparedBatchLimits::new(0, TWO_INPUT_LIMITS, 1),
        Err(Tsp2PreparedBatchError::ZeroTransferLimit)
    ));
    assert!(matches!(
        Tsp2PreparedBatchLimits::new(1, TWO_INPUT_LIMITS, 0),
        Err(Tsp2PreparedBatchError::ZeroRetainedCapsuleByteLimit)
    ));
    let no_transfers: [Tsp2VerifiedTransferWithOutputCapsules<'_>; 0] = [];
    assert!(matches!(
        PreparedTsp2PrivateBatch::prepare(
            &no_transfers,
            &fixture.record,
            &fixture.store,
            batch_limits(1),
        ),
        Err(Tsp2PreparedBatchError::EmptyBatch)
    ));
    assert!(matches!(
        PreparedTsp2PrivateBatch::prepare(
            &[verified_transfer(&relation, fixture.capsules.clone())],
            &fixture.record,
            &fixture.store,
            Tsp2PreparedBatchLimits::new(
                1,
                Tsp2NullifierSetOverlayLimits {
                    max_nodes: TWO_INPUT_LIMITS.max_nodes,
                    max_changes: 1,
                },
                u64::try_from(
                    TSP2_PRIVATE_TRANSFER_OUTPUT_COUNT
                        * super::super::super::capsule::TSP2_CAPSULE_BYTES,
                )
                .unwrap(),
            )
            .unwrap(),
        ),
        Err(Tsp2PreparedBatchError::NullifierChangeLimitTooLow)
    ));

    let required_capsule_bytes = u64::try_from(
        TSP2_PRIVATE_TRANSFER_OUTPUT_COUNT * super::super::super::capsule::TSP2_CAPSULE_BYTES,
    )
    .unwrap();
    assert!(matches!(
        PreparedTsp2PrivateBatch::prepare(
            &[verified_transfer(&relation, fixture.capsules.clone())],
            &fixture.record,
            &fixture.store,
            Tsp2PreparedBatchLimits::new(1, TWO_INPUT_LIMITS, required_capsule_bytes - 1)
                .unwrap(),
        ),
        Err(Tsp2PreparedBatchError::RetainedCapsuleByteLimitExceeded {
            required,
            maximum,
        }) if required == required_capsule_bytes && maximum == required_capsule_bytes - 1
    ));

    let prepared = PreparedTsp2PrivateBatch::prepare(
        &[verified_transfer(&relation, fixture.capsules.clone())],
        &fixture.record,
        &fixture.store,
        batch_limits(1),
    )
    .unwrap();
    let (_, later_record) = context_and_record(
        fixture.context.chain_id(),
        fixture.context.rules_hash(),
        fixture.context.anchor().height() + 1,
        hash(0x66),
        fixture.context.extension(),
        fixture.record.private_note_log_state().clone(),
    );
    assert!(prepared.ordered_outputs().len() == 2 && later_record.height() > 0);
}

#[test]
fn schedule_bound_preparation_commits_the_verifier_resource_vector() {
    let fixture = fixture();
    let relation = fixture.relation();
    let schedule = schedule_for_transfer_count(1);
    let prepared = PreparedTsp2PrivateBatch::prepare_schedule_bound(
        &[schedule_bound_verified_transfer(
            &relation,
            schedule,
            fixture.capsules.clone(),
            scheduled_usage(),
        )],
        &fixture.record,
        &fixture.store,
        batch_limits(1),
        schedule,
    )
    .unwrap();

    assert_eq!(
        scheduled_usage().recovery_bytes(),
        u64::try_from(TSP2_PRIVATE_TRANSFER_OUTPUT_COUNT).unwrap()
            * TSP2_DURABLE_RECOVERY_BYTES_PER_NOTE
    );
    assert_eq!(prepared.ordered_outputs().len(), 2);
}

#[test]
fn schedule_bound_fee_distribution_commits_actual_overpayment() {
    let fixture = fixture();
    let relation = fixture.relation();
    let schedule = schedule_for_transfer_count(1);
    let required_fee_atoms = schedule
        .quote_transfer_fee(scheduled_usage())
        .unwrap()
        .private_fee_atoms();
    assert!(
        fixture.statement.public_fee_atoms() > required_fee_atoms,
        "fixture must be an overpayment"
    );

    let prepared = PreparedTsp2PrivateBatch::prepare_schedule_bound(
        &[schedule_bound_verified_transfer(
            &relation,
            schedule,
            fixture.capsules.clone(),
            scheduled_usage(),
        )],
        &fixture.record,
        &fixture.store,
        batch_limits(1),
        schedule,
    )
    .unwrap();

    let distribution = prepared.fee_distribution();
    assert_eq!(distribution.total_fee_atoms(), 100_000);
    assert_eq!(distribution.burned_fee_atoms(), 50_000);
    assert_eq!(distribution.distributable_fee_atoms(), 50_000);
    assert_eq!(
        distribution.burned_fee_atoms() + distribution.distributable_fee_atoms(),
        100_000
    );
}

#[test]
fn schedule_bound_fee_distribution_rounds_each_odd_envelope_before_aggregation() {
    let fixture = fixture();
    let schedule = schedule_for_transfer_count(2);
    let anchor = fixture.context.anchor();
    let effective_fee_atoms = 37_681;
    let (first_relation, first_capsules) = relation_with_capsules_with_window_for_schedule_and_fee(
        fixture.context,
        fixture.suite_binding,
        0xa1,
        [nullifier(0xa2), nullifier(0xa3)],
        [40_000, 51_274],
        anchor.height().saturating_sub(1),
        anchor.height().saturating_add(1),
        schedule.digest(),
        effective_fee_atoms,
    );
    let (second_relation, second_capsules) =
        relation_with_capsules_with_window_for_schedule_and_fee(
            fixture.context,
            fixture.suite_binding,
            0xa4,
            [nullifier(0xa5), nullifier(0xa6)],
            [40_010, 51_264],
            anchor.height().saturating_sub(1),
            anchor.height().saturating_add(1),
            schedule.digest(),
            effective_fee_atoms,
        );
    let prepared = PreparedTsp2PrivateBatch::prepare_schedule_bound(
        &[
            schedule_bound_verified_transfer(
                &first_relation,
                schedule,
                first_capsules,
                scheduled_usage(),
            ),
            schedule_bound_verified_transfer(
                &second_relation,
                schedule,
                second_capsules,
                scheduled_usage(),
            ),
        ],
        &fixture.record,
        &fixture.store,
        batch_limits(2),
        schedule,
    )
    .unwrap();

    let distribution = prepared.fee_distribution();
    assert_eq!(distribution.total_fee_atoms(), effective_fee_atoms * 2);
    assert_eq!(distribution.burned_fee_atoms(), 37_680);
    assert_eq!(distribution.distributable_fee_atoms(), 37_682);
    assert_ne!(
        distribution.burned_fee_atoms(),
        distribution.total_fee_atoms() / 2
    );
}

#[test]
fn schedule_bound_resources_cannot_be_supplied_or_substituted_by_a_caller() {
    let fixture = fixture();
    let relation = fixture.relation();
    let schedule = schedule_for_transfer_count(1);
    let replacement_schedule = Tsp2ResourceSchedule::new(
        TSP2_RESOURCE_SCHEDULE_VERSION,
        scheduled_usage(),
        scheduled_usage(),
        1,
        Tsp2MassRules::new(2, 1, 1, 1, 1, 1, 1, 1).unwrap(),
        1,
    )
    .unwrap();
    assert!(matches!(
        VerifiedTsp2Proof::for_schedule_tests(&relation, replacement_schedule, scheduled_usage(),),
        Err(Tsp2PreparedBatchError::ResourceScheduleBindingMismatch)
    ));
    let unscheduled = verified_transfer(&relation, fixture.capsules.clone());
    assert!(matches!(
        unscheduled.bind_scheduled_resources(),
        Err(Tsp2PreparedBatchError::MissingVerifiedResourceUsage)
    ));

    let mut proof =
        VerifiedTsp2Proof::for_schedule_tests(&relation, schedule, scheduled_usage()).unwrap();
    proof
        .resource_usage
        .as_mut()
        .expect("qualified proof carries a resource capability")
        .statement_digest = hash(0xf1);
    let transfer = Tsp2VerifiedTransfer::new(proof, &relation)
        .unwrap()
        .bind_output_capsules(fixture.capsules.clone())
        .unwrap();
    assert!(matches!(
        transfer.bind_scheduled_resources(),
        Err(Tsp2PreparedBatchError::ResourceUsageStatementBindingMismatch)
    ));

    let prepared = PreparedTsp2PrivateBatch::prepare_schedule_bound(
        &[schedule_bound_verified_transfer(
            &relation,
            schedule,
            fixture.capsules.clone(),
            scheduled_usage(),
        )],
        &fixture.record,
        &fixture.store,
        batch_limits(1),
        schedule,
    )
    .unwrap();
    assert_eq!(prepared.ordered_outputs().len(), 2);

    assert!(matches!(
        PreparedTsp2PrivateBatch::prepare_schedule_bound(
            &[schedule_bound_verified_transfer(
                &relation,
                schedule,
                fixture.capsules.clone(),
                scheduled_usage(),
            )],
            &fixture.record,
            &fixture.store,
            batch_limits(1),
            replacement_schedule,
        ),
        Err(Tsp2PreparedBatchError::ResourceScheduleBindingMismatch)
    ));
    let mut proof =
        VerifiedTsp2Proof::for_schedule_tests(&relation, schedule, scheduled_usage()).unwrap();
    proof
        .resource_usage
        .as_mut()
        .expect("qualified proof carries a resource capability")
        .schedule_digest = hash(0xf2);
    let transfer = Tsp2VerifiedTransfer::new(proof, &relation)
        .unwrap()
        .bind_output_capsules(fixture.capsules.clone())
        .unwrap();
    assert!(matches!(
        transfer.bind_scheduled_resources(),
        Err(Tsp2PreparedBatchError::ResourceScheduleBindingMismatch)
    ));
}

#[test]
fn schedule_bound_preparation_rejects_intrinsic_and_per_transfer_resource_abuse() {
    let fixture = fixture();
    let relation = fixture.relation();
    let schedule = schedule_for_transfer_count(1);
    let bad_intrinsic_usage = Tsp2ResourceUsage::new(
        100,
        80,
        40,
        200,
        100,
        1,
        2,
        scheduled_usage().recovery_bytes(),
    );
    assert!(matches!(
        PreparedTsp2PrivateBatch::prepare_schedule_bound(
            &[schedule_bound_verified_transfer(
                &relation,
                schedule,
                fixture.capsules.clone(),
                bad_intrinsic_usage,
            )],
            &fixture.record,
            &fixture.store,
            batch_limits(1),
            schedule,
        ),
        Err(Tsp2PreparedBatchError::IntrinsicResourceCountMismatch {
            resource: "note appends",
            expected: 2,
            received: 1,
        })
    ));

    let over_transfer_limit = Tsp2ResourceUsage::new(
        101,
        80,
        40,
        200,
        101,
        2,
        2,
        scheduled_usage().recovery_bytes(),
    );
    assert!(matches!(
        PreparedTsp2PrivateBatch::prepare_schedule_bound(
            &[schedule_bound_verified_transfer(
                &relation,
                schedule,
                fixture.capsules.clone(),
                over_transfer_limit,
            )],
            &fixture.record,
            &fixture.store,
            batch_limits(1),
            schedule,
        ),
        Err(Tsp2PreparedBatchError::ResourceSchedule(
            Tsp2ResourceScheduleError::ResourceLimitExceeded {
                scope: "transfer",
                resource: "wire bytes",
            }
        ))
    ));

    let expensive_usage = Tsp2ResourceUsage::new(
        10_000,
        10_000,
        10_000,
        10_000,
        10_000,
        2,
        2,
        scheduled_usage().recovery_bytes(),
    );
    let expensive_schedule = Tsp2ResourceSchedule::new(
        TSP2_RESOURCE_SCHEDULE_VERSION,
        expensive_usage,
        expensive_usage,
        1,
        Tsp2MassRules::new(1, 1, 1, 1, 1, 1, 1, 1).unwrap(),
        1,
    )
    .unwrap();
    let (expensive_relation, expensive_capsules) = relation_with_capsules_for_schedule(
        fixture.context,
        fixture.suite_binding,
        0xb1,
        [nullifier(0xb2), nullifier(0xb3)],
        [40_000, 51_274],
        expensive_schedule,
    );
    assert!(matches!(
        PreparedTsp2PrivateBatch::prepare_schedule_bound(
            &[schedule_bound_verified_transfer(
                &expensive_relation,
                expensive_schedule,
                expensive_capsules,
                expensive_usage,
            )],
            &fixture.record,
            &fixture.store,
            batch_limits(1),
            expensive_schedule,
        ),
        Err(Tsp2PreparedBatchError::ResourceFeeBelowScheduleMinimum {
            required,
            received: 100_000,
        }) if required > 100_000
    ));
}

#[test]
fn schedule_bound_preparation_rejects_aggregate_cut_resource_abuse() {
    let fixture = fixture();
    let first_relation = fixture.relation();
    let schedule = schedule_for_transfer_count(1);
    let (second_relation, second_capsules) = relation_with_capsules(
        fixture.context,
        fixture.suite_binding,
        0xa1,
        [nullifier(0xa2), nullifier(0xa3)],
        [40_010, 51_260],
    );
    assert!(matches!(
        PreparedTsp2PrivateBatch::prepare_schedule_bound(
            &[
                schedule_bound_verified_transfer(
                    &first_relation,
                    schedule,
                    fixture.capsules.clone(),
                    scheduled_usage(),
                ),
                schedule_bound_verified_transfer(
                    &second_relation,
                    schedule,
                    second_capsules,
                    scheduled_usage(),
                ),
            ],
            &fixture.record,
            &fixture.store,
            batch_limits(2),
            schedule,
        ),
        Err(Tsp2PreparedBatchError::ResourceSchedule(
            Tsp2ResourceScheduleError::ResourceLimitExceeded {
                scope: "cut",
                resource: "wire bytes",
            }
        ))
    ));
}
