use super::*;

fn recovery_bytes_per_transfer() -> u64 {
    u64::try_from(TSP2_CAPSULE_BYTES + TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES).unwrap() * 2
}

fn transfer_limits() -> Tsp2ResourceUsage {
    Tsp2ResourceUsage::new(100, 80, 40, 200, 100, 2, 2, recovery_bytes_per_transfer())
}

fn cut_limits() -> Tsp2ResourceUsage {
    Tsp2ResourceUsage::new(
        1_000,
        800,
        400,
        2_000,
        1_000,
        20,
        20,
        recovery_bytes_per_transfer() * 10,
    )
}

fn mass_rules() -> Tsp2MassRules {
    Tsp2MassRules::new(1, 2, 3, 4, 5, 6, 7, 8).expect("positive mass rules")
}

fn schedule() -> Tsp2ResourceSchedule {
    Tsp2ResourceSchedule::new(
        TSP2_RESOURCE_SCHEDULE_VERSION,
        transfer_limits(),
        cut_limits(),
        1_000,
        mass_rules(),
        3,
    )
    .expect("valid TSP-2 schedule")
}

#[test]
fn canonical_schedule_round_trips_and_commits_every_field() {
    let schedule = schedule();
    let bytes = schedule.canonical_bytes();

    assert_eq!(schedule.transfer_limits(), transfer_limits());
    assert_eq!(schedule.cut_limits(), cut_limits());
    assert_eq!(schedule.minimum_note_value_atoms(), 1_000);
    assert_eq!(schedule.minimum_fee_per_mass_atoms(), 3);
    let transfer = schedule.transfer_limits();
    assert_eq!(transfer.wire_bytes(), 100);
    assert_eq!(transfer.proof_bytes(), 80);
    assert_eq!(transfer.verifier_work(), 40);
    assert_eq!(transfer.scratch_bytes(), 200);
    assert_eq!(transfer.queue_bytes(), 100);
    assert_eq!(transfer.note_appends(), 2);
    assert_eq!(transfer.nullifiers(), 2);
    assert_eq!(transfer.recovery_bytes(), recovery_bytes_per_transfer());
    assert_eq!(bytes.len(), TSP2_RESOURCE_SCHEDULE_BYTES);
    assert_eq!(&bytes[..2], &TSP2_RESOURCE_SCHEDULE_VERSION.to_be_bytes());
    assert_eq!(&bytes[2..10], &100_u64.to_be_bytes());
    assert_eq!(&bytes[10..18], &80_u64.to_be_bytes());
    assert_eq!(&bytes[130..146], &1_000_u128.to_be_bytes());
    assert_eq!(&bytes[146..154], &1_u64.to_be_bytes());
    assert_eq!(&bytes[210..226], &3_u128.to_be_bytes());
    assert_eq!(
        Tsp2ResourceSchedule::from_canonical_bytes(&bytes),
        Ok(schedule)
    );

    let mut changed = bytes;
    changed[225] ^= 1;
    let changed =
        Tsp2ResourceSchedule::from_canonical_bytes(&changed).expect("another valid minimum fee");
    assert_ne!(schedule.digest(), changed.digest());
}

#[test]
fn schedule_rejects_invalid_limits_and_overflowing_maximum_fee() {
    let zero_transfer =
        Tsp2ResourceUsage::new(0, 80, 40, 200, 100, 2, 2, recovery_bytes_per_transfer());
    assert_eq!(
        Tsp2ResourceSchedule::new(
            TSP2_RESOURCE_SCHEDULE_VERSION,
            zero_transfer,
            cut_limits(),
            1_000,
            mass_rules(),
            3,
        ),
        Err(Tsp2ResourceScheduleError::ZeroResourceLimit {
            scope: "transfer",
            resource: "wire bytes",
        })
    );

    let too_small_cut =
        Tsp2ResourceUsage::new(99, 80, 40, 200, 100, 2, 2, recovery_bytes_per_transfer());
    assert_eq!(
        Tsp2ResourceSchedule::new(
            TSP2_RESOURCE_SCHEDULE_VERSION,
            transfer_limits(),
            too_small_cut,
            1_000,
            mass_rules(),
            3,
        ),
        Err(Tsp2ResourceScheduleError::TransferLimitExceedsCutLimit {
            resource: "wire bytes",
        })
    );

    let maximal = Tsp2ResourceUsage::new(
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
    );
    let unit_rules = Tsp2MassRules::new(1, 1, 1, 1, 1, 1, 1, 1).unwrap();
    assert_eq!(
        Tsp2ResourceSchedule::new(
            TSP2_RESOURCE_SCHEDULE_VERSION,
            maximal,
            maximal,
            1,
            unit_rules,
            u128::MAX,
        ),
        Err(Tsp2ResourceScheduleError::ArithmeticOverflow)
    );

    let maximum_cut = Tsp2ResourceUsage::new(
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
    );
    let maximal_weights = Tsp2MassRules::new(
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
    )
    .unwrap();
    assert_eq!(
        Tsp2ResourceSchedule::new(
            TSP2_RESOURCE_SCHEDULE_VERSION,
            transfer_limits(),
            maximum_cut,
            1,
            maximal_weights,
            1,
        ),
        Err(Tsp2ResourceScheduleError::ArithmeticOverflow)
    );
}

#[test]
fn quote_uses_exact_private_multiplier_and_half_burn() {
    let schedule = schedule();
    let usage = Tsp2ResourceUsage::new(9, 8, 7, 6, 10, 2, 2, 3);
    let quote = schedule.quote_transfer_fee(usage).expect("within limits");

    // 9*1 + 8*2 + 7*3 + 1*4 (scratch by the KiB) + 10*5 + 2*6 + 2*7 + 3*8 = 150.
    assert_eq!(quote.logical_mass(), 150);
    assert_eq!(quote.unmultiplied_fee_atoms(), 450);
    assert_eq!(quote.private_fee_atoms(), 4_500);
    assert_eq!(quote.burned_fee_atoms(), 2_250);
    assert_eq!(quote.distributable_fee_atoms(), 2_250);
    assert_eq!(
        quote.burned_fee_atoms() + quote.distributable_fee_atoms(),
        quote.private_fee_atoms()
    );
    assert_eq!(
        schedule.validate_note_value(999),
        Err(Tsp2ResourceScheduleError::NoteBelowMinimum)
    );
    assert_eq!(schedule.validate_note_value(1_000), Ok(()));
}

#[test]
fn fee_distribution_rounds_each_effective_envelope_before_aggregation() {
    let odd = Tsp2FeeDistribution::from_effective_envelope_fee_atoms(5);
    assert_eq!(odd.total_fee_atoms(), 5);
    assert_eq!(odd.burned_fee_atoms(), 2);
    assert_eq!(odd.distributable_fee_atoms(), 3);

    let even = Tsp2FeeDistribution::from_effective_envelope_fee_atoms(10);
    assert_eq!(even.burned_fee_atoms(), 5);
    assert_eq!(even.distributable_fee_atoms(), 5);

    let aggregate =
        Tsp2FeeDistribution::checked_aggregate_ordered_effective_envelope_fees([5_u128, 5])
            .unwrap();
    assert_eq!(aggregate.total_fee_atoms(), 10);
    assert_eq!(aggregate.burned_fee_atoms(), 4);
    assert_eq!(aggregate.distributable_fee_atoms(), 6);
    assert_ne!(
        aggregate.burned_fee_atoms(),
        aggregate.total_fee_atoms() / 2
    );
    assert_eq!(
        Tsp2FeeDistribution::checked_aggregate_ordered_effective_envelope_fees([u128::MAX, 1,]),
        Err(Tsp2ResourceScheduleError::ArithmeticOverflow)
    );
}

#[test]
fn usage_is_checked_for_transfer_cut_and_counter_overflow() {
    let schedule = schedule();
    assert_eq!(
        schedule.validate_transfer_usage(Tsp2ResourceUsage::new(
            101,
            80,
            40,
            200,
            101,
            2,
            2,
            recovery_bytes_per_transfer(),
        )),
        Err(Tsp2ResourceScheduleError::ResourceLimitExceeded {
            scope: "transfer",
            resource: "wire bytes",
        })
    );

    let first = Tsp2ResourceUsage::new(100, 80, 40, 200, 100, 2, 2, recovery_bytes_per_transfer());
    let aggregate = schedule
        .add_to_cut_usage(
            Tsp2ResourceUsage::new(
                900,
                720,
                360,
                1_800,
                900,
                18,
                18,
                recovery_bytes_per_transfer() * 9,
            ),
            first,
        )
        .expect("exactly fills the cut");
    assert_eq!(aggregate, cut_limits());
    assert_eq!(
        schedule.add_to_cut_usage(aggregate, first),
        Err(Tsp2ResourceScheduleError::ResourceLimitExceeded {
            scope: "cut",
            resource: "wire bytes",
        })
    );

    let overflowing = Tsp2ResourceUsage::new(u64::MAX, 1, 1, 1, u64::MAX, 1, 1, 1);
    assert_eq!(
        overflowing.checked_add(Tsp2ResourceUsage::new(1, 1, 1, 1, 1, 1, 1, 1)),
        Err(Tsp2ResourceScheduleError::ArithmeticOverflow)
    );
}

#[test]
fn descriptor_commits_the_schedule_contract() {
    let descriptor = std::str::from_utf8(TSP2_RESOURCE_SCHEDULE_DESCRIPTOR).unwrap();
    let recovery_bytes = format!(
        "recovery_bytes:per_note=(raw_capsule_bytes:{}+canonical_note_log_entry_bytes:{});tree_branch_overhead=note_appends",
        TSP2_CAPSULE_BYTES, TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES
    );

    assert!(descriptor.contains("transfer_and_cut_each"));
    assert!(descriptor.contains("per_effective_envelope_fee"));
    assert!(descriptor.contains("not=floor(batch_total/2)"));
    assert!(descriptor.contains(&recovery_bytes));
    assert!(
        descriptor.contains("fee_scope:private_statements_only;transparent_fee_rules_unchanged")
    );
    assert!(descriptor.contains("activation:rules_with_private_transfers"));
    assert_ne!(tsp2_resource_schedule_descriptor_digest(), Hash384::ZERO);
}
