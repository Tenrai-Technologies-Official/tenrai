use super::*;

#[test]
fn expiry_releases_local_inputs_and_pool_accounting() {
    let mut pool = Mempool::new(4_096, 32 * 1024 * 1024, 32 * 1024 * 1024, fit());
    let transaction = transaction_until(19, 10);
    let transaction_id = transaction.transaction_id();
    let bytes = transaction.canonical_bytes();
    let mass = mass_rules().transaction.mass(&transaction).unwrap();
    pool.accept_admitted(
        transaction,
        bytes.len(),
        mass,
        MempoolFee::for_test(1, mass),
    )
    .unwrap();

    assert_eq!(pool.expire_at(10), Vec::<Hash384>::new());
    assert_eq!(pool.expire_at(11), vec![transaction_id]);
    assert!(pool.is_empty());
    assert_eq!(pool.wire_bytes(), 0);
    assert_eq!(pool.mass(), 0);
    assert!(pool.priority.is_empty());
}

#[test]
fn finalized_input_eviction_releases_the_local_conflict_and_its_lease() {
    let mut pool = Mempool::new(4_096, 32 * 1024 * 1024, 32 * 1024 * 1024, fit());
    let transaction = transaction(23);
    let transaction_id = transaction.transaction_id();
    let consumed_inputs = transaction.body().inputs().iter().copied().collect();
    let bytes = transaction.canonical_bytes();
    let mass = mass_rules().transaction.mass(&transaction).unwrap();
    pool.accept_admitted(
        transaction,
        bytes.len(),
        mass,
        MempoolFee::for_test(1, mass),
    )
    .unwrap();
    let lease = lease(&pool, &BTreeMap::new(), Instant::now());
    assert_eq!(lease.body.transactions().len(), 1);

    assert_eq!(
        pool.remove_conflicting_inputs(&consumed_inputs),
        vec![transaction_id]
    );
    assert!(pool.is_empty());
    let templates = pool.templates.lock().unwrap();
    assert!(templates.assigned.is_empty());
}

#[test]
fn a_higher_fee_density_wins_template_selection() {
    let mut pool = Mempool::new(16, 1_000_000, 1_000_000, fit());
    let lower = admit_with_fee(&mut pool, 71, 100);
    let higher = admit_with_fee(&mut pool, 72, 101);
    let lease = lease(&pool, &BTreeMap::new(), Instant::now());

    let ids = lease
        .body
        .transactions()
        .iter()
        .map(WireTransaction::transaction_id)
        .collect::<Vec<_>>();
    assert_eq!(ids, vec![higher, lower]);
}

#[test]
fn equal_fee_density_preserves_arrival_order() {
    let mut pool = Mempool::new(16, 1_000_000, 1_000_000, fit());
    let first = admit_with_fee(&mut pool, 81, 100);
    let second = admit_with_fee(&mut pool, 82, 100);
    let lease = lease(&pool, &BTreeMap::new(), Instant::now());

    let ids = lease
        .body
        .transactions()
        .iter()
        .map(WireTransaction::transaction_id)
        .collect::<Vec<_>>();
    assert_eq!(ids, vec![first, second]);
}

#[test]
fn fee_density_comparison_does_not_truncate_large_products() {
    let high = PoolPriority::new(MempoolFee::for_test(u128::MAX, 1), 0, Hash384([1; 48]));
    let low = PoolPriority::new(
        MempoolFee::for_test(u128::MAX, u64::MAX),
        1,
        Hash384([2; 48]),
    );

    assert_eq!(high.cmp(&low), std::cmp::Ordering::Less);
    assert_eq!(low.cmp(&high), std::cmp::Ordering::Greater);
}

#[test]
fn releasing_a_transaction_removes_its_fee_priority() {
    let mut pool = Mempool::new(16, 1_000_000, 1_000_000, fit());
    let higher = admit_with_fee(&mut pool, 91, 101);
    let lower = admit_with_fee(&mut pool, 92, 100);
    pool.release([higher]);
    assert_eq!(pool.priority.len(), 1);

    let lease = lease(&pool, &BTreeMap::new(), Instant::now());
    assert_eq!(
        lease
            .body
            .transactions()
            .iter()
            .map(WireTransaction::transaction_id)
            .collect::<Vec<_>>(),
        vec![lower]
    );
}

#[test]
fn a_higher_fee_transaction_evicts_enough_lower_fee_entries() {
    let first = transaction(101);
    let second = transaction(102);
    let third = transaction(103);
    let larger = transaction_with_input_and_payload(
        104,
        104,
        1 + MAX_TRANSACTION_VALIDITY_CUTS,
        OpaquePayload::new(vec![0xA5; 512]).unwrap(),
    );
    let first_bytes = first.canonical_bytes();
    let second_bytes = second.canonical_bytes();
    let third_bytes = third.canonical_bytes();
    let larger_bytes = larger.canonical_bytes();
    assert!(larger_bytes.len() > first_bytes.len());

    let mut pool = Mempool::new(3, first_bytes.len() * 3, 1_000_000, fit());
    let first_mass = mass_rules().transaction.mass(&first).unwrap();
    let second_mass = mass_rules().transaction.mass(&second).unwrap();
    let third_mass = mass_rules().transaction.mass(&third).unwrap();
    let larger_mass = mass_rules().transaction.mass(&larger).unwrap();
    let first_id = first.transaction_id();
    let second_id = second.transaction_id();
    let third_id = third.transaction_id();
    let larger_id = larger.transaction_id();
    pool.accept_admitted(
        first,
        first_bytes.len(),
        first_mass,
        MempoolFee::for_test(1, first_mass),
    )
    .unwrap();
    pool.accept_admitted(
        second,
        second_bytes.len(),
        second_mass,
        MempoolFee::for_test(2, second_mass),
    )
    .unwrap();
    pool.accept_admitted(
        third,
        third_bytes.len(),
        third_mass,
        MempoolFee::for_test(3, third_mass),
    )
    .unwrap();

    let admission = pool
        .accept_admitted_with_eviction(
            larger,
            larger_bytes.len(),
            larger_mass,
            MempoolFee::for_test(10, larger_mass),
        )
        .unwrap();

    assert_eq!(admission.transaction_id(), larger_id);
    assert_eq!(
        admission.evicted().collect::<Vec<_>>(),
        vec![first_id, second_id]
    );
    assert!(pool.get(first_id).is_none());
    assert!(pool.get(second_id).is_none());
    assert!(pool.get(third_id).is_some());
    assert!(pool.get(larger_id).is_some());
    assert_eq!(pool.len(), 2);
    assert_eq!(pool.wire_bytes(), third_bytes.len() + larger_bytes.len());
    assert_eq!(pool.mass(), third_mass + larger_mass);
}

#[test]
fn a_full_pool_still_validates_a_candidate_but_requires_a_strictly_better_fee() {
    let mut pool = Mempool::new(1, 1_000_000, 1_000_000, fit());
    let resident = transaction(111);
    let candidate = transaction(112);
    let resident_id = resident.transaction_id();
    let resident_bytes = resident.canonical_bytes();
    let candidate_bytes = candidate.canonical_bytes();
    let resident_mass = mass_rules().transaction.mass(&resident).unwrap();
    let candidate_mass = mass_rules().transaction.mass(&candidate).unwrap();
    pool.accept_admitted(
        resident,
        resident_bytes.len(),
        resident_mass,
        MempoolFee::for_test(5, resident_mass),
    )
    .unwrap();

    assert!(
        pool.preflight(&candidate, candidate_bytes.len(), candidate_mass)
            .is_ok()
    );
    let error = pool
        .accept_admitted_with_eviction(
            candidate,
            candidate_bytes.len(),
            candidate_mass,
            MempoolFee::for_test(5, candidate_mass),
        )
        .expect_err("equal fee density must not churn a full pool");
    assert!(matches!(error, MempoolError::Full));
    assert_eq!(pool.len(), 1);
    assert!(pool.get(resident_id).is_some());
}

#[test]
fn fee_replacement_never_evicts_a_transaction_in_an_active_template() {
    let mut pool = Mempool::new(1, 1_000_000, 1_000_000, fit());
    let resident = transaction(121);
    let candidate = transaction(122);
    let resident_id = resident.transaction_id();
    let resident_bytes = resident.canonical_bytes();
    let candidate_bytes = candidate.canonical_bytes();
    let resident_mass = mass_rules().transaction.mass(&resident).unwrap();
    let candidate_mass = mass_rules().transaction.mass(&candidate).unwrap();
    pool.accept_admitted(
        resident,
        resident_bytes.len(),
        resident_mass,
        MempoolFee::for_test(1, resident_mass),
    )
    .unwrap();
    let lease = lease(&pool, &BTreeMap::new(), Instant::now());
    assert_eq!(ids(&lease), BTreeSet::from([resident_id]));

    let error = pool
        .accept_admitted_with_eviction(
            candidate,
            candidate_bytes.len(),
            candidate_mass,
            MempoolFee::for_test(10, candidate_mass),
        )
        .expect_err("a leased transaction stays available to its issued template");
    assert!(matches!(error, MempoolError::Full));
    assert_eq!(pool.len(), 1);
    assert!(pool.get(resident_id).is_some());
    assert_eq!(ids(&lease), BTreeSet::from([resident_id]));
}

#[test]
fn no_template_can_reserve_what_an_admission_evicts_before_it_leaves() {
    let mut pool = Mempool::new(1, 1_000_000, 1_000_000, fit());
    let resident = transaction(141);
    let candidate = transaction(142);
    let resident_id = resident.transaction_id();
    let candidate_id = candidate.transaction_id();
    let resident_bytes = resident.canonical_bytes();
    let candidate_bytes = candidate.canonical_bytes();
    let resident_mass = mass_rules().transaction.mass(&resident).unwrap();
    let candidate_mass = mass_rules().transaction.mass(&candidate).unwrap();
    pool.accept_admitted(
        resident,
        resident_bytes.len(),
        resident_mass,
        MempoolFee::for_test(1, resident_mass),
    )
    .unwrap();
    let book = pool.template_book();
    let held = std::rc::Rc::new(std::cell::Cell::new(None));
    {
        let held = std::rc::Rc::clone(&held);
        let book = book.clone();
        between_eviction_and_removal_for_test(move || held.set(Some(book.is_held_for_test())));
    }

    pool.accept_admitted_with_eviction(
        candidate,
        candidate_bytes.len(),
        candidate_mass,
        MempoolFee::for_test(10, candidate_mass),
    )
    .unwrap();
    assert_eq!(
        held.get(),
        Some(true),
        "a template could reserve the evicted transaction before it left"
    );
    assert!(pool.get(resident_id).is_none());
    let lease = lease(&pool, &BTreeMap::new(), Instant::now());
    assert_eq!(ids(&lease), BTreeSet::from([candidate_id]));
}

#[test]
fn fee_replacement_never_replaces_a_reserved_input() {
    let mut pool = Mempool::new(1, 1_000_000, 1_000_000, fit());
    let resident = transaction_with_input(131, 131, 1 + MAX_TRANSACTION_VALIDITY_CUTS);
    let candidate = transaction_with_input(131, 132, 1 + MAX_TRANSACTION_VALIDITY_CUTS);
    let resident_id = resident.transaction_id();
    let resident_bytes = resident.canonical_bytes();
    let candidate_bytes = candidate.canonical_bytes();
    let resident_mass = mass_rules().transaction.mass(&resident).unwrap();
    let candidate_mass = mass_rules().transaction.mass(&candidate).unwrap();
    pool.accept_admitted(
        resident,
        resident_bytes.len(),
        resident_mass,
        MempoolFee::for_test(1, resident_mass),
    )
    .unwrap();

    let error = pool
        .accept_admitted_with_eviction(
            candidate,
            candidate_bytes.len(),
            candidate_mass,
            MempoolFee::for_test(100, candidate_mass),
        )
        .expect_err("fee replacement cannot create a local double spend");
    assert!(matches!(error, MempoolError::InputConflict));
    assert_eq!(pool.len(), 1);
    assert!(pool.get(resident_id).is_some());
}

fn seeded_pool(count: usize, seed: u64) -> Mempool {
    let pool = pool(count);
    pool.templates.lock().unwrap().random = SplitMix(seed);
    pool
}

pub(super) fn admit_arrived(
    pool: &mut Mempool,
    marker: u32,
    fee_level: u128,
    arrival: Arrival,
) -> Hash384 {
    let transaction = transaction(marker);
    let bytes = transaction.canonical_bytes();
    let mass = mass_rules().transaction.mass(&transaction).unwrap();
    pool.accept_admitted_at_anchor_with_eviction(
        transaction,
        bytes.len(),
        mass,
        MempoolFee::for_test(fee_level * u128::from(mass), mass),
        None,
        arrival,
    )
    .unwrap()
    .transaction_id()
}

pub(super) fn arrivals(
    pool: &mut Mempool,
    markers: std::ops::RangeInclusive<u32>,
    fee_level: u128,
    arrival: Arrival,
) -> BTreeSet<Hash384> {
    markers
        .map(|marker| admit_arrived(pool, marker, fee_level, arrival))
        .collect()
}

#[test]
fn a_template_takes_what_was_submitted_here_before_young_relayed_transactions() {
    let mut pool = Mempool::new(4_096, 32 * 1024 * 1024, 32 * 1024 * 1024, fit());
    let now = Instant::now();
    let relayed = arrivals(
        &mut pool,
        1..=20,
        1,
        Arrival {
            at: now,
            submitted_here: false,
        },
    );
    let local = arrivals(
        &mut pool,
        21..=30,
        1,
        Arrival {
            at: now,
            submitted_here: true,
        },
    );

    let chosen = ids(&lease(&pool, &BTreeMap::new(), now));
    assert_eq!(chosen, local, "relayed transactions arrived first but wait");
    assert!(chosen.is_disjoint(&relayed));
}

#[test]
fn a_relayed_transaction_waits_behind_local_ones_for_four_cut_intervals() {
    let interval = OperatingWorkProfile::testnet_100()
        .rate()
        .target_cut_interval_millis();
    let wait = scheduling(8).relayed_wait;
    assert_eq!(wait, Duration::from_millis(4 * u64::from(interval)));

    let mut pool = Mempool::new(4_096, 32 * 1024 * 1024, 32 * 1024 * 1024, fit());
    let now = Instant::now();
    let almost = now
        .checked_sub(wait.checked_sub(Duration::from_millis(1)).unwrap())
        .unwrap();
    let relayed = arrivals(
        &mut pool,
        1..=10,
        1,
        Arrival {
            at: almost,
            submitted_here: false,
        },
    );
    let local = arrivals(
        &mut pool,
        11..=20,
        1,
        Arrival {
            at: now,
            submitted_here: true,
        },
    );

    let chosen = ids(&lease(&pool, &BTreeMap::new(), now));
    assert_eq!(chosen, local);
    assert!(chosen.is_disjoint(&relayed));
}

#[test]
fn a_relayed_transaction_competes_equally_once_it_waited() {
    let mut pool = Mempool::new(4_096, 32 * 1024 * 1024, 32 * 1024 * 1024, fit());
    pool.templates.lock().unwrap().random = SplitMix(7);
    let now = Instant::now();
    let waited = now.checked_sub(scheduling(8).relayed_wait).unwrap();
    let relayed = arrivals(
        &mut pool,
        1..=10,
        1,
        Arrival {
            at: waited,
            submitted_here: false,
        },
    );
    let local = arrivals(
        &mut pool,
        11..=20,
        1,
        Arrival {
            at: now,
            submitted_here: true,
        },
    );

    let chosen = ids(&lease(&pool, &BTreeMap::new(), now));
    assert_eq!(chosen.len(), 10);
    assert!(
        !chosen.is_disjoint(&relayed),
        "waited relayed transactions are drawn too"
    );
    assert!(!chosen.is_disjoint(&local));
}

#[test]
fn a_persistent_local_backlog_does_not_hold_a_relayed_transaction_forever() {
    let mut pool = Mempool::new(4_096, 32 * 1024 * 1024, 32 * 1024 * 1024, fit());
    pool.templates.lock().unwrap().random = SplitMix(7);
    let now = Instant::now();
    let wait = scheduling(8).relayed_wait;
    let relayed = arrivals(
        &mut pool,
        1..=10,
        1,
        Arrival {
            at: now.checked_sub(wait).unwrap(),
            submitted_here: false,
        },
    );
    let local = arrivals(
        &mut pool,
        11..=20,
        1,
        Arrival {
            at: now
                .checked_sub(wait.checked_add(Duration::from_secs(1)).unwrap())
                .unwrap(),
            submitted_here: true,
        },
    );

    let chosen = ids(&lease(&pool, &BTreeMap::new(), now));
    assert_eq!(chosen.len(), 10);
    assert!(
        !chosen.is_disjoint(&relayed),
        "the relay becomes eligible after its own wait interval"
    );
    assert!(
        !chosen.is_disjoint(&local),
        "local transactions still compete within the fee level"
    );
}

#[test]
fn young_relayed_transactions_fill_the_rest_and_a_higher_fee_level_comes_first() {
    let mut pool = Mempool::new(4_096, 32 * 1024 * 1024, 32 * 1024 * 1024, fit());
    let now = Instant::now();
    let young = Arrival {
        at: now,
        submitted_here: false,
    };
    let higher = arrivals(&mut pool, 1..=2, 5, young);
    let relayed = arrivals(&mut pool, 3..=7, 1, young);
    let local = arrivals(
        &mut pool,
        8..=10,
        1,
        Arrival {
            at: now,
            submitted_here: true,
        },
    );

    let first = ids(&lease_with_capacity(&pool, &BTreeMap::new(), 8, 6, now));
    assert!(
        first.is_superset(&higher),
        "a higher fee level is never deferred"
    );
    assert!(first.is_superset(&local));
    assert_eq!(first.intersection(&relayed).count(), 1);
    assert_eq!(
        ids(&lease_with_capacity(&pool, &BTreeMap::new(), 8, 10, now)),
        relayed.difference(&first).copied().collect::<BTreeSet<_>>(),
        "young relayed transactions are not held back when nothing else waits"
    );
}

#[test]
fn templates_of_two_nodes_carry_different_transactions() {
    let first = seeded_pool(2_500, 1);
    let second = seeded_pool(2_500, 2);
    let now = Instant::now();
    let held = BTreeMap::new();
    let mut first_ids = BTreeSet::new();
    let mut second_ids = BTreeSet::new();
    for _ in 0..20 {
        first_ids.extend(ids(&lease(&first, &held, now)));
        second_ids.extend(ids(&lease(&second, &held, now)));
    }

    assert_eq!(first_ids.len(), 200);
    assert_eq!(second_ids.len(), 200);
    let shared = first_ids.intersection(&second_ids).count();
    assert!(
        shared < 50,
        "{shared} of 200 transactions picked by both nodes"
    );
}

#[test]
fn a_template_draws_only_from_the_oldest_candidates() {
    let pool = seeded_pool(100, 3);
    let oldest = pool
        .by_priority()
        .take(20)
        .map(|entry| entry.transaction_id)
        .collect::<BTreeSet<_>>();
    pool.template_book().replace_held(&BTreeMap::new());
    let lease = pool
        .lease_template_at(
            TemplateRequest {
                parents: &ParentSet::new(Vec::new()).unwrap(),
                limit: 10,
                body_limits: body_limits(),
                mass_rules: mass_rules(),
                scheduling: TemplateScheduling {
                    sample: 20,
                    ..scheduling(8)
                },
                slot: None,
            },
            None,
            Instant::now(),
        )
        .unwrap();

    assert_eq!(lease.body.transactions().len(), 10);
    assert!(ids(&lease).is_subset(&oldest));
}

#[test]
fn a_higher_fee_rate_fills_a_template_first() {
    let mut pool = Mempool::new(4_096, 32 * 1024 * 1024, 32 * 1024 * 1024, fit());
    for marker in 1..=50 {
        admit_at_density(&mut pool, marker, 2);
    }
    let priority = (51..=53)
        .map(|marker| admit_at_density(&mut pool, marker, 3))
        .collect::<Vec<_>>();
    let lease = lease(&pool, &BTreeMap::new(), Instant::now());

    assert_eq!(lease.body.transactions().len(), 10);
    let first = lease
        .body
        .transactions()
        .iter()
        .take(3)
        .map(WireTransaction::transaction_id)
        .collect::<Vec<_>>();
    assert_eq!(first, priority);
}

fn admit_at_density(pool: &mut Mempool, marker: u32, per_mass: u128) -> Hash384 {
    let transaction = transaction(marker);
    let mass = mass_rules().transaction.mass(&transaction).unwrap();
    admit_with_fee(pool, marker, per_mass * u128::from(mass))
}

#[test]
fn a_mass_rule_upgrade_evicts_lowest_new_priorities_and_their_leases_to_keep_the_pool_bounded() {
    let transactions = [transaction(201), transaction(202), transaction(203)];
    let mass = mass_rules().transaction.mass(&transactions[0]).unwrap();
    let mut pool = Mempool::new(16, 1_000_000, mass * 4, fit());
    let mut ids = Vec::new();
    for (index, transaction) in transactions.into_iter().enumerate() {
        let bytes = transaction.canonical_bytes().len();
        ids.push(
            pool.accept_admitted(
                transaction,
                bytes,
                mass,
                MempoolFee::for_test(1_000_000 * (index as u128 + 1), mass),
            )
            .unwrap(),
        );
    }
    let issued = lease(&pool, &BTreeMap::new(), Instant::now());
    assert_eq!(issued.body.transactions().len(), 3);
    assert_eq!(pool.enter_rules(fit(), |_, _| Some(mass * 2)), vec![ids[0]]);
    assert_eq!(pool.len(), 2);
    assert_eq!(pool.mass(), mass * 4);
    assert!(pool.get(ids[0]).is_none());
    assert!(pool.get(ids[1]).is_some());
    assert!(pool.get(ids[2]).is_some());
    assert!(!pool.reserved_inputs.values().any(|id| *id == ids[0]));
    assert!(
        !pool
            .templates
            .lock()
            .unwrap()
            .assigned
            .contains_key(&ids[0])
    );
    assert_eq!(pool.priority.len(), 2);
}

#[test]
fn repricing_a_pool_above_u64_never_saturates_or_undercounts_its_retained_mass() {
    let unlimited_fit = TransactionFit {
        wire_bytes: 1_000_000,
        mass: u64::MAX,
    };
    let mut pool = Mempool::new(16, 1_000_000, u64::MAX, unlimited_fit);
    let mut ids = Vec::new();
    for marker in 211..=213 {
        let transaction = transaction(marker);
        let bytes = transaction.canonical_bytes().len();
        ids.push(
            pool.accept_admitted(
                transaction,
                bytes,
                1,
                MempoolFee::for_test(u128::from(marker), 1),
            )
            .unwrap(),
        );
    }
    let repriced_mass = u64::MAX / 2 + 1;
    assert_eq!(
        pool.enter_rules(unlimited_fit, |_, _| Some(repriced_mass)),
        vec![ids[0], ids[1]]
    );
    assert_eq!(pool.len(), 1);
    assert_eq!(pool.mass(), repriced_mass);
    assert!(pool.get(ids[2]).is_some());
    assert_eq!(
        pool.entries
            .values()
            .map(|entry| u128::from(entry.mass))
            .sum::<u128>(),
        u128::from(pool.mass())
    );
}

#[test]
fn a_rule_reprice_with_zero_mass_releases_the_entry_and_its_reservation() {
    let mut pool = Mempool::new(16, 1_000_000, 1_000_000, fit());
    let id = admit_with_fee(&mut pool, 221, 1_000_000);
    assert_eq!(pool.enter_rules(fit(), |_, _| Some(0)), vec![id]);
    assert!(pool.is_empty());
    assert_eq!(pool.mass(), 0);
    assert_eq!(pool.wire_bytes(), 0);
    assert!(pool.reserved_inputs.is_empty());
    assert!(pool.priority.is_empty());
}
