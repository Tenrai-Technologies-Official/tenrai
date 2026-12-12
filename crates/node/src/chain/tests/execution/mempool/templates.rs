use super::*;

fn stateful_transaction(marker: u32) -> WireTransaction {
    let mut input_id = [0_u8; 48];
    input_id[..4].copy_from_slice(&marker.to_be_bytes());
    let body = TransactionBody::new(
        1,
        Hash384([1; 48]),
        Hash384([2; 48]),
        TransactionType::Exit,
        1,
        1 + MAX_TRANSACTION_VALIDITY_CUTS,
        vec![OutPoint {
            transaction_id: Hash384(input_id),
            output_index: 0,
        }],
        Vec::new(),
        Some(NativeOperation::Exit {
            validator_id: Hash384([marker as u8; 48]),
            expected_owner_nonce: 0,
        }),
        transaction_limits(),
    )
    .unwrap();
    WireTransaction::new(
        body,
        vec![
            Witness::referenced([0x31; MLDSA65_SIGNATURE_BYTES]),
            Witness::referenced([0x32; MLDSA65_SIGNATURE_BYTES]),
        ],
        transaction_limits(),
    )
    .unwrap()
}

fn evidence_transaction(marker: u32) -> WireTransaction {
    let mut input_id = [0_u8; 48];
    input_id[..4].copy_from_slice(&marker.to_be_bytes());
    let body = TransactionBody::new(
        1,
        Hash384([1; 48]),
        Hash384([2; 48]),
        TransactionType::Evidence,
        1,
        1 + MAX_TRANSACTION_VALIDITY_CUTS,
        vec![OutPoint {
            transaction_id: Hash384(input_id),
            output_index: 0,
        }],
        Vec::new(),
        Some(NativeOperation::Evidence {
            evidence: EquivocationEvidence::vote(
                [1; EQUIVOCATION_VOTE_BYTES],
                [2; EQUIVOCATION_VOTE_BYTES],
            ),
        }),
        transaction_limits(),
    )
    .unwrap();
    WireTransaction::new(
        body,
        vec![Witness::referenced([0x33; MLDSA65_SIGNATURE_BYTES])],
        transaction_limits(),
    )
    .unwrap()
}

#[test]
fn the_served_index_holds_exactly_the_pooled_transactions() {
    let mut pool = pool(3);
    let index = Arc::new(ServedIndex::default());
    pool.serve_into(Arc::clone(&index));
    let id = |marker| transaction(marker).transaction_id();
    assert!(
        (1..=3).all(|marker| index.transaction(&id(marker)).is_some()),
        "what was pooled before the index came is published"
    );

    pool.release([id(1)]);
    let fourth = transaction(4);
    let bytes = fourth.canonical_bytes();
    let mass = mass_rules().transaction.mass(&fourth).unwrap();
    pool.accept_admitted(fourth, bytes.len(), mass, MempoolFee::for_test(1, mass))
        .unwrap();

    assert!(
        index.transaction(&id(1)).is_none(),
        "a released transaction leaves"
    );
    assert_eq!(
        index
            .transaction(&id(4))
            .map(|transaction| transaction.canonical_bytes()),
        Some(bytes)
    );
    assert_eq!(index.len(), (0, pool.len()));
}

fn lease_at_anchor(
    pool: &Mempool,
    held: &BTreeMap<Hash384, usize>,
    anchor: Hash384,
    now: Instant,
) -> TemplateLease {
    pool.template_book().replace_held(held);
    pool.lease_template_at(
        TemplateRequest {
            parents: &ParentSet::new(Vec::new()).unwrap(),
            limit: 10,
            body_limits: body_limits(),
            mass_rules: mass_rules(),
            scheduling: scheduling(
                template_lease_capacity(OperatingWorkProfile::testnet_100()).unwrap(),
            ),
            slot: None,
        },
        Some(anchor),
        now,
    )
    .unwrap()
}

#[test]
fn consecutive_templates_cover_distinct_available_transactions() {
    let pool = pool(20);
    let now = Instant::now();
    let held = BTreeMap::new();
    let first = lease(&pool, &held, now);
    let second = lease(&pool, &held, now);
    let first_ids = ids(&first);
    let second_ids = ids(&second);

    assert_eq!(first.body.transactions().len(), 10);
    assert_eq!(second.body.transactions().len(), 10);
    assert!(first_ids.is_disjoint(&second_ids));
    assert_ne!(first.issue, second.issue);
    assert_eq!(first_ids.union(&second_ids).count(), 20);
}

#[test]
fn the_pool_rejects_a_transaction_that_cannot_fit_in_one_work_body() {
    let mut pool = Mempool::new(4_096, 32 * 1024 * 1024, 32 * 1024 * 1024, fit());
    let transaction = transaction(1);
    let error = pool
        .accept_admitted(
            transaction.clone(),
            transaction.canonical_bytes().len(),
            96_000,
            MempoolFee::for_test(1, 96_000),
        )
        .expect_err("an unmineable transaction must not occupy the pool");
    assert!(matches!(error, MempoolError::TransactionFit));

    let error = pool
        .accept_admitted(
            transaction,
            fit().wire_bytes + 1,
            1_000,
            MempoolFee::for_test(1, 1_000),
        )
        .expect_err("a body with every parent has no room for it");
    assert!(matches!(error, MempoolError::TransactionFit));
    assert_eq!(fit().wire_bytes, 46 * 1024 - 777);
    assert_eq!(fit().mass, 95_967);
    assert!(pool.is_empty());
}

#[test]
fn the_pool_rejects_a_fee_quote_for_another_mass() {
    let mut pool = Mempool::new(4_096, 32 * 1024 * 1024, 32 * 1024 * 1024, fit());
    let transaction = transaction(2);
    let mass = mass_rules().transaction.mass(&transaction).unwrap();
    let error = pool
        .accept_admitted(
            transaction.clone(),
            transaction.canonical_bytes().len(),
            mass,
            MempoolFee::for_test(1, mass + 1),
        )
        .expect_err("the quote must describe this transaction");

    assert!(matches!(error, MempoolError::FeeMassMismatch));
    assert!(pool.is_empty());
}

#[test]
fn an_input_reservation_rejects_a_second_local_spend() {
    let mut pool = Mempool::new(4_096, 32 * 1024 * 1024, 32 * 1024 * 1024, fit());
    let first = transaction_with_input(41, 42, 1 + MAX_TRANSACTION_VALIDITY_CUTS);
    let first_mass = mass_rules().transaction.mass(&first).unwrap();
    pool.accept_admitted(
        first.clone(),
        first.canonical_bytes().len(),
        first_mass,
        MempoolFee::for_test(1, first_mass),
    )
    .unwrap();

    let second = transaction_with_input(41, 43, 1 + MAX_TRANSACTION_VALIDITY_CUTS);
    let second_mass = mass_rules().transaction.mass(&second).unwrap();
    let error = pool
        .accept_admitted(
            second.clone(),
            second.canonical_bytes().len(),
            second_mass,
            MempoolFee::for_test(1, second_mass),
        )
        .expect_err("a pooled input cannot be spent twice locally");

    assert!(matches!(error, MempoolError::InputConflict));
    assert_eq!(pool.len(), 1);
    assert_eq!(pool.get(first.transaction_id()), Some(&first));
    assert!(pool.get(second.transaction_id()).is_none());
}

#[test]
fn native_operations_require_a_current_anchor_check() {
    let mut pool = Mempool::new(4_096, 32 * 1024 * 1024, 32 * 1024 * 1024, fit());
    let transaction = stateful_transaction(41);
    let transaction_id = transaction.transaction_id();
    let mass = mass_rules().transaction.mass(&transaction).unwrap();
    let first_anchor = Hash384([0x41; 48]);
    let second_anchor = Hash384([0x42; 48]);
    pool.accept_admitted_at_anchor_with_eviction(
        transaction,
        1_024,
        mass,
        MempoolFee::for_test(1, mass),
        Some(first_anchor),
        Arrival::now(false),
    )
    .unwrap();

    let now = Instant::now();
    let held = BTreeMap::new();
    assert_eq!(
        ids(&lease_at_anchor(&pool, &held, first_anchor, now)),
        BTreeSet::from([transaction_id])
    );

    pool.invalidate_stateful_anchors();
    assert!(
        lease_at_anchor(
            &pool,
            &held,
            second_anchor,
            now + TEMPLATE_LEASE_TTL + Duration::from_nanos(1),
        )
        .body
        .transactions()
        .is_empty()
    );

    pool.validate_stateful_at([transaction_id], second_anchor);
    assert_eq!(
        ids(&lease_at_anchor(
            &pool,
            &held,
            second_anchor,
            now + (TEMPLATE_LEASE_TTL * 2) + Duration::from_nanos(1),
        )),
        BTreeSet::from([transaction_id])
    );
}

#[test]
fn higher_fee_native_operations_can_replace_the_verification_budget() {
    let mut pool = Mempool::new(4_096, 32 * 1024 * 1024, 32 * 1024 * 1024, fit());
    let anchor = Hash384([0x51; 48]);
    let count = usize::try_from(MAX_STATEFUL_SIGNATURE_CHECKS / 2).unwrap();
    for marker in 1..=count {
        let transaction = stateful_transaction(u32::try_from(marker).unwrap());
        let mass = mass_rules().transaction.mass(&transaction).unwrap();
        pool.accept_admitted_at_anchor_with_eviction(
            transaction,
            1_024,
            mass,
            MempoolFee::for_test(1, mass),
            Some(anchor),
            Arrival::now(false),
        )
        .unwrap();
    }

    let low_fee = stateful_transaction(200);
    let mass = mass_rules().transaction.mass(&low_fee).unwrap();
    assert!(matches!(
        pool.accept_admitted_at_anchor_with_eviction(
            low_fee,
            1_024,
            mass,
            MempoolFee::for_test(1, mass),
            Some(anchor),
            Arrival::now(false),
        ),
        Err(MempoolError::StatefulCapacity)
    ));

    let higher_fee = stateful_transaction(201);
    let higher_id = higher_fee.transaction_id();
    let admission = pool
        .accept_admitted_at_anchor_with_eviction(
            higher_fee,
            1_024,
            mass,
            MempoolFee::for_test(2, mass),
            Some(anchor),
            Arrival::now(false),
        )
        .unwrap();
    assert_eq!(admission.evicted().count(), 1);
    assert!(pool.get(higher_id).is_some());
    assert_eq!(
        pool.stateful_signature_checks,
        MAX_STATEFUL_SIGNATURE_CHECKS
    );
}

#[test]
fn evidence_uses_the_native_operation_verification_budget() {
    let mut pool = Mempool::new(4_096, 32 * 1024 * 1024, 32 * 1024 * 1024, fit());
    let anchor = Hash384([0x52; 48]);
    let count = usize::try_from(MAX_STATEFUL_SIGNATURE_CHECKS / 3).unwrap();
    for marker in 1..=count {
        let transaction = evidence_transaction(u32::try_from(marker).unwrap());
        let wire_bytes = transaction.canonical_bytes().len();
        let mass = mass_rules().transaction.mass(&transaction).unwrap();
        pool.accept_admitted_at_anchor_with_eviction(
            transaction,
            wire_bytes,
            mass,
            MempoolFee::for_test(1, mass),
            Some(anchor),
            Arrival::now(false),
        )
        .unwrap();
    }

    let low_fee = evidence_transaction(200);
    let low_fee_wire_bytes = low_fee.canonical_bytes().len();
    let mass = mass_rules().transaction.mass(&low_fee).unwrap();
    assert!(matches!(
        pool.accept_admitted_at_anchor_with_eviction(
            low_fee,
            low_fee_wire_bytes,
            mass,
            MempoolFee::for_test(1, mass),
            Some(anchor),
            Arrival::now(false),
        ),
        Err(MempoolError::StatefulCapacity)
    ));

    let higher_fee = evidence_transaction(201);
    let higher_fee_wire_bytes = higher_fee.canonical_bytes().len();
    let admission = pool
        .accept_admitted_at_anchor_with_eviction(
            higher_fee,
            higher_fee_wire_bytes,
            mass,
            MempoolFee::for_test(2, mass),
            Some(anchor),
            Arrival::now(false),
        )
        .unwrap();
    assert_eq!(admission.evicted().count(), 1);
    assert_eq!(
        pool.stateful_signature_checks,
        u32::try_from(count * 3).unwrap()
    );
}

#[test]
fn a_template_carries_one_evidence_transaction() {
    let mut pool = Mempool::new(4_096, 32 * 1024 * 1024, 32 * 1024 * 1024, fit());
    let anchor = Hash384([0x53; 48]);
    for marker in 1..=3 {
        let transaction = evidence_transaction(marker);
        let wire_bytes = transaction.canonical_bytes().len();
        let mass = mass_rules().transaction.mass(&transaction).unwrap();
        pool.accept_admitted_at_anchor_with_eviction(
            transaction,
            wire_bytes,
            mass,
            MempoolFee::for_test(1, mass),
            Some(anchor),
            Arrival::now(true),
        )
        .unwrap();
    }

    let lease = lease_at_anchor(&pool, &BTreeMap::new(), anchor, Instant::now());

    assert_eq!(
        lease.body.transactions().len(),
        1,
        "the other reports wait for later blocks"
    );
}

fn assert_cut_template_coverage(work_blocks: usize) {
    let pool = pool(work_blocks * 10);
    let now = Instant::now();
    let held = BTreeMap::new();
    let mut covered = BTreeSet::new();
    for _ in 0..work_blocks {
        let template = lease(&pool, &held, now);
        assert_eq!(template.body.transactions().len(), 10);
        covered.extend(ids(&template));
    }
    assert_eq!(covered.len(), work_blocks * 10);
}

#[test]
fn the_scheduler_covers_the_mainnet_cut_target() {
    assert_cut_template_coverage(125);
}

#[test]
fn the_scheduler_covers_the_testnet100_cut_target() {
    assert_cut_template_coverage(150);
}

#[test]
fn the_pool_holds_thirty_seconds_of_the_target_rate() {
    let capacity = |profile: OperatingWorkProfile| {
        pool_capacity(
            profile,
            template_window_capacity(profile, 10, 46 * 1024, 96_000).unwrap(),
        )
        .unwrap()
    };
    assert_eq!(
        capacity(OperatingWorkProfile::release()),
        PoolCapacity {
            entries: 15_000,
            wire_bytes: 61_440_000,
            mass: 61_440_000,
        }
    );
    assert_eq!(
        capacity(OperatingWorkProfile::testnet_100()),
        PoolCapacity {
            entries: 30_000,
            wire_bytes: 122_880_000,
            mass: 122_880_000,
        }
    );
}

#[test]
fn the_pool_finds_what_it_owes_a_lock_until_the_payment_leaves() {
    let mut pool = pool(0);
    let first = admit_with_fee(&mut pool, 5, 1);
    let second = admit_with_fee(&mut pool, 261, 1);
    let other = admit_with_fee(&mut pool, 6, 1);
    let owed = SpendLock::key_mldsa65([6; 40]).unwrap();

    assert_eq!(pool.paying([&owed]), BTreeSet::from([first, second]));
    pool.release([first]);
    assert_eq!(pool.paying([&owed]), BTreeSet::from([second]));
    pool.release([second, other]);
    assert!(pool.paying([&owed]).is_empty());
    assert!(pool.paying.is_empty());
}

#[test]
fn the_sample_window_covers_two_cuts_of_transactions() {
    assert_eq!(
        template_sample_window(OperatingWorkProfile::release()).unwrap(),
        2_500
    );
    assert_eq!(
        template_sample_window(OperatingWorkProfile::testnet_100()).unwrap(),
        3_000
    );
}

#[test]
fn lease_capacity_tracks_the_activated_work_rate() {
    assert_eq!(
        template_lease_capacity(OperatingWorkProfile::release()).unwrap(),
        250
    );
    assert_eq!(
        template_lease_capacity(OperatingWorkProfile::testnet_100()).unwrap(),
        500
    );
}

#[test]
fn pool_capacity_covers_a_full_template_window() {
    assert_eq!(
        template_window_capacity(OperatingWorkProfile::release(), 10, 46 * 1024, 96_000).unwrap(),
        TemplateWindowCapacity {
            entries: 2_500,
            wire_bytes: 11_776_000,
            mass: 24_000_000,
        }
    );
    assert_eq!(
        template_window_capacity(OperatingWorkProfile::testnet_100(), 10, 46 * 1024, 96_000,)
            .unwrap(),
        TemplateWindowCapacity {
            entries: 5_000,
            wire_bytes: 23_552_000,
            mass: 48_000_000,
        }
    );
}

#[test]
fn scheduler_backpressure_keeps_all_unexpired_testnet100_assignments() {
    let now = Instant::now();
    let held = BTreeMap::new();
    let capacity = template_lease_capacity(OperatingWorkProfile::testnet_100()).unwrap();
    let transaction_count = capacity * 10;
    let pool = pool(transaction_count + 1);
    let wire_bytes = pool.wire_bytes();
    let mass = pool.mass();
    let mut assigned = BTreeSet::new();

    for _ in 0..capacity {
        let lease = lease_with_capacity(&pool, &held, capacity, 10, now);
        assert_eq!(lease.body.transactions().len(), 10);
        for transaction in lease.body.transactions() {
            assert!(assigned.insert(transaction.transaction_id()));
        }
    }

    pool.template_book().replace_held(&held);
    let overflow = pool
        .lease_template_at(
            TemplateRequest {
                parents: &ParentSet::new(Vec::new()).unwrap(),
                limit: 10,
                body_limits: body_limits(),
                mass_rules: mass_rules(),
                scheduling: scheduling(capacity),
                slot: None,
            },
            None,
            now,
        )
        .expect("a full lease window still hands out work");
    assert!(overflow.body.transactions().is_empty());
    assert_eq!(pool.len(), transaction_count + 1);
    assert_eq!(pool.wire_bytes(), wire_bytes);
    assert_eq!(pool.mass(), mass);

    let templates = pool.templates.lock().unwrap();
    assert_eq!(templates.active.len(), capacity);
    assert_eq!(templates.assigned.len(), transaction_count);
    assert_eq!(
        templates.assigned.keys().copied().collect::<BTreeSet<_>>(),
        assigned
    );
}

#[test]
fn an_expired_template_releases_its_unmined_selection() {
    let pool = pool(1);
    let now = Instant::now();
    let held = BTreeMap::new();
    let first = lease(&pool, &held, now);
    assert_eq!(first.body.transactions().len(), 1);
    assert!(lease(&pool, &held, now).body.transactions().is_empty());
    assert_eq!(
        lease(
            &pool,
            &held,
            now + TEMPLATE_LEASE_TTL + Duration::from_nanos(1)
        )
        .body
        .transactions()
        .len(),
        1
    );
}

#[test]
fn held_work_remains_excluded_after_its_template_lease_expires() {
    let pool = pool(1);
    let now = Instant::now();
    let first = lease(&pool, &BTreeMap::new(), now);
    let id = first.body.transactions()[0].transaction_id();
    let held = BTreeMap::from([(id, 1_usize)]);

    assert!(
        lease(
            &pool,
            &held,
            now + TEMPLATE_LEASE_TTL + Duration::from_nanos(1),
        )
        .body
        .transactions()
        .is_empty()
    );
}

#[test]
fn releasing_a_finalized_transaction_clears_its_template_assignment() {
    let mut pool = pool(1);
    let now = Instant::now();
    let first = lease(&pool, &BTreeMap::new(), now);
    let id = first.body.transactions()[0].transaction_id();
    pool.release([id]);

    assert!(
        lease(&pool, &BTreeMap::new(), now)
            .body
            .transactions()
            .is_empty()
    );
}
