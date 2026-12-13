use super::*;

#[test]
fn partial_location_deletion_and_query_floor_are_one_durable_restart_step() {
    let path = test_support::test_directory("location-partial-query-floor");
    let identity = identity();
    let store = TraiDagStore::open(&path, identity).unwrap();
    let finalized = head(identity, 1, 20);
    write_finality_marker(&store, finalized);
    let work = hash(30);
    let first = record(
        finalized,
        hash(40),
        work,
        crate::FinalizedTransactionOutcome::Applied,
    );
    let second = record(
        finalized,
        hash(41),
        work,
        crate::FinalizedTransactionOutcome::Applied,
    );
    write_records(&store, &[first, second], finalized, &[work]);
    assert_eq!(
        store
            .prune_finalized_transaction_locations_before(2, 1)
            .unwrap()
            .pruned_records(),
        1
    );
    assert_eq!(store.read_compact_history_floor().unwrap(), 2);
    assert_eq!(
        store
            .finalized_transaction_location(first.transaction_id())
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .finalized_transaction_location(second.transaction_id())
            .unwrap(),
        Some(second)
    );
    drop(store);
    let store = TraiDagStore::open(&path, identity).unwrap();
    assert_eq!(store.read_compact_history_floor().unwrap(), 2);
    assert_eq!(
        store
            .finalized_transaction_location(second.transaction_id())
            .unwrap(),
        Some(second)
    );
    assert_eq!(
        store
            .prune_finalized_transaction_locations_before(2, 1)
            .unwrap()
            .pruned_records(),
        1
    );
    assert_eq!(store.read_compact_history_floor().unwrap(), 2);
    drop(store);
    test_support::remove_test_directory(path);
}

#[test]
fn location_retirement_defers_for_install_and_durability_then_advances() {
    use std::{sync::mpsc, thread, time::Duration};

    let path = test_support::test_directory("location-retirement-priority");
    let identity = identity();
    let store = TraiDagStore::open(&path, identity).unwrap();
    let work = hash(30);
    let first_height = head(identity, 1, 21);
    let second_height = head(identity, 2, 22);
    let first = record(
        first_height,
        hash(40),
        work,
        crate::FinalizedTransactionOutcome::Applied,
    );
    let second = record(
        second_height,
        hash(41),
        work,
        crate::FinalizedTransactionOutcome::Applied,
    );
    write_finality_marker(&store, first_height);
    write_finality_marker(&store, second_height);
    write_records(&store, &[first], first_height, &[work]);
    write_records(&store, &[second], second_height, &[work]);
    let initial_floor = store.read_compact_history_floor().unwrap();
    assert!(initial_floor < 2);

    for lock in [&store.install_lock, &store.durability_lock] {
        let deferred = thread::scope(|scope| {
            let guard = lock.lock().unwrap();
            let (send, receive) = mpsc::channel();
            let store = &store;
            scope.spawn(move || {
                let _ = send.send(store.try_prune_finalized_transaction_locations_before(3, 1));
            });
            let result = receive.recv_timeout(Duration::from_secs(2));
            drop(guard);
            result
        })
        .expect("retirement must return before either lock is released")
        .unwrap();
        assert_eq!(deferred, None);
        assert_eq!(store.read_compact_history_floor().unwrap(), initial_floor);
        assert_eq!(
            store
                .finalized_transaction_location(first.transaction_id())
                .unwrap(),
            Some(first)
        );
    }

    crate::rocks::DURABILITY_TEST_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(|| {
            Err(crate::rocks::StoreError::Io(std::io::Error::other(
                "injected durability failure",
            )))
        }));
    });
    let failed = store.try_prune_finalized_transaction_locations_before(3, 1);
    assert!(matches!(
        failed,
        Err(
            crate::rocks::FinalizedTransactionLocationStoreError::Storage(
                crate::rocks::StoreError::Io(_)
            )
        )
    ));
    assert!(store.has_logged_records());
    assert_eq!(store.read_compact_history_floor().unwrap(), initial_floor);
    assert_eq!(
        store
            .finalized_transaction_location(first.transaction_id())
            .unwrap(),
        Some(first)
    );

    let removed = store
        .try_prune_finalized_transaction_locations_before(3, 1)
        .unwrap()
        .unwrap();
    assert_eq!(removed.pruned_records(), 1);
    assert!(!store.has_logged_records());
    drop(store);

    let store = TraiDagStore::open(&path, identity).unwrap();
    assert_eq!(store.read_compact_history_floor().unwrap(), 2);
    assert!(
        store
            .finalized_transaction_locations_at_height(1, None, 1)
            .unwrap()
            .records()
            .is_empty()
    );
    assert_eq!(
        store
            .finalized_transaction_location(first.transaction_id())
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .finalized_transaction_location(second.transaction_id())
            .unwrap(),
        Some(second)
    );
    assert_eq!(
        store
            .try_prune_finalized_transaction_locations_before(3, 1)
            .unwrap()
            .unwrap()
            .pruned_records(),
        1
    );
    assert_eq!(store.read_compact_history_floor().unwrap(), 3);
    drop(store);
    test_support::remove_test_directory(path);
}

fn write_head(store: &TraiDagStore, finalized: DecodedFinalizedHeadRecord) {
    let mut batch = WriteBatch::default();
    batch.put_cf(
        &store.cf(schema::CF_META).unwrap(),
        crate::rocks::install::FINALIZED_HEAD_KEY,
        finalized.encode(),
    );
    store.write_sync(batch).unwrap();
}

#[test]
fn a_prune_scanned_before_an_install_that_replaces_its_location_writes_nothing() {
    let path = test_support::test_directory("location-prune-install-race");
    let identity = identity();
    let store = TraiDagStore::open(&path, identity).unwrap();
    let transaction_id = hash(40);
    let (first_work, second_work) = (hash(30), hash(31));
    let first_height = head(identity, 1, 21);
    let second_height = head(identity, 2, 22);
    write_finality_marker(&store, first_height);
    write_finality_marker(&store, second_height);
    let weaker = record(
        first_height,
        transaction_id,
        first_work,
        crate::FinalizedTransactionOutcome::NoEffect,
    );
    write_records(&store, &[weaker], first_height, &[first_work]);
    write_head(&store, first_height);
    let initial_floor = store.read_compact_history_floor().unwrap();

    let scanned = store
        .prepare_transaction_location_prune(2, 8, None)
        .unwrap()
        .unwrap();
    let applied = record(
        second_height,
        transaction_id,
        second_work,
        crate::FinalizedTransactionOutcome::Applied,
    );
    write_records(&store, &[applied], second_height, &[second_work]);
    write_head(&store, second_height);

    assert_eq!(
        store.try_apply_transaction_location_prune(scanned).unwrap(),
        None
    );
    assert_eq!(store.read_compact_history_floor().unwrap(), initial_floor);
    assert_eq!(
        store
            .finalized_transaction_location(transaction_id)
            .unwrap(),
        Some(applied)
    );
    assert_eq!(
        store
            .finalized_transaction_locations_at_height(2, None, 8)
            .unwrap()
            .records(),
        [applied]
    );

    let scanned = store
        .prepare_transaction_location_prune(3, 8, None)
        .unwrap()
        .unwrap();
    assert_eq!(
        store
            .try_apply_transaction_location_prune(scanned)
            .unwrap()
            .unwrap()
            .pruned_records(),
        1
    );
    assert_eq!(store.read_compact_history_floor().unwrap(), 3);
    assert_eq!(
        store
            .finalized_transaction_location(transaction_id)
            .unwrap(),
        None
    );
    drop(store);
    test_support::remove_test_directory(path);
}

#[test]
fn a_prune_that_stops_at_its_limit_reports_what_is_left() {
    let path = test_support::test_directory("location-prune-complete");
    let identity = identity();
    let store = TraiDagStore::open(&path, identity).unwrap();
    let finalized = head(identity, 1, 20);
    write_finality_marker(&store, finalized);
    let work = hash(30);
    let first = record(
        finalized,
        hash(40),
        work,
        crate::FinalizedTransactionOutcome::Applied,
    );
    let second = record(
        finalized,
        hash(41),
        work,
        crate::FinalizedTransactionOutcome::Applied,
    );
    write_records(&store, &[first, second], finalized, &[work]);
    write_head(&store, finalized);

    let partial = store
        .try_prune_finalized_transaction_locations_before(2, 1)
        .unwrap()
        .unwrap();
    assert_eq!((partial.pruned_records(), partial.complete()), (1, false));
    let rest = store
        .try_prune_finalized_transaction_locations_before(2, 1)
        .unwrap()
        .unwrap();
    assert_eq!((rest.pruned_records(), rest.complete()), (1, true));
    let none = store
        .try_prune_finalized_transaction_locations_before(2, 1)
        .unwrap()
        .unwrap();
    assert_eq!((none.pruned_records(), none.complete()), (0, true));
    drop(store);
    test_support::remove_test_directory(path);
}

#[test]
fn scans_overtaken_by_installs_in_a_row_make_the_next_one_run_under_the_lock() {
    use std::sync::atomic::Ordering;

    let path = test_support::test_directory("location-prune-collisions");
    let identity = identity();
    let store = TraiDagStore::open(&path, identity).unwrap();
    let finalized = head(identity, 1, 20);
    write_finality_marker(&store, finalized);
    let work = hash(30);
    let old = record(
        finalized,
        hash(40),
        work,
        crate::FinalizedTransactionOutcome::Applied,
    );
    write_records(&store, &[old], finalized, &[work]);
    write_head(&store, finalized);

    for moved in 0..4_u8 {
        let scanned = store
            .prepare_transaction_location_prune(2, 8, None)
            .unwrap()
            .unwrap();
        write_head(&store, head(identity, 2, 50 + moved));
        assert_eq!(
            store.try_apply_transaction_location_prune(scanned).unwrap(),
            None
        );
    }
    assert_eq!(store.location_scan_collisions.load(Ordering::Acquire), 4);
    assert_eq!(
        store
            .finalized_transaction_location(old.transaction_id())
            .unwrap(),
        Some(old)
    );

    let pruned = store
        .try_prune_finalized_transaction_locations_before(2, 8)
        .unwrap()
        .unwrap();
    assert_eq!((pruned.pruned_records(), pruned.complete()), (1, true));
    assert_eq!(store.location_scan_collisions.load(Ordering::Acquire), 0);
    assert_eq!(
        store
            .finalized_transaction_location(old.transaction_id())
            .unwrap(),
        None
    );
    drop(store);
    test_support::remove_test_directory(path);
}
