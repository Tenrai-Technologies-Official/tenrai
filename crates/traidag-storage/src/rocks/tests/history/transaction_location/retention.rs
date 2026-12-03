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
