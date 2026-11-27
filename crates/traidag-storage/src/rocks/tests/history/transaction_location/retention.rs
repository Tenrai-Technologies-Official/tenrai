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
