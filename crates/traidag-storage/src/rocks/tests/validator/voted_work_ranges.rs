//! A prune deletes only heights no earlier prune covered, so its range never overlaps another one,
//! and a store that kept no work since deletes no range at all.
use super::{TraiDagStore, VotedWorkError, hash, schema, usage, work};
use crate::rocks::test_support::{remove_test_directory, test_directory};
use tenrai_traidag::GenesisDescriptor;

/// Every node that does not validate keeps no voted work and still prunes at each installed cut.
#[test]
fn a_store_without_voted_work_writes_no_range_deletion_when_it_prunes() {
    let path = test_directory("voted-work-no-ranges");
    let profile = super::super::epoch_snapshot_tests::profile();
    let genesis = GenesisDescriptor::new(profile, hash(5), hash(6), hash(7)).unwrap();
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    for height in 1..=64 {
        store.prune_voted_work(height).unwrap();
    }
    let column = store.cf(schema::CF_WORK_LOCAL).unwrap();
    let entries = store
        .db
        .property_int_value_cf(&column, "rocksdb.num-entries-active-mem-table")
        .unwrap();
    assert_eq!(
        entries,
        Some(0),
        "nothing was written to the custody column"
    );
    let work = work(profile, 90);
    assert!(matches!(
        store.record_voted_work(64, [(&work.0, &work.1)]),
        Err(VotedWorkError::ClosedHeight)
    ));
    drop(column);
    drop(store);
    remove_test_directory(path);
}

/// No writer can put a row below the closed height. One planted there shows where the next range
/// starts: past the closed height, clear of the range that closed it.
#[test]
fn a_prune_deletes_only_the_heights_past_the_closed_one() {
    let path = test_directory("voted-work-disjoint-ranges");
    let profile = super::super::epoch_snapshot_tests::profile();
    let genesis = GenesisDescriptor::new(profile, hash(5), hash(6), hash(7)).unwrap();
    let limits = profile.execution_rules().work_body();
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    let work = work(profile, 91);
    store.record_voted_work(3, [(&work.0, &work.1)]).unwrap();
    store.prune_voted_work(3).unwrap();
    let column = store.cf(schema::CF_WORK_LOCAL).unwrap();
    let planted = [2_u64.to_be_bytes().as_slice(), &[1; 48]].concat();
    store.db.put_cf(&column, &planted, b"planted").unwrap();
    store.record_voted_work(5, [(&work.0, &work.1)]).unwrap();
    store.prune_voted_work(5).unwrap();
    assert!(store.voted_work(5, limits).unwrap().is_empty());
    assert_eq!(usage(&store, 5), None);
    assert_eq!(
        store.db.get_cf(&column, &planted).unwrap().as_deref(),
        Some(&b"planted"[..])
    );
    drop(column);
    drop(store);
    remove_test_directory(path);
}
