use super::*;
use crate::rocks::{
    install::ExpectedFinalizedHead,
    install_tests::identity,
    test_support::{remove_test_directory, test_directory},
};
use tenrai_traidag::SettlementMemoryNodeStore;

fn head(height: u64) -> FinalizedHead {
    let identity = identity();
    let record = ExpectedFinalizedHead::new(
        identity.chain_id(),
        1,
        height,
        height,
        Hash384([4; 48]),
        Hash384([5; 48]),
        Hash384([6; 48]),
        identity.params_hash(),
    )
    .unwrap();
    FinalizedHead::decode_record(record.as_bytes())
        .unwrap()
        .into_head()
}

#[test]
fn returning_ids_cancel_expiry_even_if_the_first_delete_was_deferred() {
    let mut history = History::default();
    let id = Hash384([7; 48]);
    history.observe(head(41), [id].into());
    history.observe(head(42), BTreeSet::new());
    assert!(history.candidates(41).is_empty());
    assert_eq!(history.candidates(42), [(42, id)]);
    history.observe(head(43), [id].into());
    assert!(history.candidates(43).is_empty());
    assert!(history.protected(&id));
    history.observe(head(44), BTreeSet::new());
    assert!(history.candidates(43).is_empty());
    assert_eq!(history.candidates(44), [(44, id)]);
    history.observe(head(46), BTreeSet::new());
    assert!(history.candidates(46).is_empty());
    assert_eq!(history.since, 46);
}

#[test]
fn retirement_drains_in_bounded_batches() {
    let mut history = History::default();
    let live = (0..DELETE_LIMIT + 10)
        .map(|i| {
            let mut id = [1; 48];
            id[..8].copy_from_slice(&i.to_be_bytes());
            Hash384(id)
        })
        .collect();
    history.observe(head(1), live);
    history.observe(head(2), BTreeSet::new());
    let first = history.candidates(2);
    assert_eq!(first.len(), DELETE_LIMIT);
    history.finish(&first);
    assert_eq!(history.candidates(2).len(), 10);
    assert_eq!(history.absent.len(), 10);
}

#[test]
fn legacy_scan_checks_domain_content_and_protected_ids_in_masked_and_plain_stores() {
    for masked in [false, true] {
        let path = test_directory("legacy-work-scan");
        let store = if masked {
            TraiDagStore::open_masked(&path, identity(), [9; 32]).unwrap()
        } else {
            TraiDagStore::open(&path, identity()).unwrap()
        };
        let limits = SettlementLimits::new(4, 3, 3, 3).unwrap();
        let state = SettlementState::empty(limits, 0).unwrap();
        let memory = SettlementMemoryNodeStore::default();
        let mut writes = WriteBatch::default();
        let mut ids = Vec::new();
        for n in 1..=4 {
            let update = state
                .enqueue_ready_payment(&memory, 1, Hash384([n; 48]))
                .unwrap();
            let (id, bytes) = update.nodes().pop().unwrap();
            store
                .put_value(&mut writes, schema::CF_STATE_NODE, id.as_bytes(), &bytes)
                .unwrap();
            store
                .put_value(&mut writes, schema::CF_STATE_NODE, &[n; 48], &bytes)
                .unwrap();
            ids.push(id);
        }
        let stake = state
            .credit_stake_income(&memory, 0, Hash384([9; 48]), 8, 40)
            .unwrap();
        for (id, bytes) in stake.nodes() {
            store
                .put_value(&mut writes, schema::CF_STATE_NODE, id.as_bytes(), &bytes)
                .unwrap();
        }
        store.write_sync(writes).unwrap();
        let mut history = History::default();
        history.observe(head(1), [ids[0], ids[1]].into());
        history.observe(head(2), [ids[0]].into());
        history.protected.insert(1, [ids[2]].into());
        let mut candidates = Vec::new();
        store
            .scan_old_work_nodes(&history, &mut candidates, &mut WriteBatch::default())
            .unwrap();
        assert_eq!(candidates, [ids[3]]);
        drop(store);
        remove_test_directory(path);
    }
}
