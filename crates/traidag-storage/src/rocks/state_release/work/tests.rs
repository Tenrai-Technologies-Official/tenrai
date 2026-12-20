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
        store.scan_old_work_nodes(&mut history, SCAN_LIMIT).unwrap();
        assert_eq!(history.legacy.candidates(), [ids[3]]);
        let reads = history.stats.read;
        store.scan_old_work_nodes(&mut history, SCAN_LIMIT).unwrap();
        assert_eq!(reads, history.stats.read);
        history.observe(head(3), [ids[3]].into());
        assert!(history.protected(&ids[3]));
        history.legacy.finish();
        assert_eq!(history.legacy.position(), 100);
        store.scan_old_work_nodes(&mut history, SCAN_LIMIT).unwrap();
        assert_eq!(reads, history.stats.read);
        history.observe(head(304), BTreeSet::new());
        assert_eq!(history.stats.resets, 1);
        assert!(history.legacy.needs_read());
        assert!(history.legacy.candidates().is_empty());
        drop(store);
        remove_test_directory(path);
    }
}

#[test]
fn skipped_heights_resume_at_the_first_missing_state_unless_it_was_pruned() {
    for skip in [1, 5, 300] {
        let mut history = History::default();
        history.observe(head(20), BTreeSet::new());
        let target = 21 + skip;
        assert_eq!(history.next_height(target, 21), 21);
        while history.last.unwrap().height() < target {
            let at = history.next_height(target, 21);
            history.observe(head(at), BTreeSet::new());
        }
        assert_eq!(history.since, 20);
        assert_eq!(history.stats.resets, 0);
        assert_eq!(history.next_height(target + 301, target + 40), target + 301);
        history.observe(head(target + 301), BTreeSet::new());
        assert_eq!(history.since, target + 301);
        assert_eq!(history.stats.resets, 1);
    }
}

fn ready_store(store: &TraiDagStore, n: u8) -> Vec<Hash384> {
    let state = SettlementState::empty(SettlementLimits::new(4, 3, 3, 3).unwrap(), 0).unwrap();
    let mut batch = WriteBatch::default();
    let mut ids = Vec::new();
    for marker in 1..=n {
        let update = state
            .enqueue_ready_payment(
                &SettlementMemoryNodeStore::default(),
                1,
                Hash384([marker; 48]),
            )
            .unwrap();
        let (id, bytes) = update.nodes().pop().unwrap();
        store
            .put_value(&mut batch, schema::CF_STATE_NODE, id.as_bytes(), &bytes)
            .unwrap();
        ids.push(id);
    }
    ids.sort();
    store.write_sync(batch).unwrap();
    ids
}

#[test]
fn busy_installer_and_slow_disk_keep_the_cursor_and_recheck_reused_ids() {
    let path = test_directory("work-busy");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let ids = ready_store(&store, 6);
    let mut history = History::default();
    history.observe(head(1), [ids[0]].into());
    history.observe(head(2), BTreeSet::new());
    let mut batch = WriteBatch::default();
    batch.put_cf(
        &store.cf(schema::CF_META).unwrap(),
        crate::rocks::install::FINALIZED_HEAD_KEY,
        head(3).encode(),
    );
    store.write_sync(batch).unwrap();
    let current = store.read_finalized_head_record().unwrap();
    {
        let mut bounds = store.state_history.lock().unwrap();
        bounds.recent = true;
        bounds.floor = 2;
        bounds.genesis.insert(ids[1]);
    }
    store.scan_old_work_nodes(&mut history, SCAN_LIMIT).unwrap();
    assert_eq!(history.legacy.candidates(), &ids[1..]);
    let reads = history.stats.read;
    let retired = history.candidates(2);
    let lock = store.install_lock.lock().unwrap();
    assert!(
        !store
            .commit_work_cleanup(&mut history, current, 2, &retired, || true)
            .unwrap()
    );
    drop(lock);
    let export = store.state_history.export_hold_writes().unwrap();
    assert!(
        !store
            .commit_work_cleanup(&mut history, current, 2, &retired, || true)
            .unwrap()
    );
    drop(export);
    assert_eq!(history.legacy.candidates(), &ids[1..]);
    history.observe(head(3), [ids[2], ids[3]].into());
    history.protected.insert(1, [ids[4]].into());
    store.slow_syncs.note();
    assert!(store.walk_steps_back());
    store.scan_old_work_nodes(&mut history, SCAN_LIMIT).unwrap();
    assert_eq!(history.stats.read, reads);
    let retired = history.candidates(2);
    assert!(
        store
            .commit_work_cleanup(&mut history, current, 2, &retired, || true)
            .unwrap()
    );
    assert_eq!((history.stats.retired, history.stats.legacy), (1, 1));
    for (i, id) in ids.iter().enumerate() {
        assert_eq!(
            store.state_nodes().read_node(*id).unwrap().is_some(),
            (1..=4).contains(&i)
        );
    }
    let mut fresh = History::default();
    store.scan_old_work_nodes(&mut fresh, SCAN_LIMIT).unwrap();
    assert_eq!(fresh.stats.read, 0);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn resumed_scan_visits_the_prefix_and_stops_after_one_pass() {
    let path = test_directory("work-scan-restart");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let ids = ready_store(&store, 9);
    let mut history = History::default();
    history.observe(head(1), [ids[0], ids[1]].into());
    history.observe(head(2), [ids[0]].into());
    store.scan_old_work_nodes(&mut history, 2).unwrap();
    assert_eq!(history.legacy.candidates(), &ids[2..4]);
    let mut batch = WriteBatch::default();
    history.legacy.stage(&store, &mut batch).unwrap();
    store.write_sync(batch).unwrap();
    drop(store);
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let mut fresh = History::default();
    fresh.observe(head(3), [ids[3]].into());
    assert!(fresh.absent.is_empty());
    let mut visited = Vec::new();
    for _ in 0..12 {
        if fresh.legacy.position() == 100 {
            break;
        }
        store.scan_old_work_nodes(&mut fresh, 2).unwrap();
        visited.extend_from_slice(fresh.legacy.candidates());
        fresh.legacy.finish();
    }
    assert_eq!(fresh.legacy.position(), 100);
    assert_eq!(fresh.stats.read, 9);
    assert_eq!(visited, [&ids[4..], &ids[..3]].concat());
    drop(store);
    remove_test_directory(path);
}

#[test]
fn an_unreadable_legacy_row_keeps_the_cursor_but_does_not_block_known_expiry() {
    let path = test_directory("work-invalid-legacy");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let ids = ready_store(&store, 3);
    let mut batch = WriteBatch::default();
    let nodes = store.cf(schema::CF_STATE_NODE).unwrap();
    let bad_key = [0xff; 49];
    batch.put_cf(&nodes, bad_key, b"unreadable");
    let meta = store.cf(schema::CF_META).unwrap();
    batch.put_cf(
        &meta,
        crate::rocks::install::FINALIZED_HEAD_KEY,
        head(2).encode(),
    );
    store.write_sync(batch).unwrap();
    let current = store.read_finalized_head_record().unwrap();
    {
        let mut bounds = store.state_history.lock().unwrap();
        bounds.recent = true;
        bounds.floor = 2;
    }
    let mut history = History::default();
    history.observe(head(1), [ids[0], ids[1]].into());
    history.observe(head(2), [ids[1]].into());
    assert!(matches!(
        store.reclaim_work_indexes(&mut history, current, 2, || true),
        Err(StateHistoryError::Storage(StoreError::Corrupt))
    ));
    assert_eq!((history.stats.retired, history.stats.legacy), (1, 0));
    assert!(history.retired.is_empty());
    assert!(history.legacy.needs_read());
    assert_eq!(history.legacy.position(), 0);
    assert!(store.db.get_cf(&nodes, bad_key).unwrap().is_some());
    assert!(store.state_nodes().read_node(ids[0]).unwrap().is_none());
    for id in &ids[1..] {
        assert!(store.state_nodes().read_node(*id).unwrap().is_some());
    }
    drop(nodes);
    drop(meta);
    drop(store);
    remove_test_directory(path);
}
