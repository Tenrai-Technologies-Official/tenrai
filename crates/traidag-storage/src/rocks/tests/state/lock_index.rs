use super::TraiDagStore;
use crate::rocks::test_support::{remove_test_directory, test_directory};
use crate::{LockEventCursor, LockEventKind, LockIndexError, LockIndexHead, LockIndexUpdate};
use std::path::PathBuf;
use tenrai_primitives::{Hash384, SpendLock};
use tenrai_traidag::{OutPoint, UtxoRecord, UtxoSource};

fn store(label: &str) -> (PathBuf, TraiDagStore) {
    let path = test_directory(label);
    let (store, _, _, _) = super::epoch_snapshot_tests::prepared_store(&path);
    (path, store)
}

fn lock(marker: u8) -> SpendLock {
    SpendLock::key_mldsa65([marker; 40]).unwrap()
}

fn record(marker: u8, index: u32, amount: u128, height: u64, owner: u8) -> UtxoRecord {
    UtxoRecord::new(
        OutPoint {
            transaction_id: Hash384([marker; 48]),
            output_index: index,
        },
        amount,
        lock(owner),
        height,
        UtxoSource::Regular,
    )
    .unwrap()
}

fn head(height: u64) -> LockIndexHead {
    LockIndexHead {
        height,
        cut_id: Hash384([height as u8; 48]),
        state_root: Hash384([height as u8 + 100; 48]),
    }
}

#[test]
fn a_seeded_index_answers_balances_utxos_and_history() {
    let (path, store) = store("lock-index-seed");
    assert_eq!(store.lock_index_head().unwrap(), None);
    store
        .seed_lock_index(
            head(4),
            &[record(1, 0, 10, 2, 7), record(2, 1, 5, 3, 7)],
            false,
        )
        .unwrap();
    store
        .seed_lock_index(head(4), &[record(3, 0, 1, 4, 8)], true)
        .unwrap();

    assert_eq!(store.lock_index_head().unwrap(), Some(head(4)));
    let (at, balance) = store.lock_balance(lock(7)).unwrap();
    assert_eq!(at, Some(head(4)));
    assert_eq!((balance.atoms, balance.utxos), (15, 2));

    let page = store.lock_utxos(lock(7), None, 10).unwrap();
    assert_eq!(
        page.items,
        vec![record(1, 0, 10, 2, 7), record(2, 1, 5, 3, 7)]
    );
    assert!(!page.more);

    let history = store.lock_history(lock(7), None, 10).unwrap();
    let heights = history
        .items
        .iter()
        .map(|event| event.height)
        .collect::<Vec<_>>();
    assert_eq!(heights, vec![3, 2]);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn address_read_keeps_one_head_balance_and_history_floor_across_a_rebuild() {
    let (path, store) = store("lock-index-read");
    let first = record(1, 0, 10, 0, 7);
    store.seed_lock_index(head(0), &[first], true).unwrap();
    let old = store.lock_index_read().unwrap();
    store.reset_lock_index().unwrap();
    store
        .seed_lock_index(head(4), &[record(2, 0, 40, 4, 7)], true)
        .unwrap();
    assert_eq!(old.head(), Some(head(0)));
    assert_eq!(old.changes_from().unwrap(), Some(0));
    assert_eq!(old.balance(lock(7)).unwrap().atoms, 10);
    let page = old.history(lock(7), None, 1).unwrap();
    assert_eq!(page.head, old.head());
    assert_eq!(page.items[0].record, first);
    drop(old);
    let new = store.lock_index_read().unwrap();
    assert_eq!(new.head(), Some(head(4)));
    assert_eq!(new.changes_from().unwrap(), Some(5));
    assert_eq!(new.balance(lock(7)).unwrap().atoms, 40);
    assert_eq!(new.history(lock(7), None, 1).unwrap().items[0].height, 4);
    drop(new);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn applying_a_cut_moves_value_and_records_the_spender() {
    let (path, store) = store("lock-index-apply");
    let first = record(1, 0, 10, 1, 7);
    store.seed_lock_index(head(1), &[first], true).unwrap();
    let spender = Hash384([9; 48]);
    store
        .apply_lock_index(
            head(2),
            &LockIndexUpdate {
                spent: vec![(first, Some(spender))],
                created: vec![record(9, 0, 6, 2, 8), record(9, 1, 3, 2, 7)],
            },
        )
        .unwrap();

    assert_eq!(store.lock_balance(lock(7)).unwrap().1.atoms, 3);
    assert_eq!(store.lock_balance(lock(8)).unwrap().1.atoms, 6);
    assert_eq!(
        store.lock_utxos(lock(7), None, 10).unwrap().items,
        vec![record(9, 1, 3, 2, 7)]
    );

    let history = store.lock_history(lock(7), None, 10).unwrap();
    let events = history
        .items
        .iter()
        .map(|event| (event.height, event.kind, event.spender))
        .collect::<Vec<_>>();
    assert_eq!(
        events,
        vec![
            (2, LockEventKind::Spent, Some(spender)),
            (2, LockEventKind::Received, None),
            (1, LockEventKind::Received, None),
        ]
    );

    let newest = history.items[0];
    let older = store
        .lock_history(
            lock(7),
            Some(LockEventCursor {
                height: newest.height,
                kind: newest.kind,
                outpoint: newest.record.outpoint(),
            }),
            1,
        )
        .unwrap();
    assert_eq!(older.items.len(), 1);
    assert_eq!(older.items[0].kind, LockEventKind::Received);
    assert!(older.more);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn an_overflow_does_not_commit_a_partial_cut() {
    let (path, store) = store("lock-index-overflow");
    store
        .seed_lock_index(head(1), &[record(1, 0, u128::MAX, 1, 7)], true)
        .unwrap();
    let update = LockIndexUpdate {
        spent: vec![],
        created: vec![record(2, 0, 1, 2, 8), record(2, 1, 1, 2, 7)],
    };
    assert!(matches!(
        store.apply_lock_index(head(2), &update),
        Err(LockIndexError::BalanceOverflow)
    ));
    assert_eq!(store.lock_index_head().unwrap(), Some(head(1)));
    assert_eq!(store.lock_balance(lock(7)).unwrap().1.utxos, 1);
    assert_eq!(store.lock_balance(lock(8)).unwrap().1.atoms, 0);
    assert!(store.lock_utxos(lock(8), None, 1).unwrap().items.is_empty());
    drop(store);
    remove_test_directory(path);
}

#[test]
fn cuts_must_follow_the_index_head() {
    let (path, store) = store("lock-index-gap");
    assert!(matches!(
        store.apply_lock_index(head(1), &LockIndexUpdate::default()),
        Err(LockIndexError::NotContiguous { current: None, .. })
    ));
    store.seed_lock_index(head(1), &[], true).unwrap();
    assert!(matches!(
        store.apply_lock_index(head(3), &LockIndexUpdate::default()),
        Err(LockIndexError::NotContiguous {
            current: Some(1),
            next: 3
        })
    ));
    let spent_twice = LockIndexUpdate {
        spent: vec![(record(1, 0, 10, 1, 7), None)],
        created: Vec::new(),
    };
    assert!(matches!(
        store.apply_lock_index(head(2), &spent_twice),
        Err(LockIndexError::BalanceUnderflow)
    ));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_reset_forgets_every_index_record() {
    let (path, store) = store("lock-index-reset");
    store
        .seed_lock_index(head(2), &[record(1, 0, 10, 1, 7)], true)
        .unwrap();
    store.reset_lock_index().unwrap();

    assert_eq!(store.lock_index_head().unwrap(), None);
    assert_eq!(store.lock_balance(lock(7)).unwrap().1.utxos, 0);
    assert!(
        store
            .lock_utxos(lock(7), None, 10)
            .unwrap()
            .items
            .is_empty()
    );
    assert!(
        store
            .lock_history(lock(7), None, 10)
            .unwrap()
            .items
            .is_empty()
    );
    drop(store);
    remove_test_directory(path);
}

fn changes(store: &TraiDagStore, height: u64) -> Option<Vec<(LockEventKind, u8, Option<Hash384>)>> {
    store.lock_changes_at(height).unwrap().map(|events| {
        let mut changes = events
            .into_iter()
            .map(|event| {
                (
                    event.kind,
                    event.record.outpoint().transaction_id.as_bytes()[0],
                    event.spender,
                )
            })
            .collect::<Vec<_>>();
        changes.sort();
        changes
    })
}

#[test]
fn cut_changes_come_from_the_index_from_its_first_full_cut() {
    let (path, store) = store("lock-index-changes");
    let first = record(1, 0, 10, 1, 7);
    store.seed_lock_index(head(1), &[first], true).unwrap();
    assert_eq!(changes(&store, 1), None);

    let spender = Hash384([9; 48]);
    store
        .apply_lock_index(
            head(2),
            &LockIndexUpdate {
                spent: vec![(first, Some(spender))],
                created: vec![record(9, 0, 6, 2, 8), record(9, 1, 3, 2, 7)],
            },
        )
        .unwrap();
    assert_eq!(
        changes(&store, 2),
        Some(vec![
            (LockEventKind::Received, 9, None),
            (LockEventKind::Received, 9, None),
            (LockEventKind::Spent, 1, Some(spender)),
        ])
    );
    assert_eq!(changes(&store, 3), None);

    store
        .apply_lock_index(head(3), &LockIndexUpdate::default())
        .unwrap();
    assert_eq!(changes(&store, 3), Some(Vec::new()));
    assert_eq!(
        store.lock_history(lock(7), None, 10).unwrap().items.len(),
        3
    );

    store.reset_lock_index().unwrap();
    assert_eq!(changes(&store, 2), None);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_genesis_seed_lists_the_genesis_outputs() {
    let (path, store) = store("lock-index-genesis-changes");
    store
        .seed_lock_index(
            head(0),
            &[record(1, 0, 10, 0, 7), record(2, 0, 4, 0, 8)],
            true,
        )
        .unwrap();
    assert_eq!(
        changes(&store, 0),
        Some(vec![
            (LockEventKind::Received, 1, None),
            (LockEventKind::Received, 2, None),
        ])
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn an_index_from_before_the_cut_changes_holds_them_from_its_next_cut() {
    let (path, store) = store("lock-index-changes-upgrade");
    store
        .seed_lock_index(head(0), &[record(1, 0, 10, 0, 7)], true)
        .unwrap();
    store
        .db
        .delete_cf(
            &store.cf(super::schema::CF_INDEX_META).unwrap(),
            b"lock-index/changes-from",
        )
        .unwrap();
    assert_eq!(changes(&store, 0), None);

    store
        .apply_lock_index(
            head(1),
            &LockIndexUpdate {
                spent: Vec::new(),
                created: vec![record(3, 0, 2, 1, 7)],
            },
        )
        .unwrap();
    assert_eq!(changes(&store, 0), None);
    assert_eq!(
        changes(&store, 1),
        Some(vec![(LockEventKind::Received, 3, None)])
    );
    drop(store);
    remove_test_directory(path);
}

#[path = "lock_index/forward.rs"]
mod forward;
