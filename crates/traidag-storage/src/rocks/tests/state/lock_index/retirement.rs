use super::*;
use crate::rocks::{
    epoch_snapshot_tests::prepared_store,
    test_support::{remove_test_directory, test_directory},
};
use std::{sync::mpsc, thread, time::Duration};

fn head(height: u64) -> LockIndexHead {
    LockIndexHead {
        height,
        cut_id: Hash384([height as u8; 48]),
        state_root: Hash384([100; 48]),
    }
}

fn owner() -> SpendLock {
    SpendLock::key_mldsa65([7; 40]).unwrap()
}

fn coin(marker: u8, height: u64) -> UtxoRecord {
    UtxoRecord::new(
        OutPoint {
            transaction_id: Hash384([marker; 48]),
            output_index: 0,
        },
        1,
        owner(),
        height,
        UtxoSource::Regular,
    )
    .unwrap()
}

#[test]
fn lock_history_retirement_resumes_within_a_height_after_reopening_and_resets() {
    let path = test_directory("lock-history-retirement-reopen");
    let (store, genesis, _, _) = prepared_store(&path);
    let seed = [coin(5, 0), coin(6, 0), coin(7, 0)];
    store.seed_lock_index(head(0), &seed, true).unwrap();
    assert_eq!(store.retire_lock_history_below(1, 1).unwrap(), 1);
    drop(store);

    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    assert_eq!(
        store.lock_history(owner(), None, 10).unwrap().items.len(),
        2
    );
    assert_eq!(store.retire_lock_history_below(1, 1).unwrap(), 1);
    assert_eq!(store.retire_lock_history_below(1, 1).unwrap(), 1);
    assert_eq!(store.retire_lock_history_below(1, 1).unwrap(), 0);
    assert_eq!(store.lock_balance(owner()).unwrap().1.utxos, 3);

    let meta = store.cf(schema::CF_INDEX_META).unwrap();
    store.db.delete_cf(&meta, RETIRE_FROM_KEY).unwrap();
    assert_eq!(store.retire_lock_history_below(10, 4).unwrap(), 0);
    assert_eq!(
        store.db.get_cf(&meta, RETIRE_FROM_KEY).unwrap().as_deref(),
        Some(history_height_bound(1).as_slice())
    );
    drop(meta);

    store.reset_lock_index().unwrap();
    store
        .seed_lock_index(head(0), &[coin(3, 0)], false)
        .unwrap();
    assert_eq!(store.retire_lock_history_below(10, 4).unwrap(), 0);
    store.seed_lock_index(head(0), &[coin(2, 0)], true).unwrap();
    assert_eq!(store.retire_lock_history_below(10, 4).unwrap(), 2);
    assert_eq!(store.retire_lock_history_below(10, 4).unwrap(), 0);
    store
        .apply_lock_index(
            head(1),
            &LockIndexUpdate {
                spent: Vec::new(),
                created: vec![coin(1, 1)],
            },
        )
        .unwrap();
    assert_eq!(store.retire_lock_history_below(10, 4).unwrap(), 1);
    assert_eq!(store.lock_balance(owner()).unwrap().1.utxos, 3);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn lock_history_retirement_prepares_while_installation_is_locked() {
    let path = test_directory("lock-history-retirement-install");
    let (store, _, _, _) = prepared_store(&path);
    store.seed_lock_index(head(0), &[coin(1, 0)], true).unwrap();

    let result = thread::scope(|scope| {
        let (send, receive) = mpsc::channel();
        let store = &store;
        store.with_install_lock_for_test(|| {
            scope.spawn(move || {
                let prepared = store
                    .prepare_lock_history_retirement(1, 4)
                    .unwrap()
                    .unwrap();
                let deferred = store.try_retire_lock_history_below(1, 4).unwrap();
                let _ = send.send((prepared.retired, deferred));
            });
            receive.recv_timeout(Duration::from_secs(2))
        })
    });
    assert_eq!(result.unwrap(), (1, None));
    assert_eq!(store.lock_history(owner(), None, 4).unwrap().items.len(), 1);
    assert_eq!(store.try_retire_lock_history_below(1, 4).unwrap(), Some(1));
    assert!(
        store
            .lock_history(owner(), None, 4)
            .unwrap()
            .items
            .is_empty()
    );
    drop(store);
    remove_test_directory(path);
}
