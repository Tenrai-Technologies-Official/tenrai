use super::*;
use crate::rocks::test_support::{remove_test_directory, test_directory};

#[test]
fn both_bulk_read_paths_keep_one_snapshot_even_when_the_index_moves_between_addresses() {
    let path = test_directory("lock-batch-snapshot");
    let (store, _, _, _) = crate::rocks::epoch_snapshot_tests::prepared_store(&path);
    let owners = [7, 8].map(|marker| SpendLock::key_mldsa65([marker; 40]).unwrap());
    let head = |height| LockIndexHead {
        height,
        cut_id: Hash384([height as u8; 48]),
        state_root: Hash384([9; 48]),
    };
    let first = UtxoRecord::new(
        OutPoint {
            transaction_id: Hash384([1; 48]),
            output_index: 0,
        },
        100,
        owners[0],
        0,
        UtxoSource::Regular,
    )
    .unwrap();
    let moved = UtxoRecord::new(
        OutPoint {
            transaction_id: Hash384([2; 48]),
            output_index: 0,
        },
        100,
        owners[1],
        1,
        UtxoSource::Regular,
    )
    .unwrap();
    store.seed_lock_index(head(0), &[first], true).unwrap();
    let old = store.db.snapshot();
    store
        .apply_lock_index(
            head(1),
            &LockIndexUpdate {
                spent: vec![(first, None)],
                created: vec![moved],
            },
        )
        .unwrap();
    let (at, balances) = store.lock_balances_at(&old, &owners).unwrap();
    assert_eq!(at, Some(head(0)));
    assert_eq!(
        balances.iter().map(|row| row.atoms).collect::<Vec<_>>(),
        vec![100, 0]
    );
    let (at, pages) = store.lock_utxo_batch_at(&old, &owners, 1).unwrap();
    assert_eq!(at, Some(head(0)));
    assert_eq!(pages[0].items, vec![first]);
    assert!(pages[1].items.is_empty());
    assert!(pages.iter().all(|page| page.head == at));
    drop(old);
    let (at, balances) = store.lock_balance_batch(&owners).unwrap();
    assert_eq!(at, Some(head(1)));
    assert_eq!(
        balances.iter().map(|row| row.atoms).collect::<Vec<_>>(),
        vec![0, 100]
    );
    let (_, pages) = store.lock_utxo_batch(&owners, 1).unwrap();
    assert!(pages[0].items.is_empty());
    assert_eq!(pages[1].items, vec![moved]);
    let oversized = vec![owners[0]; MAX_LOCK_BATCH + 1];
    for locks in [&[][..], &oversized[..]] {
        assert!(matches!(
            store.lock_balance_batch(locks),
            Err(LockIndexError::PageLimit)
        ));
        assert!(matches!(
            store.lock_utxo_batch(locks, 1),
            Err(LockIndexError::PageLimit)
        ));
    }
    drop(store);
    remove_test_directory(path);
}
