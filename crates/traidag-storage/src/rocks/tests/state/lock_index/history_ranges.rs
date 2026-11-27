use super::*;
use crate::rocks::test_support::{remove_test_directory, test_directory};
use std::path::PathBuf;

fn lock(owner: u8) -> SpendLock {
    SpendLock::key_mldsa65([owner; 40]).unwrap()
}
fn head(height: u64) -> LockIndexHead {
    LockIndexHead {
        height,
        cut_id: Hash384([height as u8; 48]),
        state_root: Hash384([height as u8 + 50; 48]),
    }
}
fn coin(id: u8, height: u64, owner: u8) -> UtxoRecord {
    UtxoRecord::new(
        OutPoint {
            transaction_id: Hash384([id; 48]),
            output_index: 0,
        },
        100,
        lock(owner),
        height,
        UtxoSource::Regular,
    )
    .unwrap()
}
fn populated(label: &str) -> (PathBuf, TraiDagStore) {
    let path = test_directory(label);
    let (store, _, _, _) = crate::rocks::epoch_snapshot_tests::prepared_store(&path);
    store
        .seed_lock_index(head(0), &[coin(1, 0, 7)], true)
        .unwrap();
    for (height, spent, created) in [
        (1, coin(1, 0, 7), coin(2, 1, 8)),
        (2, coin(2, 1, 8), coin(3, 2, 7)),
        (3, coin(3, 2, 7), coin(4, 3, 7)),
    ] {
        store
            .apply_lock_index(
                head(height),
                &LockIndexUpdate {
                    spent: vec![(spent, Some(Hash384([9; 48])))],
                    created: vec![created],
                },
            )
            .unwrap();
    }
    (path, store)
}

#[test]
fn finite_batch_keeps_target_and_owner_order_when_the_index_advances_between_pages() {
    let (path, store) = populated("lock-ranges-moving");
    let ranges = [(lock(7), 0), (lock(8), 0), (lock(9), 3)];
    let mut page = store.lock_history_ranges(&ranges, 3, 0, None, 1).unwrap();
    let mut events = page.events;
    store
        .apply_lock_index(
            head(4),
            &LockIndexUpdate {
                spent: vec![],
                created: vec![coin(5, 4, 7)],
            },
        )
        .unwrap();
    while page.completed < ranges.len() {
        page = store
            .lock_history_ranges(&ranges, 3, page.completed, page.last, 1)
            .unwrap();
        assert_eq!(page.head, head(4));
        events.extend(page.events);
    }
    assert_eq!(
        events
            .iter()
            .map(|(owner, event)| (
                *owner,
                event.height,
                event.kind,
                event.record.outpoint().transaction_id.0[0]
            ))
            .collect::<Vec<_>>(),
        vec![
            (0, 1, LockEventKind::Spent, 1),
            (0, 2, LockEventKind::Received, 3),
            (0, 3, LockEventKind::Received, 4),
            (0, 3, LockEventKind::Spent, 3),
            (1, 1, LockEventKind::Received, 2),
            (1, 2, LockEventKind::Spent, 2),
        ]
    );
    assert_eq!(page.completed, 3);
    assert!(page.last.is_none());
    drop(store);
    remove_test_directory(path);
}

#[test]
fn exact_page_boundary_skips_empty_owners_and_returns_a_blank_position_for_the_next_owner() {
    let (path, store) = populated("lock-ranges-boundary");
    let ranges = [(lock(7), 0), (lock(9), 0), (lock(8), 0)];
    let page = store.lock_history_ranges(&ranges, 3, 0, None, 4).unwrap();
    assert_eq!(page.events.len(), 4);
    assert_eq!(page.completed, 2);
    assert!(page.last.is_none());
    let tail = store
        .lock_history_ranges(&ranges, 3, page.completed, page.last, 256)
        .unwrap();
    assert_eq!(tail.events.len(), 2);
    assert_eq!(tail.completed, 3);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn all64_empty_equal_ranges_finish_in_one_bounded_read_even_after_old_history_retirement() {
    let (path, store) = populated("lock-ranges-empty");
    assert!(store.retire_lock_history_below(3, 512).unwrap() > 0);
    let ranges = (1..=64).map(|owner| (lock(owner), 0)).collect::<Vec<_>>();
    let page = store.lock_history_ranges(&ranges, 0, 0, None, 1).unwrap();
    assert_eq!(page.completed, 64);
    assert!(page.events.is_empty() && page.last.is_none());
    assert_eq!(page.head, head(3));
    assert!(page.history_from >= 3);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn retirement_of_a_previously_completed_owner_still_invalidates_the_whole_original_batch() {
    let (path, store) = populated("lock-ranges-retire-completed");
    let ranges = [(lock(7), 0), (lock(8), 1)];
    let page = store.lock_history_ranges(&ranges, 3, 0, None, 4).unwrap();
    assert_eq!(page.completed, 1);
    assert!(page.last.is_none());
    assert!(store.retire_lock_history_below(2, 512).unwrap() > 0);
    assert!(matches!(
        store.lock_history_ranges(&ranges, 3, page.completed, page.last, 1),
        Err(LockIndexError::HistoryNotHeld)
    ));
    assert!(
        store
            .lock_history_ranges(&[(lock(8), 1)], 3, 0, None, 1)
            .is_ok()
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn head_floor_and_every_owner_event_come_from_the_same_real_rocks_snapshot() {
    let (path, store) = populated("lock-ranges-snapshot");
    let ranges = [(lock(7), 0), (lock(8), 0)];
    let held = store.db.snapshot();
    store
        .apply_lock_index(
            head(4),
            &LockIndexUpdate {
                spent: vec![],
                created: vec![coin(5, 4, 8)],
            },
        )
        .unwrap();
    assert!(store.retire_lock_history_below(2, 512).unwrap() > 0);
    let page = store
        .lock_history_ranges_at(&held, &ranges, 3, 0, None, 256)
        .unwrap();
    assert_eq!(page.head, head(3));
    assert_eq!(page.history_from, 0);
    assert_eq!(page.events.len(), 6);
    assert!(matches!(
        store.lock_history_ranges(&ranges, 3, 0, None, 256),
        Err(LockIndexError::HistoryNotHeld)
    ));
    drop(held);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn malformed_lookahead_cannot_be_returned_as_a_successful_partial_page() {
    let (path, store) = populated("lock-ranges-corrupt");
    store
        .db
        .put_cf(
            &store.cf(schema::CF_LOCK_HISTORY).unwrap(),
            event_key(
                lock(7),
                2,
                LockEventKind::Received,
                coin(3, 2, 7).outpoint(),
            ),
            [0],
        )
        .unwrap();
    assert!(
        store
            .lock_history_ranges(&[(lock(7), 0)], 3, 0, None, 1)
            .is_err()
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn received_and_spent_of_the_same_outpoint_in_one_cut_have_distinct_continuation_positions() {
    let (path, store) = populated("lock-ranges-same-point");
    let record = coin(12, 3, 9);
    let column = store.cf(schema::CF_LOCK_HISTORY).unwrap();
    // Use legal event keys to test the history reader directly.
    // The fixture leaves ledger execution and the live UTXO index alone.
    for kind in [LockEventKind::Received, LockEventKind::Spent] {
        store
            .db
            .put_cf(
                &column,
                event_key(lock(9), 3, kind, record.outpoint()),
                event_value(
                    &record,
                    kind,
                    (kind == LockEventKind::Spent).then_some(Hash384([13; 48])),
                ),
            )
            .unwrap();
    }
    let first = store
        .lock_history_ranges(&[(lock(9), 2)], 3, 0, None, 1)
        .unwrap();
    assert_eq!(first.events[0].1.kind, LockEventKind::Received);
    assert_eq!(first.completed, 0);
    let second = store
        .lock_history_ranges(&[(lock(9), 2)], 3, first.completed, first.last, 1)
        .unwrap();
    assert_eq!(second.events[0].1.kind, LockEventKind::Spent);
    assert_eq!(
        second.events[0].1.record.outpoint(),
        first.events[0].1.record.outpoint()
    );
    assert_eq!(second.completed, 1);
    assert!(second.last.is_none());
    drop(column);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn bad_ranges_cursors_duplicates_limits_and_unavailable_heads_are_rejected_without_indexing_panics()
{
    let (path, store) = populated("lock-ranges-invalid");
    for ranges in [vec![], (1..=65).map(|owner| (lock(owner), 0)).collect()] {
        assert!(matches!(
            store.lock_history_ranges(&ranges, 3, 0, None, 1),
            Err(LockIndexError::PageLimit)
        ));
    }
    for (ranges, at, done, last) in [
        (vec![(lock(7), 0), (lock(7), 1)], 3, 0, None),
        (vec![(lock(7), 4)], 3, 0, None),
        (vec![(lock(7), 0)], 3, 1, None),
        (
            vec![(lock(7), 1)],
            3,
            0,
            Some(LockEventCursor {
                height: 1,
                kind: LockEventKind::Spent,
                outpoint: coin(1, 0, 7).outpoint(),
            }),
        ),
    ] {
        assert!(matches!(
            store.lock_history_ranges(&ranges, at, done, last, 1),
            Err(LockIndexError::InvalidRange)
        ));
    }
    for limit in [0, 257] {
        assert!(matches!(
            store.lock_history_ranges(&[(lock(7), 0)], 3, 0, None, limit),
            Err(LockIndexError::PageLimit)
        ));
    }
    assert!(matches!(
        store.lock_history_ranges(&[(lock(7), 4)], 4, 0, None, 1),
        Err(LockIndexError::IndexBehind)
    ));
    drop(store);
    remove_test_directory(path);
}
