use super::*;

fn cursor(event: &crate::LockEvent) -> LockEventCursor {
    LockEventCursor {
        height: event.height,
        kind: event.kind,
        outpoint: event.record.outpoint(),
    }
}

fn populated(label: &str) -> (PathBuf, TraiDagStore) {
    let (path, store) = store(label);
    let first = record(1, 0, 10, 0, 7);
    store.seed_lock_index(head(0), &[first], true).unwrap();
    store
        .apply_lock_index(
            head(1),
            &LockIndexUpdate {
                spent: vec![(first, Some(Hash384([2; 48])))],
                created: vec![record(2, 0, 6, 1, 7), record(3, 0, 3, 1, 7)],
            },
        )
        .unwrap();
    store
        .apply_lock_index(
            head(2),
            &LockIndexUpdate {
                spent: vec![(record(2, 0, 6, 1, 7), Some(Hash384([4; 48])))],
                created: vec![record(4, 0, 5, 2, 7)],
            },
        )
        .unwrap();
    (path, store)
}

#[test]
fn a_finite_range_pages_forward_while_the_index_continues_advancing() {
    let (path, store) = populated("lock-forward-head");
    let (first, from) = store.lock_history_range(lock(7), 0, 2, None, 1).unwrap();
    assert_eq!(first.head, Some(head(2)));
    assert_eq!(from, 0);
    assert!(first.more);
    let mut events = first.items;
    store
        .apply_lock_index(
            head(3),
            &LockIndexUpdate {
                spent: vec![],
                created: vec![record(5, 0, 1, 3, 7)],
            },
        )
        .unwrap();
    loop {
        let (page, _) = store
            .lock_history_range(lock(7), 0, 2, events.last().map(cursor), 1)
            .unwrap();
        assert_eq!(page.head, Some(head(3)));
        let more = page.more;
        events.extend(page.items);
        if !more {
            break;
        }
    }
    let tuples = events
        .iter()
        .map(|event| {
            (
                event.height,
                event.kind,
                event.record.outpoint().transaction_id.0[0],
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        tuples,
        vec![
            (1, LockEventKind::Received, 2),
            (1, LockEventKind::Received, 3),
            (1, LockEventKind::Spent, 1),
            (2, LockEventKind::Received, 4),
            (2, LockEventKind::Spent, 2),
        ]
    );
    let (terminal, _) = store
        .lock_history_range(lock(7), 0, 2, events.last().map(cursor), 1)
        .unwrap();
    assert!(terminal.items.is_empty() && !terminal.more);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn retirement_between_pages_refuses_the_entire_original_range() {
    let (path, store) = populated("lock-forward-retired");
    let (page, _) = store.lock_history_range(lock(7), 0, 2, None, 1).unwrap();
    assert!(store.retire_lock_history_below(2, 1).unwrap() > 0);
    assert!(matches!(
        store.lock_history_range(lock(7), 0, 2, Some(cursor(&page.items[0])), 1),
        Err(LockIndexError::HistoryNotHeld)
    ));
    let (retained, from) = store.lock_history_range(lock(7), 1, 2, None, 10).unwrap();
    assert_eq!(from, 2);
    assert_eq!(retained.items.len(), 2);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn rebuild_gaps_behind_heads_and_empty_ranges_are_distinct() {
    let (path, store) = store("lock-forward-rebuilt");
    assert!(matches!(
        store.lock_history_range(lock(7), 0, 1, None, 1),
        Err(LockIndexError::IndexBehind)
    ));
    store
        .seed_lock_index(head(4), &[record(1, 0, 10, 1, 7)], true)
        .unwrap();
    assert!(matches!(
        store.lock_history_range(lock(7), 0, 4, None, 1),
        Err(LockIndexError::HistoryNotHeld)
    ));
    assert!(matches!(
        store.lock_history_range(lock(7), 4, 5, None, 1),
        Err(LockIndexError::IndexBehind)
    ));
    let (empty, from) = store.lock_history_range(lock(7), 0, 0, None, 1).unwrap();
    assert!(empty.items.is_empty() && !empty.more);
    assert_eq!(from, 5);
    store
        .apply_lock_index(head(5), &LockIndexUpdate::default())
        .unwrap();
    let (empty, from) = store.lock_history_range(lock(7), 4, 5, None, 1).unwrap();
    assert!(empty.items.is_empty() && !empty.more);
    assert_eq!(from, 5);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn range_and_continuation_bounds_are_checked_before_reading() {
    let (path, store) = populated("lock-forward-bounds");
    let last = LockEventCursor {
        height: 0,
        kind: LockEventKind::Received,
        outpoint: record(1, 0, 1, 0, 7).outpoint(),
    };
    for (start, end, after) in [
        (2, 1, None),
        (0, 2, Some(last)),
        (0, 2, Some(LockEventCursor { height: 3, ..last })),
        (2, 2, Some(LockEventCursor { height: 2, ..last })),
    ] {
        assert!(matches!(
            store.lock_history_range(lock(7), start, end, after, 1),
            Err(LockIndexError::InvalidRange)
        ));
    }
    for limit in [0, crate::MAX_LOCK_INDEX_PAGE + 1] {
        assert!(matches!(
            store.lock_history_range(lock(7), 0, 2, None, limit),
            Err(LockIndexError::PageLimit)
        ));
    }
    drop(store);
    remove_test_directory(path);
}

#[test]
fn moving_outpoint_pages_keep_progress_without_requiring_an_old_snapshot() {
    let (path, store) = populated("lock-moving-utxos");
    let first = store.lock_utxos(lock(7), None, 1).unwrap();
    assert_eq!(first.items.len(), 1);
    assert!(first.more);
    let after = first.items[0].outpoint();
    store
        .apply_lock_index(
            head(3),
            &LockIndexUpdate {
                spent: vec![(first.items[0], None)],
                created: vec![record(1, 1, 1, 3, 7), record(6, 0, 1, 3, 7)],
            },
        )
        .unwrap();
    let rest = store.lock_utxos(lock(7), Some(after), 10).unwrap();
    assert_eq!(rest.head, Some(head(3)));
    assert_eq!(
        rest.items
            .iter()
            .map(|row| row.outpoint().transaction_id.0[0])
            .collect::<Vec<_>>(),
        vec![4, 6]
    );
    // Forward history also picks up new keys below the cursor.
    let (tail, _) = store.lock_history_range(lock(7), 2, 3, None, 10).unwrap();
    assert!(
        tail.items
            .iter()
            .any(|event| event.kind == LockEventKind::Received
                && event.record.outpoint().transaction_id.0[0] == 1)
    );
    drop(store);
    remove_test_directory(path);
}
