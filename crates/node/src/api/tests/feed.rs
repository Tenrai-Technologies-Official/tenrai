use super::*;
use tenrai_client_api::{Hash384Hex, TransactionLifecycle};

fn lock(byte: u8) -> SpendLock {
    SpendLock::key_mldsa65([byte; 40]).unwrap()
}

fn summary(marker: u8, lifecycle: TransactionLifecycle, seen_at_millis: u64) -> TransactionSummary {
    let executed = !lifecycle.is_advisory();
    TransactionSummary {
        transaction_id: Hash384Hex::new(Hash384([marker; 48])),
        lifecycle,
        failure: None,
        finalized_height: executed.then_some(7),
        block_id: executed.then_some(Hash384Hex::new(Hash384([0xb0; 48]))),
        seen_at_millis,
    }
}

#[test]
fn watch_capacity_is_atomic_and_shared_locks_remain_available() {
    let first = lock(1);
    let second = lock(2);
    let third = lock(3);
    let mut watched = BTreeMap::new();
    add_watches(&mut watched, &[first, second], 2).unwrap();
    assert_eq!(
        add_watches(&mut watched, &[first, third], 2),
        Err(WatchError::AtCapacity)
    );
    assert_eq!(watched.len(), 2);
    add_watches(&mut watched, &[first], 2).unwrap();
    assert_eq!(watched.get(&first), Some(&2));
}

#[test]
fn a_finalized_transaction_replaces_its_mempool_entry() {
    let mut ring = VecDeque::new();
    record_transaction(
        &mut ring,
        summary(1, TransactionLifecycle::Processing, 100),
        4,
    );
    record_transaction(
        &mut ring,
        summary(2, TransactionLifecycle::Processing, 110),
        4,
    );
    record_transaction(
        &mut ring,
        summary(1, TransactionLifecycle::Finalized, 200),
        4,
    );

    assert_eq!(
        ring,
        [
            summary(1, TransactionLifecycle::Finalized, 100),
            summary(2, TransactionLifecycle::Processing, 110),
        ]
    );
}

#[test]
fn a_late_mempool_event_keeps_the_final_status() {
    let mut ring = VecDeque::new();
    record_transaction(&mut ring, summary(1, TransactionLifecycle::Failed, 200), 4);
    record_transaction(
        &mut ring,
        summary(1, TransactionLifecycle::Processing, 210),
        4,
    );

    assert_eq!(ring, [summary(1, TransactionLifecycle::Failed, 200)]);
}

#[test]
fn distinct_transactions_still_rotate_out() {
    let mut ring = VecDeque::new();
    for marker in 1..=3 {
        let seen_at_millis = u64::from(marker);
        record_transaction(
            &mut ring,
            summary(marker, TransactionLifecycle::Processing, seen_at_millis),
            2,
        );
    }

    assert_eq!(
        ring,
        [
            summary(2, TransactionLifecycle::Processing, 2),
            summary(3, TransactionLifecycle::Processing, 3),
        ]
    );
}
