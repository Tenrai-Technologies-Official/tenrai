use super::*;
use tenrai_traidag::{UtxoRecord, UtxoSource};

fn lock(marker: u8) -> SpendLock {
    SpendLock::key_mldsa65([marker; 40]).unwrap()
}
fn event(height: u64) -> LockEvent {
    LockEvent {
        height,
        kind: LockEventKind::Spent,
        spender: Some(Hash384([4; 48])),
        record: UtxoRecord::new(
            OutPoint {
                transaction_id: Hash384([3; 48]),
                output_index: 9,
            },
            1,
            lock(7),
            1,
            UtxoSource::Regular,
        )
        .unwrap(),
    }
}
fn query(start: Option<u64>, end: Option<u64>, cursor: Option<String>) -> HistoryQuery {
    HistoryQuery {
        after_height: start,
        at_height: end,
        cursor,
        limit: Some(256),
    }
}

#[test]
fn forward_cursor_binds_address_finite_range_and_strict_position() {
    let encoded = encode_cursor(lock(7), 10, 20, &event(15));
    assert_eq!(encoded.as_str().len(), 238);
    let last = decode_cursor(encoded.as_str(), lock(7), 10, 20).unwrap();
    assert_eq!(
        (last.height, last.kind, last.outpoint.output_index),
        (15, LockEventKind::Spent, 9)
    );
    for (owner, start, end) in [
        (lock(8), 10, 20),
        (lock(7), 9, 20),
        (lock(7), 10, 21),
        (lock(7), 15, 20),
    ] {
        assert!(decode_cursor(encoded.as_str(), owner, start, end).is_err());
    }
    assert!(decode_event_cursor(encoded.as_str()).is_err());
    assert!(decode_cursor(event_cursor(&event(15)).as_str(), lock(7), 10, 20).is_err());
}

#[test]
fn corrupt_or_noncanonical_forward_cursors_fail_without_panicking() {
    let text = encode_cursor(lock(7), 10, 20, &event(15))
        .as_str()
        .to_owned();
    for len in 0..text.len() {
        assert!(decode_cursor(&text[..len], lock(7), 10, 20).is_err());
    }
    assert!(decode_cursor(&text.to_uppercase(), lock(7), 10, 20).is_err());
    for (offset, value) in [(0, 2), (66, 2)] {
        let mut bytes = hex::decode(&text).unwrap();
        bytes[offset] = value;
        assert!(decode_cursor(&hex::encode(bytes), lock(7), 10, 20).is_err());
    }
}

#[test]
fn paired_heights_select_the_mode_and_equal_range_never_accepts_a_position() {
    assert!(query(None, None, None).range(lock(7)).unwrap().is_none());
    for (start, end) in [(Some(1), None), (None, Some(2)), (Some(3), Some(2))] {
        assert!(query(start, end, None).range(lock(7)).is_err());
    }
    assert!(
        query(Some(u64::MAX), Some(u64::MAX), None)
            .range(lock(7))
            .is_ok()
    );
    let old = encode_cursor(lock(7), 1, 2, &event(2));
    assert!(
        query(Some(2), Some(2), Some(old.as_str().to_owned()))
            .range(lock(7))
            .is_err()
    );
    assert_eq!(MAX_HISTORY_PAGE_LIMIT, 256);
}

#[test]
fn unavailable_index_and_retired_history_have_distinct_typed_failures() {
    assert_eq!(
        range_failure(LockIndexError::IndexBehind),
        Failure::unavailable("the address index has not reached at_height")
    );
    assert_eq!(
        range_failure(LockIndexError::HistoryNotHeld),
        Failure::not_held("this node does not hold the complete history range")
    );
}
