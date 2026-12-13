use super::*;

fn lock(marker: u8) -> SpendLock {
    SpendLock::key_mldsa65([marker; 40]).unwrap()
}

fn head(height: u64, marker: u8) -> LockIndexHead {
    LockIndexHead {
        height,
        cut_id: Hash384([marker; 48]),
        state_root: Hash384([marker.saturating_add(1); 48]),
    }
}

fn outpoint(marker: u8, output_index: u32) -> OutPoint {
    OutPoint {
        transaction_id: Hash384([marker; 48]),
        output_index,
    }
}

fn page_cursor(lock: SpendLock, head: LockIndexHead, after: OutPoint) -> UtxoCursor {
    UtxoPageCursor::new(lock, page_anchor(head), outpoint_dto(after)).encode()
}

#[test]
fn balance_history_reverses_a_whole_cut_without_clamping() {
    use tenrai_traidag::{UtxoRecord, UtxoSource};
    let event = |height, kind, marker| LockEvent {
        height,
        kind,
        record: UtxoRecord::new(
            outpoint(marker, 0),
            u128::MAX,
            lock(3),
            u64::from(marker),
            UtxoSource::Regular,
        )
        .unwrap(),
        spender: None,
    };
    let events = [
        event(2, LockEventKind::Spent, 1),
        event(2, LockEventKind::Received, 2),
        event(1, LockEventKind::Received, 1),
    ];
    let balance = LockBalance {
        atoms: u128::MAX,
        utxos: 1,
    };
    let changes = address_changes("test", &events, balance).unwrap();
    assert_eq!(changes[1].balance.atoms(), u128::MAX);
    assert_eq!(changes[1].utxos, 1);
    assert!(address_changes("test", &events[1..], LockBalance::default()).is_err());
    assert!(address_changes("test", &events[..1], balance).is_err());
}

#[test]
fn an_utxo_cursor_binds_the_lock_snapshot_and_outpoint() {
    let expected_lock = lock(3);
    let expected_anchor = head(42, 7);
    let expected_after = outpoint(9, 11);
    let cursor = page_cursor(expected_lock, expected_anchor, expected_after);

    let parsed = decode_utxo_cursor(&cursor).unwrap();
    assert_eq!(parsed.lock(), expected_lock);
    assert_eq!(parsed.anchor(), page_anchor(expected_anchor));
    assert_eq!(parsed.after(), outpoint_dto(expected_after));
}

#[test]
fn an_utxo_cursor_rejects_unknown_versions() {
    let cursor = page_cursor(lock(4), head(6, 8), outpoint(10, 12));
    let mut bytes = hex::decode(cursor.as_str()).unwrap();
    bytes[0] = 2;

    let invalid = UtxoCursor::new(hex::encode(bytes)).unwrap();
    assert!(decode_utxo_cursor(&invalid).is_err());
}

#[test]
fn an_utxo_cursor_cannot_be_reused_for_another_lock() {
    let encoded = page_cursor(lock(5), head(7, 9), outpoint(11, 13));
    let cursor = decode_utxo_cursor(&encoded).unwrap();
    assert!(cursor_lock_matches(Some(cursor), lock(6)).is_err());
}

#[test]
fn a_continuation_stops_when_the_finalized_snapshot_moves() {
    assert!(
        cursor_anchor_matches(Some(page_anchor(head(7, 9))), page_anchor(head(8, 10))).is_err()
    );
    assert!(cursor_anchor_matches(Some(page_anchor(head(7, 9))), page_anchor(head(7, 9))).is_ok());
}
