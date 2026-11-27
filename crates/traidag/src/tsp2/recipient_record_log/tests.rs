use super::*;
use crate::tsp2::Tsp2OwnerAuthorizationCommitment;
use tenrai_auth::ML_KEM768_PUBLIC_KEY_BYTES;
use tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES;

fn owner(marker: u8) -> SpendLock {
    SpendLock::for_mldsa65(&[marker; MLDSA65_PUBLIC_KEY_BYTES])
}

fn record(marker: u8) -> Tsp2RecipientRecord {
    let mut key = [0; ML_KEM768_PUBLIC_KEY_BYTES];
    key[2] = marker;
    Tsp2RecipientRecord::new(
        key,
        Tsp2OwnerAuthorizationCommitment::from_hash384(Hash384([marker.wrapping_add(1); 48]))
            .unwrap(),
    )
    .unwrap()
}

#[test]
fn canonical_state_and_private_membership_bind_the_exact_record() {
    let mut log = Tsp2RecipientRecordLog::empty();
    log.append(owner(1), record(11)).unwrap();
    log.append(owner(2), record(12)).unwrap();

    let state = log.state().clone();
    assert_eq!(
        Tsp2RecipientRecordLogState::from_canonical_bytes(&state.canonical_bytes()),
        Ok(state.clone())
    );
    let witness = log.membership_witness(1).unwrap();
    assert_eq!(witness.owner(), owner(2));
    assert_eq!(witness.record(), &record(12));
    assert!(witness.verify_against_state(&state).is_ok());
    assert_ne!(
        witness.record_digest().unwrap(),
        record(12).digest_for_owner(owner(1)).unwrap()
    );
}

#[test]
fn changing_owner_record_or_path_breaks_membership() {
    let mut log = Tsp2RecipientRecordLog::empty();
    log.append(owner(1), record(11)).unwrap();
    log.append(owner(2), record(12)).unwrap();
    let state = log.state().clone();

    let mut owner_changed = log.membership_witness(1).unwrap();
    owner_changed.owner = owner(3);
    assert_eq!(
        owner_changed.verify_against_state(&state),
        Err(Tsp2RecipientRecordLogError::WitnessRootMismatch)
    );

    let mut record_changed = log.membership_witness(1).unwrap();
    record_changed.record = record(13);
    assert_eq!(
        record_changed.verify_against_state(&state),
        Err(Tsp2RecipientRecordLogError::WitnessRootMismatch)
    );

    let mut path_changed = log.membership_witness(1).unwrap();
    path_changed.siblings[0] = Hash384([0x77; 48]);
    assert_eq!(
        path_changed.verify_against_state(&state),
        Err(Tsp2RecipientRecordLogError::WitnessRootMismatch)
    );
}

#[test]
fn full_cursor_state_requires_the_canonical_root_sentinel() {
    let empty = empty_subtree_hashes();
    let root = Hash384([0x61; 48]);
    let mut frontier = std::array::from_fn(|level| empty[level]);
    frontier[LOG_LEVELS - 1] = root;
    assert!(
        Tsp2RecipientRecordLogState::from_parts(
            root,
            TSP2_RECIPIENT_RECORD_LOG_CAPACITY,
            frontier,
        )
        .is_ok()
    );

    let mut mismatched = frontier;
    mismatched[LOG_LEVELS - 1] = Hash384([0x62; 48]);
    assert_eq!(
        Tsp2RecipientRecordLogState::from_parts(
            root,
            TSP2_RECIPIENT_RECORD_LOG_CAPACITY,
            mismatched,
        ),
        Err(Tsp2RecipientRecordLogError::InconsistentFrontier)
    );
}

fn row(marker: u8) -> Vec<u8> {
    let mut row = owner(marker).as_bytes().to_vec();
    row.extend_from_slice(&record(marker).encode());
    row
}

#[test]
fn rows_in_index_order_rebuild_the_log_with_little_held() {
    let mut log = Tsp2RecipientRecordLog::empty();
    let mut replay = Tsp2RecordLogReplay::default();
    for marker in 1..=8 {
        log.append(owner(marker), record(marker)).unwrap();
        let index = u64::from(marker) - 1;
        assert_eq!(
            replay
                .accept(snapshot_record_row_key(index), &row(marker))
                .unwrap(),
            index
        );
        assert_eq!(replay.state(), log.state());
    }
}

#[test]
fn a_row_out_of_place_or_of_another_shape_is_refused() {
    let mut replay = Tsp2RecordLogReplay::new();
    replay.accept(snapshot_record_row_key(0), &row(1)).unwrap();
    let before = replay.state().clone();
    assert!(
        replay.accept(snapshot_record_row_key(0), &row(2)).is_err(),
        "the index again"
    );
    assert!(
        replay.accept(snapshot_record_row_key(2), &row(2)).is_err(),
        "an index skipped"
    );
    assert!(
        replay
            .accept(snapshot_record_row_key(1), &row(2)[1..])
            .is_err(),
        "too short"
    );
    let mut longer = row(2);
    longer.push(0);
    assert!(
        replay.accept(snapshot_record_row_key(1), &longer).is_err(),
        "too long"
    );
    assert_eq!(replay.state(), &before, "none of them moved the log");
}

#[test]
fn another_record_leads_to_another_log() {
    let (mut first, mut second) = (Tsp2RecordLogReplay::new(), Tsp2RecordLogReplay::new());
    first.accept(snapshot_record_row_key(0), &row(1)).unwrap();
    second.accept(snapshot_record_row_key(0), &row(2)).unwrap();
    assert_ne!(first.state(), second.state());
}
