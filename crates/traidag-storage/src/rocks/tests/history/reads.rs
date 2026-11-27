use super::TraiDagStore;
use super::history::HistoryError;
use crate::rocks::test_support::{remove_test_directory, test_directory};
use crate::{
    AvailableWorkRecordError, CUT_AVAILABILITY_RECORD_PREFIX_BYTES, CUT_AVAILABILITY_RECORD_VERSION,
};
use std::path::PathBuf;
use tenrai_primitives::Hash384;
use tenrai_traidag::{ConsensusProfile, GenesisDescriptor};

fn prepared(label: &str) -> (PathBuf, TraiDagStore, GenesisDescriptor, ConsensusProfile) {
    let path = test_directory(label);
    let (store, genesis, profile, _) = super::epoch_snapshot_tests::prepared_store(&path);
    (path, store, genesis, profile)
}

#[test]
fn a_height_with_no_retained_cut_is_reported_as_absent() {
    let (path, store, genesis, profile) = prepared("history-absent-height");
    assert_eq!(store.cut_id_at_height(9_999).unwrap(), None);
    assert!(
        store
            .historical_candidate_at(genesis, profile.into(), 9_999)
            .unwrap()
            .is_none(),
        "an unknown height has no certified candidate"
    );
    assert!(
        store
            .historical_cut(genesis, profile.into(), 9_999)
            .unwrap()
            .is_none(),
        "an unknown height is not served"
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_historical_candidate_does_not_require_registration_history() {
    let path = test_directory("history-candidate-without-registration");
    let (store, genesis, profile, anchor) = super::epoch_snapshot_tests::prepared_store(&path);
    let height = anchor.finalized_height();

    assert!(
        store
            .historical_cut(genesis, profile.into(), height)
            .unwrap()
            .is_none(),
        "the fixture intentionally stores no replay registration record"
    );
    let candidate = store
        .historical_candidate_at(genesis, profile.into(), height)
        .unwrap()
        .expect("the certified cut remains available");
    assert_eq!(candidate.id(), anchor.finalized_cut_id());
    assert_eq!(candidate.commitment().height(), height);
    assert_eq!(candidate.state().root(), anchor.finalized_state_root());

    drop(store);
    remove_test_directory(path);
}

#[test]
fn work_that_was_never_stored_is_simply_unavailable() {
    let (path, store, _, profile) = prepared("history-absent-work");
    assert!(
        store
            .retained_work(profile.into(), Hash384([7; 48]))
            .unwrap()
            .is_none()
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_pruned_body_makes_its_block_unavailable_rather_than_broken() {
    let (path, store, _, profile) = prepared("history-pruned-body");
    let block_id = Hash384([3; 48]);
    store
        .db
        .put_cf(
            &store.cf(crate::rocks::schema::CF_WORK_HEADER).unwrap(),
            block_id.as_bytes(),
            vec![0_u8; crate::RETAINED_HEADER_BYTES],
        )
        .unwrap();

    // Header kept, body gone, as after pruning; it must read as "cannot serve".
    assert!(
        store
            .retained_work(profile.into(), block_id)
            .unwrap()
            .is_none()
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_corrupt_height_index_entry_is_rejected() {
    let (path, store, _, _) = prepared("history-corrupt-index");
    store
        .db
        .put_cf(
            &store.cf(crate::rocks::schema::CF_CUT_HEIGHT).unwrap(),
            7_u64.to_be_bytes(),
            b"short",
        )
        .unwrap();
    assert!(matches!(
        store.cut_id_at_height(7),
        Err(HistoryError::HeightMismatch)
    ));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn the_retained_horizon_of_a_fresh_store_is_past_its_head() {
    let (path, store, genesis, profile) = prepared("history-horizon");
    assert_eq!(
        store.retained_horizon(genesis, profile.into(), 0).unwrap(),
        1
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn availability_history_is_decoded_under_its_block_and_cut_keys() {
    let (path, store, _, profile) = prepared("history-availability-records");
    let block_id = Hash384([41; 48]);
    store
        .db
        .put_cf(
            &store
                .cf(crate::rocks::schema::CF_WORK_AVAILABILITY)
                .unwrap(),
            block_id.as_bytes(),
            [0_u8],
        )
        .unwrap();
    assert!(matches!(
        store.available_work_record(profile.into(), block_id),
        Err(HistoryError::AvailableWork(
            AvailableWorkRecordError::WrongLength
        ))
    ));

    let height = 91;
    let cut_id = Hash384([42; 48]);
    store
        .db
        .put_cf(
            &store.cf(crate::rocks::schema::CF_CUT_AVAILABILITY).unwrap(),
            cut_id.as_bytes(),
            cut_availability_bytes(height, cut_id),
        )
        .unwrap();
    store
        .db
        .put_cf(
            &store.cf(crate::rocks::schema::CF_CUT_HEIGHT).unwrap(),
            height.to_be_bytes(),
            cut_id.as_bytes(),
        )
        .unwrap();

    let by_id = store
        .cut_availability_record(profile.into(), cut_id)
        .unwrap()
        .unwrap();
    assert_eq!(by_id.finalized_cut_id(), cut_id);
    assert_eq!(by_id.finalized_height(), height);
    assert_eq!(
        store
            .cut_availability_record_at(profile.into(), height)
            .unwrap()
            .unwrap(),
        by_id
    );

    drop(store);
    remove_test_directory(path);
}

#[test]
fn availability_history_rejects_a_record_under_the_wrong_cut_key() {
    let (path, store, _, profile) = prepared("history-availability-key-mismatch");
    let record_cut_id = Hash384([43; 48]);
    let storage_cut_id = Hash384([44; 48]);
    store
        .db
        .put_cf(
            &store.cf(crate::rocks::schema::CF_CUT_AVAILABILITY).unwrap(),
            storage_cut_id.as_bytes(),
            cut_availability_bytes(92, record_cut_id),
        )
        .unwrap();
    assert!(matches!(
        store.cut_availability_record(profile.into(), storage_cut_id),
        Err(HistoryError::AvailabilityCutMismatch)
    ));

    drop(store);
    remove_test_directory(path);
}

fn cut_availability_bytes(height: u64, cut_id: Hash384) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(CUT_AVAILABILITY_RECORD_PREFIX_BYTES);
    bytes.extend_from_slice(&CUT_AVAILABILITY_RECORD_VERSION.to_be_bytes());
    bytes.extend_from_slice(&height.to_be_bytes());
    for hash in [
        cut_id,
        Hash384([2; 48]),
        Hash384([3; 48]),
        Hash384([4; 48]),
        Hash384([5; 48]),
        Hash384([6; 48]),
    ] {
        bytes.extend_from_slice(hash.as_bytes());
    }
    bytes.extend_from_slice(&[0; 12]);
    assert_eq!(bytes.len(), CUT_AVAILABILITY_RECORD_PREFIX_BYTES);
    bytes
}
