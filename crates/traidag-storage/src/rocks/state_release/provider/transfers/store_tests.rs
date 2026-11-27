use super::*;
use crate::RetentionFloors;
use crate::rocks::retention_tests::{finalized_head, genesis, state_at};
use crate::rocks::test_support::{remove_test_directory, test_directory};
use crate::rocks::{TraiDagStore, schema};
use rocksdb::WriteBatch;
use std::path::Path;

/// A local storage-boundary fixture, not a certificate or network verification fixture.
pub(super) fn store_at(path: &Path) -> (TraiDagStore, GenesisDescriptor, Hash384) {
    let genesis = genesis();
    let store = TraiDagStore::open_with_genesis(path, genesis).unwrap();
    let cut_id = Hash384([103; 48]);
    let state = state_at(genesis, 100);
    let head = finalized_head(genesis, cut_id, state);
    let mut batch = WriteBatch::default();
    batch.put_cf(
        &store.cf(schema::CF_META).unwrap(),
        crate::rocks::install::FINALIZED_HEAD_KEY,
        head.encode(),
    );
    batch.put_cf(
        &store.cf(schema::CF_CUT_HEIGHT).unwrap(),
        100_u64.to_be_bytes(),
        cut_id.as_bytes(),
    );
    batch.put_cf(
        &store.cf(schema::CF_CUT_STATE).unwrap(),
        cut_id.as_bytes(),
        state.encode(),
    );
    batch.put_cf(
        &store.cf(schema::CF_VERIFIED_FINALITY).unwrap(),
        cut_id.as_bytes(),
        head.encode(),
    );
    store.write_sync(batch).unwrap();
    store.require_retention_provider().unwrap();
    let mut gate = store.state_history.provider.lock().unwrap();
    gate.anchor = Some(100);
    gate.transfers = TransferPins {
        policy: Some(Policy {
            genesis,
            raw: PruningPolicy::new(2, 2_500).unwrap(),
            compact: PruningPolicy::new(7, 2_500).unwrap(),
            maximum_cut_bytes: 128 << 20,
            hard_height_span: 34_560,
        }),
        entries: Vec::new(),
    };
    drop(gate);
    (store, genesis, cut_id)
}

#[test]
fn pending_destructive_checkpoint_refuses_a_pin_even_before_its_actual_floor_moves() {
    let path = test_directory("provider-transfer-pending-floor");
    let (store, genesis, _) = store_at(&path);
    store
        .advance_retention_checkpoint(genesis, RetentionFloors::new(92, 92, 92, 100))
        .unwrap();
    assert_eq!(store.read_body_history_floor().unwrap(), 0);
    let manifest = Hash384([80; 48]);
    store
        .record_retention_package_install(90, manifest)
        .unwrap();
    assert!(
        !store
            .begin_retention_transfer(genesis, [1; 32], 90, manifest, true)
            .unwrap()
    );
    store
        .record_retention_package_install(95, manifest)
        .unwrap();
    assert!(
        store
            .begin_retention_transfer(genesis, [1; 32], 95, manifest, true)
            .unwrap()
    );
    assert_eq!(store.retention_provider_floor_cap().unwrap(), Some(96));
    assert_eq!(
        store.retention_provider_compact_floor_cap().unwrap(),
        Some(95)
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn only_a_matching_locally_finalized_authenticated_head_releases_the_raw_tail_pin() {
    let path = test_directory("provider-transfer-head-binding");
    let (store, genesis, cut_id) = store_at(&path);
    let manifest = Hash384([81; 48]);
    store
        .record_retention_package_install(90, manifest)
        .unwrap();
    assert!(
        store
            .begin_retention_transfer(genesis, [1; 32], 90, manifest, true)
            .unwrap()
    );
    store
        .acknowledge_retention_transfer(genesis, [2; 32], 100, cut_id)
        .unwrap();
    store
        .acknowledge_retention_transfer(genesis, [1; 32], 100, Hash384([99; 48]))
        .unwrap();
    assert_eq!(store.retention_provider_floor_cap().unwrap(), Some(91));
    assert_eq!(store.retained_transfer_packages().unwrap(), vec![90]);
    store
        .acknowledge_retention_transfer(genesis, [1; 32], 100, cut_id)
        .unwrap();
    assert_eq!(store.retention_provider_floor_cap().unwrap(), Some(101));
    assert!(store.retained_transfer_packages().unwrap().is_empty());
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_peer_cannot_pin_a_merely_visible_or_rejected_package() {
    let path = test_directory("provider-transfer-binding");
    let (store, genesis, _) = store_at(&path);
    let manifest = Hash384([82; 48]);
    assert!(
        !store
            .begin_retention_transfer(genesis, [1; 32], 90, manifest, true)
            .unwrap()
    );
    store
        .record_retention_package_install(90, manifest)
        .unwrap();
    assert!(
        !store
            .begin_retention_transfer(genesis, [1; 32], 90, manifest, false)
            .unwrap()
    );
    assert!(
        store
            .begin_retention_transfer(genesis, [1; 32], 90, manifest, true)
            .unwrap()
    );
    assert!(
        store
            .begin_retention_transfer(genesis, [1; 32], 90, manifest, false)
            .unwrap()
    );
    store.reject_retention_provider(90, manifest).unwrap();
    assert!(
        !store
            .begin_retention_transfer(genesis, [1; 32], 90, manifest, true)
            .unwrap()
    );
    assert!(store.retained_transfer_packages().unwrap().is_empty());
    drop(store);
    remove_test_directory(path);
}

#[test]
fn an_ack_waits_for_a_concurrent_install_then_releases_its_own_package() {
    use std::sync::{Barrier, mpsc};
    use std::time::Duration;
    let path = test_directory("provider-transfer-ack-install-contention");
    let (store, genesis, cut_id) = store_at(&path);
    let manifest = Hash384([83; 48]);
    store
        .record_retention_package_install(90, manifest)
        .unwrap();
    assert!(
        store
            .begin_retention_transfer(genesis, [1; 32], 90, manifest, true)
            .unwrap()
    );
    std::thread::scope(|scope| {
        let installing = store.install_lock.lock().unwrap();
        let started = std::sync::Arc::new(Barrier::new(2));
        let (done, completed) = mpsc::sync_channel(1);
        let store = &store;
        let worker_started = std::sync::Arc::clone(&started);
        scope.spawn(move || {
            worker_started.wait();
            let result = store.acknowledge_retention_transfer(genesis, [1; 32], 100, cut_id);
            done.send(result).unwrap();
        });
        started.wait();
        assert!(matches!(
            completed.recv_timeout(Duration::from_millis(50)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        assert_eq!(store.retained_transfer_packages().unwrap(), vec![90]);
        drop(installing);
        completed
            .recv_timeout(Duration::from_secs(3))
            .unwrap()
            .unwrap();
    });
    assert!(store.retained_transfer_packages().unwrap().is_empty());
    assert_eq!(store.retention_provider_floor_cap().unwrap(), Some(101));
    drop(store);
    remove_test_directory(path);
}

mod acknowledgment_queue;
