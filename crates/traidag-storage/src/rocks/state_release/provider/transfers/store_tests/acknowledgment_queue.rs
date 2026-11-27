use super::*;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

fn pin(store: &TraiDagStore, genesis: GenesisDescriptor, identity: u8) {
    let manifest = Hash384([83; 48]);
    store
        .record_retention_package_install(90, manifest)
        .unwrap();
    assert!(
        store
            .begin_retention_transfer(genesis, [identity; 32], 90, manifest, true)
            .unwrap()
    );
}

fn idle(store: &TraiDagStore) {
    assert_eq!(
        store.retention_transfer_acknowledgments_for_test().unwrap(),
        (0, false)
    );
}

#[test]
fn a_busy_physical_ack_keeps_other_pinned_peers_and_refuses_an_unpinned_flood() {
    let path = test_directory("provider-ack-bounded-fairness");
    let (store, genesis, cut_id) = store_at(&path);
    for identity in 1..=8 {
        pin(&store, genesis, identity);
    }
    let installing = store.install_lock.lock().unwrap();
    let job = store
        .try_queue_retention_transfer_acknowledgment(genesis, [1; 32], 100, cut_id)
        .unwrap()
        .unwrap();
    let (done, completed) = mpsc::sync_channel(1);
    let physical = std::thread::spawn(move || {
        done.send(job()).unwrap();
    });
    let deadline = Instant::now() + Duration::from_secs(3);
    while store.retention_transfer_acknowledgments_for_test().unwrap() != (0, true) {
        assert!(
            Instant::now() < deadline,
            "the physical worker did not take its first ACK"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    for identity in 2..=8 {
        assert!(
            store
                .try_queue_retention_transfer_acknowledgment(genesis, [identity; 32], 100, cut_id)
                .unwrap()
                .is_none(),
            "one physical drain owns the whole FIFO"
        );
    }
    for index in 0..1_000_u32 {
        let mut hostile = [99; 32];
        hostile[..4].copy_from_slice(&index.to_be_bytes());
        assert!(
            store
                .try_queue_retention_transfer_acknowledgment(genesis, hostile, 100, cut_id)
                .unwrap()
                .is_none()
        );
    }
    for _ in 0..1_000 {
        assert!(
            store
                .try_queue_retention_transfer_acknowledgment(genesis, [1; 32], 100, cut_id)
                .unwrap()
                .is_none()
        );
    }
    assert_eq!(
        store.retention_transfer_acknowledgments_for_test().unwrap(),
        (8, true)
    );
    // Pin replacement/progress clones cannot reset this independent local queue.
    {
        let mut gate = store.state_history.provider.lock().unwrap();
        gate.transfers = gate.transfers.clone();
    }
    assert_eq!(
        store.retention_transfer_acknowledgments_for_test().unwrap(),
        (8, true)
    );
    assert!(matches!(
        completed.recv_timeout(Duration::from_millis(30)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    drop(installing);
    completed
        .recv_timeout(Duration::from_secs(3))
        .unwrap()
        .unwrap();
    physical.join().unwrap();
    idle(&store);
    assert!(
        store.retained_transfer_packages().unwrap().is_empty(),
        "all eight pinned peers advance despite the first peer's repeated Hellos"
    );
    assert_eq!(store.retention_provider_floor_cap().unwrap(), Some(101));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn dropping_an_unstarted_job_keeps_the_fifo_and_allows_another_genuine_hello_to_restart_it() {
    let path = test_directory("provider-ack-cancel-before-spawn");
    let (store, genesis, cut_id) = store_at(&path);
    pin(&store, genesis, 1);
    pin(&store, genesis, 2);
    let cancelled = store
        .try_queue_retention_transfer_acknowledgment(genesis, [1; 32], 100, cut_id)
        .unwrap()
        .unwrap();
    assert!(
        store
            .try_queue_retention_transfer_acknowledgment(genesis, [2; 32], 100, cut_id)
            .unwrap()
            .is_none()
    );
    drop(cancelled);
    assert_eq!(
        store.retention_transfer_acknowledgments_for_test().unwrap(),
        (2, false)
    );
    let resumed = store
        .try_queue_retention_transfer_acknowledgment(genesis, [2; 32], 100, cut_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        store.retention_transfer_acknowledgments_for_test().unwrap(),
        (2, true)
    );
    resumed().unwrap();
    idle(&store);
    assert!(store.retained_transfer_packages().unwrap().is_empty());
    drop(store);
    remove_test_directory(path);
}

#[test]
fn an_owned_physical_job_keeps_the_actual_database_lock_after_logical_owners_drop() {
    let path = test_directory("provider-ack-physical-owner");
    let (store, genesis, cut_id) = store_at(&path);
    pin(&store, genesis, 1);
    let weak_db = Arc::downgrade(&store.db);
    let job = store
        .try_queue_retention_transfer_acknowledgment(genesis, [1; 32], 100, cut_id)
        .unwrap()
        .unwrap();
    let (resume, resumed) = mpsc::sync_channel(1);
    let physical = std::thread::spawn(move || {
        resumed.recv().unwrap();
        job().unwrap();
    });
    drop(store);
    assert!(
        weak_db.upgrade().is_some(),
        "dropping the swarm cannot release its physical write owner"
    );
    assert!(
        TraiDagStore::open_with_genesis(&path, genesis).is_err(),
        "a second database owner must wait for the old physical operation"
    );
    resume.send(()).unwrap();
    physical.join().unwrap();
    assert!(weak_db.upgrade().is_none());
    let reopened = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    drop(reopened);
    remove_test_directory(path);
}

#[test]
fn admission_is_nonblocking_and_does_not_create_or_renew_a_lease() {
    let path = test_directory("provider-ack-admission");
    let (store, genesis, cut_id) = store_at(&path);
    let before = store
        .db
        .get_cf(
            &store.cf(schema::CF_RETENTION).unwrap(),
            super::super::codec::KEY,
        )
        .unwrap();
    for _ in 0..100 {
        assert!(
            store
                .try_queue_retention_transfer_acknowledgment(genesis, [1; 32], 100, cut_id)
                .unwrap()
                .is_none()
        );
    }
    assert_eq!(
        store
            .db
            .get_cf(
                &store.cf(schema::CF_RETENTION).unwrap(),
                super::super::codec::KEY
            )
            .unwrap(),
        before
    );
    pin(&store, genesis, 1);
    {
        let _busy = store.state_history.provider.lock().unwrap();
        assert!(
            store
                .try_queue_retention_transfer_acknowledgment(genesis, [1; 32], 100, cut_id)
                .unwrap()
                .is_none(),
            "the swarm never waits on the provider mutex"
        );
    }
    idle(&store);
    let before = store
        .db
        .get_cf(
            &store.cf(schema::CF_RETENTION).unwrap(),
            super::super::codec::KEY,
        )
        .unwrap();
    let job = store
        .try_queue_retention_transfer_acknowledgment(genesis, [1; 32], 100, cut_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        store
            .db
            .get_cf(
                &store.cf(schema::CF_RETENTION).unwrap(),
                super::super::codec::KEY
            )
            .unwrap(),
        before,
        "an admitted queue item does not extend pin expiry"
    );
    drop(job);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn coalescing_keeps_the_newest_own_head_and_bad_claims_cannot_release_another_peer() {
    let path = test_directory("provider-ack-head-binding");
    let (store, genesis, cut_id) = store_at(&path);
    pin(&store, genesis, 1);
    pin(&store, genesis, 2);
    let job = store
        .try_queue_retention_transfer_acknowledgment(genesis, [1; 32], 100, cut_id)
        .unwrap()
        .unwrap();
    assert!(
        store
            .try_queue_retention_transfer_acknowledgment(genesis, [1; 32], 99, Hash384([12; 48]))
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .try_queue_retention_transfer_acknowledgment(genesis, [2; 32], 100, Hash384([13; 48]))
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store.retention_transfer_acknowledgments_for_test().unwrap(),
        (2, true)
    );
    job().unwrap();
    assert_eq!(
        store.retained_transfer_packages().unwrap(),
        vec![90],
        "the bad peer's actual pin survives its wrong canonical-cut claim"
    );
    {
        let gate = store.state_history.provider.lock().unwrap();
        let first = gate
            .transfers
            .entries
            .iter()
            .find(|pin| pin.identity == [1; 32])
            .unwrap();
        let second = gate
            .transfers
            .entries
            .iter()
            .find(|pin| pin.identity == [2; 32])
            .unwrap();
        assert!(first.tail_started);
        assert!(!second.tail_started);
    }
    idle(&store);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_failed_physical_drain_clears_running_without_claiming_any_pin_was_released() {
    let path = test_directory("provider-ack-failed-write");
    let (store, genesis, cut_id) = store_at(&path);
    pin(&store, genesis, 1);
    pin(&store, genesis, 2);
    let job = store
        .try_queue_retention_transfer_acknowledgment(genesis, [1; 32], 100, cut_id)
        .unwrap()
        .unwrap();
    assert!(
        store
            .try_queue_retention_transfer_acknowledgment(genesis, [2; 32], 100, cut_id)
            .unwrap()
            .is_none()
    );
    // Poisoning is a genuine storage failure. It must fail closed and still drain local work.
    std::thread::scope(|scope| {
        let locked = &store.install_lock;
        assert!(
            scope
                .spawn(move || {
                    let _guard = locked.lock().unwrap();
                    panic!("injected install failure");
                })
                .join()
                .is_err()
        );
    });
    assert!(job().is_err());
    idle(&store);
    assert_eq!(store.retained_transfer_packages().unwrap(), vec![90]);
    drop(store);
    remove_test_directory(path);
}
