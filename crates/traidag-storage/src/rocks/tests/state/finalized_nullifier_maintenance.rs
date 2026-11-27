use super::*;
use crate::NullifierKeyMaintenance;
use std::sync::mpsc;
use std::time::Duration;

const WORKER_DEADLINE: Duration = Duration::from_secs(3);

#[test]
fn startup_nullifier_maintenance_finishes_and_preserves_the_canonical_state() {
    let path = test_directory("nullifier-maintenance-startup-lock");
    let (store, genesis, profile, _) = prepared_store(&path);
    let expected = store
        .finalized_state(genesis, profile.into())
        .unwrap()
        .resolved();
    let (finished, result) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let first = store
            .maintain_private_nullifier_keys(genesis, profile.into())
            .unwrap();
        assert!(matches!(
            first,
            NullifierKeyMaintenance::Building | NullifierKeyMaintenance::Ready
        ));
        let mut ready = first;
        for _ in 0..3 {
            ready = store
                .maintain_private_nullifier_keys(genesis, profile.into())
                .unwrap();
            if ready == NullifierKeyMaintenance::Ready {
                break;
            }
        }
        assert_eq!(ready, NullifierKeyMaintenance::Ready);
        let actual = store
            .finalized_state(genesis, profile.into())
            .unwrap()
            .resolved();
        let page = store
            .private_nullifier_key_page(actual.head().height(), None, 512)
            .unwrap();
        assert!(page.keys.is_empty());
        assert!(page.next.is_none());
        drop(store);
        finished.send(actual).unwrap();
    });
    // A recursive mutex regression fails in bounded time instead of hanging this test binary.
    let actual = result
        .recv_timeout(WORKER_DEADLINE)
        .expect("startup maintenance must release the install lock");
    worker.join().unwrap();
    assert_eq!(actual.head(), expected.head());
    assert_eq!(actual.state(), expected.state());
    remove_test_directory(path);
}

#[test]
fn guarded_current_state_checks_lock_provenance_and_accepts_store_clones() {
    let path = test_directory("nullifier-maintenance-current-guard");
    let other_path = test_directory("nullifier-maintenance-foreign-guard");
    {
        let (store, genesis, profile, _) = prepared_store(&path);
        let (other, _, _, _) = prepared_store(&other_path);
        let expected = store
            .finalized_state(genesis, profile.into())
            .unwrap()
            .resolved();
        let foreign = other.acquire_install_lock().unwrap();
        assert!(matches!(
            store.finalized_state_locked(&foreign, genesis, profile.into()),
            Err(FinalizedStateStoreError::InstallLockMismatch)
        ));
        let cloned = store.clone();
        let guard = cloned.acquire_install_lock().unwrap();
        let actual = store
            .finalized_state_locked(&guard, genesis, profile.into())
            .unwrap()
            .resolved();
        assert_eq!(actual.head(), expected.head());
        assert_eq!(actual.state(), expected.state());
    }
    remove_test_directory(path);
    remove_test_directory(other_path);
}

#[test]
fn guarded_current_state_still_rejects_a_corrupt_committed_state_root() {
    let path = test_directory("nullifier-maintenance-current-corrupt");
    {
        let (store, genesis, profile, _) = prepared_store(&path);
        let head = store.finalized_head(genesis, profile.into()).unwrap();
        let guard = store.acquire_install_lock().unwrap();
        store
            .db
            .put_cf(
                &store.cf(schema::CF_CUT_STATE).unwrap(),
                head.cut_id().as_bytes(),
                state(profile, head.height(), 0xe7).encode(),
            )
            .unwrap();
        assert!(
            store
                .finalized_state_locked(&guard, genesis, profile.into())
                .is_err(),
            "an already-owned mutex must not skip canonical root authentication"
        );
    }
    remove_test_directory(path);
}

#[test]
fn guarded_current_state_serializes_a_competing_install_and_preserves_its_view() {
    let path = test_directory("nullifier-maintenance-install-serialization");
    let (store, genesis, profile, _) = prepared_store(&path);
    let guard = store.acquire_install_lock().unwrap();
    let expected = store
        .finalized_state_locked(&guard, genesis, profile.into())
        .unwrap()
        .resolved();
    let competing = store.clone();
    let (started, waiting) = mpsc::channel();
    let (finished, result) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        started.send(()).unwrap();
        let guard = competing.acquire_install_lock().unwrap();
        let actual = competing
            .finalized_state_locked(&guard, genesis, profile.into())
            .unwrap()
            .resolved();
        finished.send(actual).unwrap();
    });
    waiting.recv_timeout(WORKER_DEADLINE).unwrap();
    assert!(
        matches!(
            result.recv_timeout(Duration::from_millis(50)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ),
        "a competing install owner must wait while the state is authenticated"
    );
    drop(guard);
    let actual = result
        .recv_timeout(WORKER_DEADLINE)
        .expect("the next install owner must make progress");
    worker.join().unwrap();
    assert_eq!(actual.head(), expected.head());
    assert_eq!(actual.state(), expected.state());
    drop(store);
    remove_test_directory(path);
}
