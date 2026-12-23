use super::TraiDagStore;
use crate::{
    StoreIdentity,
    rocks::test_support::{remove_test_directory, test_directory},
};
use rocksdb::WriteBatch;
use std::sync::mpsc;
use std::time::Duration;
use tenrai_primitives::Hash384;
use tenrai_traidag::{VoteBody, VotePhase};

fn identity() -> StoreIdentity {
    StoreIdentity::new(Hash384([1; 48]), Hash384([2; 48]), Hash384([3; 48])).unwrap()
}

fn body(view: u64) -> VoteBody {
    VoteBody::new(
        identity().chain_id(),
        1,
        Hash384([4; 48]),
        5,
        view,
        VotePhase::Prevote,
        Hash384([6; 48]),
    )
}

#[test]
fn journal_records_wait_in_the_log_until_one_sync_covers_them() {
    let path = test_directory("logged-writes-sync");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    assert!(!store.has_logged_records());

    store.reserve_vote_body(7, body(1)).unwrap();
    store.reserve_vote_body(7, body(2)).unwrap();
    assert!(store.has_logged_records());

    store.sync_logged().unwrap();
    assert!(!store.has_logged_records());
    store.sync_logged().unwrap();

    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_synced_write_covers_what_was_logged_before() {
    let path = test_directory("logged-writes-covered");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    store.reserve_vote_body(7, body(1)).unwrap();

    let before = store.db.latest_sequence_number();
    store.write_sync(WriteBatch::default()).unwrap();

    assert!(!store.has_logged_records());
    assert!(
        store
            .durable_through
            .load(std::sync::atomic::Ordering::Acquire)
            >= before
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn logged_records_survive_a_restart_of_the_process() {
    let path = test_directory("logged-writes-restart");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    store.reserve_vote_body(7, body(1)).unwrap();
    drop(store);

    let store = TraiDagStore::open(&path, identity()).unwrap();
    assert!(matches!(
        store.reserve_vote_body(
            7,
            VoteBody::new(
                identity().chain_id(),
                1,
                Hash384([4; 48]),
                5,
                1,
                VotePhase::Prevote,
                Hash384([9; 48]),
            )
        ),
        Err(super::SignerSafetyStoreError::Equivocation)
    ));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_store_opened_again_logs_into_reused_files_and_keeps_every_synced_vote() {
    let path = test_directory("logged-writes-reused-logs");
    drop(TraiDagStore::open(&path, identity()).unwrap());

    let store = TraiDagStore::open(&path, identity()).unwrap();
    for view in 1..=4 {
        store.reserve_vote_body(7, body(view)).unwrap();
        store.sync_logged().unwrap();
        for name in super::schema::COLUMN_FAMILY_NAMES {
            store.db.flush_cf(&store.cf(name).unwrap()).unwrap();
        }
    }
    // The last vote is only in a reused log file, behind which older records remain.
    store.reserve_vote_body(7, body(5)).unwrap();
    store.sync_logged().unwrap();
    drop(store);
    let rocks_log = std::fs::read_to_string(path.join("LOG")).unwrap();
    assert!(rocks_log.contains("from recycle list"));

    let store = TraiDagStore::open(&path, identity()).unwrap();
    for view in 1..=5 {
        assert!(matches!(
            store.reserve_vote_body(
                7,
                VoteBody::new(
                    identity().chain_id(),
                    1,
                    Hash384([4; 48]),
                    5,
                    view,
                    VotePhase::Prevote,
                    Hash384([9; 48]),
                )
            ),
            Err(super::SignerSafetyStoreError::Equivocation)
        ));
    }
    drop(store);
    remove_test_directory(path);
}

#[test]
fn publication_waits_for_an_in_flight_durability_barrier() {
    for synchronous_write in [false, true] {
        let path = test_directory(if synchronous_write {
            "logged-writes-concurrent-synced-write"
        } else {
            "logged-writes-concurrent-sync"
        });
        let store = TraiDagStore::open(&path, identity()).unwrap();
        store.reserve_vote_body(7, body(1)).unwrap();
        let (entered_tx, entered_rx) = mpsc::sync_channel(0);
        let (release_tx, release_rx) = mpsc::sync_channel(0);
        let first_store = store.clone();
        let first = std::thread::spawn(move || {
            super::DURABILITY_TEST_HOOK.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(move || {
                    entered_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    Ok(())
                }));
            });
            if synchronous_write {
                first_store.write_sync(WriteBatch::default())
            } else {
                first_store.sync_logged()
            }
        });
        // The first barrier has consumed the dirty flag but has not reached RocksDB yet.
        entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(!store.has_logged_records());
        let barrier_is_held = matches!(
            store.durability_lock.try_lock(),
            Err(std::sync::TryLockError::WouldBlock),
        );
        let (started_tx, started_rx) = mpsc::sync_channel(0);
        let (published_tx, published_rx) = mpsc::sync_channel(1);
        let publisher_store = store.clone();
        let publisher = std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            publisher_store.sync_logged().unwrap();
            published_tx.send(()).unwrap();
        });
        started_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        let before_sync_completed = published_rx.recv_timeout(Duration::from_millis(100));
        // Always release/join before asserting, even on the vulnerable implementation.
        release_tx.send(()).unwrap();
        first.join().unwrap().unwrap();
        publisher.join().unwrap();
        assert!(barrier_is_held);
        assert!(matches!(
            before_sync_completed,
            Err(mpsc::RecvTimeoutError::Timeout)
        ));

        drop(store);
        let store = TraiDagStore::open(&path, identity()).unwrap();
        assert_eq!(
            store.vote_intent(7, vote_slot(body(1))).unwrap(),
            Some(body(1))
        );
        drop(store);
        remove_test_directory(path);
    }
}

fn vote_slot(body: VoteBody) -> super::VoteIntentSlot {
    super::VoteIntentSlot::new(
        body.protocol_version(),
        body.validator_set_id(),
        body.height(),
        body.view(),
        body.phase(),
    )
}

#[test]
fn a_write_logged_during_a_barrier_is_not_marked_clean_by_that_barrier() {
    let path = test_directory("logged-writes-during-sync");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    store.reserve_vote_body(7, body(1)).unwrap();
    let concurrent_store = store.clone();
    super::DURABILITY_TEST_HOOK.with(|cell| {
        *cell.borrow_mut() = Some(Box::new(move || {
            concurrent_store.reserve_vote_body(7, body(2)).unwrap();
            Ok(())
        }));
    });
    store.sync_logged().unwrap();
    assert!(store.has_logged_records());
    store.sync_logged().unwrap();
    assert!(!store.has_logged_records());
    drop(store);
    remove_test_directory(path);
}

#[test]
fn failed_durability_barriers_preserve_the_dirty_flag_for_retry() {
    let path = test_directory("logged-writes-failed-sync");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    for (view, synchronous_write) in [(1, false), (2, true)] {
        store.reserve_vote_body(7, body(view)).unwrap();
        super::DURABILITY_TEST_HOOK.with(|cell| {
            *cell.borrow_mut() = Some(Box::new(|| {
                Err(super::StoreError::Io(std::io::Error::other(
                    "injected sync failure",
                )))
            }));
        });
        let result = if synchronous_write {
            store.write_sync(WriteBatch::default())
        } else {
            store.sync_logged()
        };
        assert!(matches!(result, Err(super::StoreError::Io(_))));
        assert!(store.has_logged_records());
        store.sync_logged().unwrap();
        assert!(!store.has_logged_records());
    }
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_failed_synced_write_from_a_clean_journal_still_requires_a_retry_barrier() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    let path = test_directory("logged-writes-clean-failed-sync");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    assert!(!store.has_logged_records());
    let key = b"test-visible-write-before-sync-failure";
    let value = b"the WAL write was accepted";
    let column = store.cf(super::schema::CF_META).unwrap();
    let mut batch = WriteBatch::default();
    batch.put_cf(&column, key, value);
    drop(column);

    let failing_store = store.clone();
    super::DURABILITY_TEST_HOOK.with(|cell| {
        *cell.borrow_mut() = Some(Box::new(move || {
            // Model an accepted write followed by an ambiguous sync error. A read can now
            // see the record, although no durability barrier has acknowledged it.
            let column = failing_store.cf(super::schema::CF_META)?;
            failing_store.db.put_cf(&column, key, value)?;
            Err(super::StoreError::Io(std::io::Error::other(
                "injected sync failure",
            )))
        }));
    });
    assert!(matches!(
        store.write_sync(batch),
        Err(super::StoreError::Io(_))
    ));
    assert_eq!(store.meta(key).unwrap().as_slice(), value.as_slice());
    assert!(store.has_logged_records());

    let retried = Arc::new(AtomicBool::new(false));
    let noted_retry = Arc::clone(&retried);
    super::DURABILITY_TEST_HOOK.with(|cell| {
        *cell.borrow_mut() = Some(Box::new(move || {
            noted_retry.store(true, Ordering::Release);
            Ok(())
        }));
    });
    store.sync_logged().unwrap();
    assert!(retried.load(Ordering::Acquire));
    assert!(!store.has_logged_records());
    drop(store);
    remove_test_directory(path);
}

#[test]
fn logged_write_errors_from_a_clean_journal_require_a_retry_barrier() {
    for unless_slowed in [false, true] {
        let path = test_directory(if unless_slowed {
            "logged-writes-clean-unless-slowed-error"
        } else {
            "logged-writes-clean-write-error"
        });
        let store = TraiDagStore::open(&path, identity()).unwrap();
        // A dropped column produces a real non-Incomplete write error without relying on
        // disk exhaustion, filesystem permissions, timing or an external database.
        let column_name = "test-dropped-write-column";
        store
            .db
            .create_cf(column_name, &rocksdb::Options::default())
            .unwrap();
        let batch = {
            let column = store.db.cf_handle(column_name).unwrap();
            let mut batch = WriteBatch::default();
            batch.put_cf(&column, b"key", b"value");
            batch
        };
        store.db.drop_cf(column_name).unwrap();
        assert!(!store.has_logged_records());
        let result = if unless_slowed {
            store.write_logged_unless_slowed(batch).map(|_| ())
        } else {
            store.write_logged(batch)
        };
        assert!(matches!(result, Err(super::StoreError::Rocks(error))
            if error.kind() != rocksdb::ErrorKind::Incomplete));
        assert!(store.has_logged_records());
        store.sync_logged().unwrap();
        assert!(!store.has_logged_records());
        drop(store);
        remove_test_directory(path);
    }
}
