use super::{
    StoreError, TraiDagStore, schema,
    test_support::{power_cut_copy, remove_test_directory, test_directory, wal_lengths},
};
use crate::StoreIdentity;
use rocksdb::WriteBatch;
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};
use tenrai_primitives::Hash384;

const MAX_PAIRS: u64 = 20_000;

type Lengths = Arc<Mutex<Option<BTreeMap<String, u64>>>>;

fn identity() -> StoreIdentity {
    StoreIdentity::new(Hash384([1; 48]), Hash384([2; 48]), Hash384([3; 48])).unwrap()
}

fn key(kind: &str, id: u64) -> Vec<u8> {
    format!("test-barrier/{kind}/{id:08}").into_bytes()
}

fn pair(store: &TraiDagStore, id: u64) -> WriteBatch {
    let cf = store.cf(schema::CF_RETENTION).unwrap();
    let mut batch = WriteBatch::default();
    batch.put_cf(&cf, key("first", id), id.to_be_bytes());
    batch.put_cf(&cf, key("second", id), id.to_be_bytes());
    batch
}

fn has(store: &TraiDagStore, kind: &str, id: u64) -> bool {
    store
        .db
        .get_cf(&store.cf(schema::CF_RETENTION).unwrap(), key(kind, id))
        .unwrap()
        .is_some()
}

/// Notes the log lengths where this thread's next barrier has read its sequence; a failing one
/// stops before the disk.
fn note_lengths_at_barrier(path: &Path, noted: &Lengths, fail: bool) {
    let (path, noted) = (path.to_owned(), Arc::clone(noted));
    crate::rocks::DURABILITY_TEST_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            *noted.lock().unwrap() = Some(wal_lengths(&path));
            if fail {
                Err(StoreError::Io(std::io::Error::other(
                    "injected sync failure",
                )))
            } else {
                Ok(())
            }
        }));
    });
}

#[test]
fn a_barrier_counts_only_what_its_sync_covered_and_a_power_cut_keeps_it() {
    let path = test_directory("unsynced-barrier-race");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let next = Arc::new(AtomicU64::new(0));
    let written = Arc::new(Mutex::new(Vec::new()));
    let writers: Vec<_> = (0..3)
        .map(|_| {
            let (store, stop) = (store.clone(), Arc::clone(&stop));
            let (next, written) = (Arc::clone(&next), Arc::clone(&written));
            thread::spawn(move || {
                while !stop.load(Ordering::Acquire) {
                    let id = next.fetch_add(1, Ordering::Relaxed);
                    if id >= MAX_PAIRS {
                        break;
                    }
                    store.write_unsynced(pair(&store, id)).unwrap();
                    // An upper bound of the batch's own sequence.
                    let sequence = store.db.latest_sequence_number();
                    written.lock().unwrap().push((id, sequence));
                }
            })
        })
        .collect();

    // Barriers race the writers; every fifth fails before the disk and the next one retries.
    let noted: Lengths = Arc::default();
    let mut claimed = (0, BTreeMap::new());
    let (mut failed, mut synced) = (0, Vec::new());
    for round in 0..120_u64 {
        let fail = round % 5 == 4;
        note_lengths_at_barrier(&path, &noted, fail);
        let before = store.durable_through.load(Ordering::Acquire);
        let result = if round % 2 == 0 {
            store.sync_unsynced()
        } else {
            let mut batch = WriteBatch::default();
            batch.put_cf(
                &store.cf(schema::CF_RETENTION).unwrap(),
                key("synced", round),
                round.to_be_bytes(),
            );
            store.write_sync(batch)
        };
        crate::rocks::DURABILITY_TEST_HOOK.with(|hook| hook.borrow_mut().take());
        let after = store.durable_through.load(Ordering::Acquire);
        match noted.lock().unwrap().take() {
            Some(_) if fail => {
                assert!(result.is_err());
                assert_eq!(after, before, "a failed sync counted writes as durable");
                failed += 1;
            }
            Some(lengths) => {
                result.unwrap();
                if round % 2 == 1 {
                    synced.push(round);
                }
                if after > claimed.0 {
                    claimed = (after, lengths);
                }
            }
            None => {
                // Writes a sync since already covered need no barrier of their own.
                result.unwrap();
                assert_eq!(after, before);
            }
        }
        thread::sleep(Duration::from_micros(300));
    }
    stop.store(true, Ordering::Release);
    for writer in writers {
        writer.join().unwrap();
    }
    assert!(failed > 0);
    let (claimed, at_claim) = claimed;
    assert!(claimed > 0);
    let written = written.lock().unwrap().clone();
    assert!(written.iter().any(|(_, sequence)| *sequence <= claimed));

    // The store is never closed: copies cut the logs where the last counted barrier read its
    // sequence, halfway through the unsynced tail after it, and not at all.
    let end = wal_lengths(&path);
    let newest = end.keys().max().unwrap().clone();
    let from = at_claim.get(&newest).copied().unwrap_or(0);
    let mut halfway = end.clone();
    halfway.insert(newest.clone(), from + (end[&newest] - from) / 2);
    for (cut, kept) in [at_claim, halfway, end].iter().enumerate() {
        let copy = power_cut_copy(&path, kept, "unsynced-barrier-cut");
        let recovered = TraiDagStore::open(&copy, identity()).unwrap();
        for &(id, sequence) in &written {
            let first = has(&recovered, "first", id);
            assert_eq!(
                first,
                has(&recovered, "second", id),
                "batch {id} came back torn"
            );
            assert!(
                first || sequence > claimed,
                "cut {cut}: batch {id} at sequence {sequence} was counted durable at {claimed}"
            );
        }
        if cut == 2 {
            assert!(written.iter().all(|&(id, _)| has(&recovered, "first", id)));
            assert!(synced.iter().all(|&round| has(&recovered, "synced", round)));
        }
        drop(recovered);
        remove_test_directory(copy);
    }
    drop(store);
    remove_test_directory(path);
}
