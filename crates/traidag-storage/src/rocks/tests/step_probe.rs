use super::*;
use crate::StoreIdentity;
use crate::rocks::TraiDagStore;
use crate::rocks::test_support::{remove_test_directory, test_directory};
use std::sync::{Arc, mpsc};
use tenrai_primitives::Hash384;

fn store(name: &str) -> (TraiDagStore, std::path::PathBuf) {
    let path = test_directory(name);
    let identity =
        StoreIdentity::new(Hash384([1; 48]), Hash384([2; 48]), Hash384([3; 48])).unwrap();
    (TraiDagStore::open(&path, identity).unwrap(), path)
}

#[test]
fn a_step_probe_counts_the_journal_lock_wait_of_its_own_thread() {
    let (store, path) = store("step-probe-lock-wait");
    let lock = Arc::clone(&store.validator_journal_lock);
    let (held, holding) = mpsc::channel();
    let holder = std::thread::spawn(move || {
        let guard = lock.lock().unwrap();
        held.send(()).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        drop(guard);
    });
    holding.recv().unwrap();

    let probe = StepProbe::start();
    drop(store.validator_journal_lock.lock().unwrap());
    let cost = probe.finish();
    holder.join().unwrap();
    assert!(
        cost.journal_lock_wait() >= Duration::from_millis(40),
        "{cost}"
    );
    assert!(cost.wall() >= cost.journal_lock_wait(), "{cost}");

    let quiet = StepProbe::start();
    drop(store.validator_journal_lock.lock().unwrap());
    assert!(
        quiet.finish().journal_lock_wait() < Duration::from_millis(40),
        "an earlier wait is not counted again"
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_step_probe_reports_every_counter_of_a_write() {
    let (store, path) = store("step-probe-counters");
    let probe = StepProbe::start();
    let mut batch = rocksdb::WriteBatch::default();
    batch.put_cf(
        &store.cf(super::super::schema::CF_META).unwrap(),
        b"step-probe",
        b"value",
    );
    store.write_logged(batch).unwrap();
    let report = probe.finish().to_string();
    for name in COUNTERS {
        assert!(report.contains(&format!(" {name}=")), "{name} in {report}");
    }
    assert!(report.contains(" cpu="), "{report}");
    drop(store);
    remove_test_directory(path);
}
