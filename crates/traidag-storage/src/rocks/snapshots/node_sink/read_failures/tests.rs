use super::*;
use crate::rocks::test_support::test_directory;
use tenrai_traidag::SnapshotNamespace;

#[test]
fn a_mask_failure_retains_local_provenance_after_conversion_to_a_generic_map_error() {
    let path = test_directory("snapshot-local-read-provenance");
    let sink =
        RocksSnapshotStateNodeSink::create(&path, RocksSnapshotStateNodeSinkLimits::default())
            .unwrap();
    let failed = sink.local_read_failure();
    let id = Hash384([31; 48]);
    sink.insert(id, &[1, 2, 3]).unwrap();
    sink.begin_validation().unwrap();
    assert!(sink.read_node(Hash384([32; 48])).unwrap().is_none());
    assert!(!failed.load(Ordering::Acquire));
    sink.replace_stored_state_node(id, &[0, 1, 2]).unwrap();
    assert!(matches!(sink.read_node(id), Err(MapError::Reader(_))));
    assert!(failed.load(Ordering::Acquire));
    sink.close_and_remove().unwrap();
}

#[test]
fn a_private_scan_mask_failure_cannot_be_reclassified_as_peer_capsule_corruption() {
    let path = test_directory("snapshot-private-read-provenance");
    let mut sink =
        RocksSnapshotStateNodeSink::create(&path, RocksSnapshotStateNodeSinkLimits::default())
            .unwrap();
    let failed = sink.local_read_failure();
    let key = Hash384([33; 48]);
    sink.insert_private_recovery_row(SnapshotNamespace::PrivateSpendLog, key, &[34; 48])
        .unwrap();
    sink.begin_validation().unwrap();
    let mut stored_key = [0; 49];
    stored_key[0] = SnapshotNamespace::PrivateSpendLog.as_byte();
    stored_key[1..].copy_from_slice(key.as_bytes());
    sink.db
        .put_cf(
            &sink
                .cf(super::super::private_recovery::CF_PRIVATE_RECOVERY)
                .unwrap(),
            stored_key,
            [0, 1],
        )
        .unwrap();
    assert!(sink.visit_private_spend_rows(&mut |_, _| {}).is_err());
    assert!(failed.load(Ordering::Acquire));
    sink.close_and_remove().unwrap();
}

#[test]
fn duplicate_peer_rows_and_missing_peer_nodes_do_not_latch_a_local_storage_failure() {
    let path = test_directory("snapshot-peer-error-provenance");
    let mut sink =
        RocksSnapshotStateNodeSink::create(&path, RocksSnapshotStateNodeSinkLimits::default())
            .unwrap();
    let failed = sink.local_read_failure();
    sink.insert_private_recovery_row(
        SnapshotNamespace::PrivateSpendLog,
        Hash384([35; 48]),
        &[36; 48],
    )
    .unwrap();
    assert!(matches!(
        sink.insert_private_recovery_row(
            SnapshotNamespace::PrivateSpendLog,
            Hash384([37; 48]),
            &[36; 48]
        ),
        Err(RocksSnapshotStateNodeSinkError::DuplicatePrivateRecovery)
    ));
    assert!(!failed.load(Ordering::Acquire));
    sink.begin_validation().unwrap();
    assert!(sink.read_node(Hash384([38; 48])).unwrap().is_none());
    assert!(!failed.load(Ordering::Acquire));
    sink.close_and_remove().unwrap();
}

#[test]
fn only_a_failure_of_this_machine_keeps_a_package_for_another_check() {
    use crate::{
        BootstrapBundlePackageError as Package, BootstrapRecoveryError as Recovery,
        BootstrapRecoveryStreamError as Stream, LocalMaskedBootstrapBundlePackageError as Local,
        LocalMaskedBootstrapBundlePackageSinkVerificationError as Verify,
    };
    use std::io::{Error, ErrorKind};
    use tenrai_traidag::{DirectBootstrapSinkError as Direct, SnapshotPayloadSinkError as Payload};
    type Checked = Verify<RocksSnapshotStateNodeSinkError>;
    let inserted =
        |error| Checked::Recovery(Stream::Direct(Direct::Snapshot(Payload::Insert(error))));
    let closed =
        |error| Checked::Recovery(Stream::Direct(Direct::Snapshot(Payload::Closure(error))));
    let read = |error| Checked::Package(Local::Package(Package::Io(error)));

    assert!(
        inserted(RocksSnapshotStateNodeSinkError::Io(Error::from(
            ErrorKind::StorageFull
        )))
        .is_local_failure()
    );
    assert!(inserted(RocksSnapshotStateNodeSinkError::Stopped).is_local_failure());
    assert!(closed(RocksSnapshotStateNodeSinkError::LocalReadFailure).is_local_failure());
    assert!(read(Error::other("the disk failed a read")).is_local_failure());

    assert!(!inserted(RocksSnapshotStateNodeSinkError::DuplicateNode).is_local_failure());
    assert!(!inserted(RocksSnapshotStateNodeSinkError::NodeBytes).is_local_failure());
    assert!(!closed(RocksSnapshotStateNodeSinkError::ClosureMismatch).is_local_failure());
    assert!(!read(Error::from(ErrorKind::UnexpectedEof)).is_local_failure());
    assert!(!Checked::Package(Local::Package(Package::ArtifactChanged)).is_local_failure());
    assert!(!Checked::Package(Local::Authentication).is_local_failure());
    assert!(!Checked::Recovery(Stream::Recovery(Recovery::GenesisCheckpoint)).is_local_failure());
}

#[test]
fn the_state_check_counts_every_read_and_still_finds_a_node_it_missed() {
    let path = test_directory("snapshot-state-read-repeated");
    let sink =
        RocksSnapshotStateNodeSink::create(&path, RocksSnapshotStateNodeSinkLimits::default())
            .unwrap();
    let (first, second, walked) = (Hash384([41; 48]), Hash384([42; 48]), Hash384([43; 48]));
    sink.insert(first, &[7; 10]).unwrap();
    sink.insert(second, &[7; 11]).unwrap();
    sink.insert_walked(walked, &[7; 12]).unwrap();
    assert!(sink.checking.lock().unwrap().is_none());
    sink.begin_validation().unwrap();
    for _ in 0..3 {
        assert!(sink.read(first).unwrap().is_some());
    }
    assert!(sink.read(walked).unwrap().is_some());
    assert!(sink.read(Hash384([44; 48])).unwrap().is_none());
    let read = sink
        .checking
        .lock()
        .unwrap()
        .as_ref()
        .map(|read| read.bytes);
    assert_eq!(read, Some(42));
    assert!(matches!(
        sink.require_closure(),
        Err(RocksSnapshotStateNodeSinkError::ClosureMismatch)
    ));
    sink.close_and_remove().unwrap();
}

#[test]
fn the_state_check_ends_once_every_node_was_read() {
    let path = test_directory("snapshot-state-read-complete");
    let sink =
        RocksSnapshotStateNodeSink::create(&path, RocksSnapshotStateNodeSinkLimits::default())
            .unwrap();
    let ids = [Hash384([45; 48]), Hash384([46; 48])];
    for id in ids {
        sink.insert(id, &[7; 10]).unwrap();
    }
    sink.begin_validation().unwrap();
    for id in [ids[0], ids[1], ids[0]] {
        assert!(sink.read(id).unwrap().is_some());
    }
    sink.require_closure().unwrap();
    assert!(sink.checking.lock().unwrap().is_none());
    sink.close_and_remove().unwrap();
}

#[test]
fn a_stopping_node_ends_the_closure_scan() {
    let path = test_directory("snapshot-state-read-stopped");
    let stop = Arc::new(AtomicBool::new(false));
    let sink =
        RocksSnapshotStateNodeSink::create(&path, RocksSnapshotStateNodeSinkLimits::default())
            .unwrap()
            .stopping_with(Arc::clone(&stop));
    let id = Hash384([47; 48]);
    sink.insert(id, &[7; 10]).unwrap();
    sink.begin_validation().unwrap();
    assert!(sink.read(id).unwrap().is_some());
    stop.store(true, Ordering::Release);
    assert!(matches!(
        sink.require_closure(),
        Err(RocksSnapshotStateNodeSinkError::Stopped)
    ));
    stop.store(false, Ordering::Release);
    sink.close_and_remove().unwrap();
}

#[test]
fn the_merge_teller_ends_with_the_merge() {
    let path = test_directory("snapshot-merge-teller");
    std::fs::create_dir_all(&path).unwrap();
    let started = std::time::Instant::now();
    let mut merged = false;
    super::super::validation::telling_while(&path, started, || {
        std::thread::sleep(std::time::Duration::from_millis(50));
        merged = true;
    });
    assert!(merged);
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_merge_that_panics_ends_its_progress_lines() {
    let path = test_directory("snapshot-merge-teller-panic");
    std::fs::create_dir_all(&path).unwrap();
    let started = std::time::Instant::now();
    let merged = std::panic::catch_unwind(|| {
        super::super::validation::telling_while(&path, started, || panic!("the merge failed"));
    });
    assert!(merged.is_err());
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    let _ = std::fs::remove_dir_all(path);
}
