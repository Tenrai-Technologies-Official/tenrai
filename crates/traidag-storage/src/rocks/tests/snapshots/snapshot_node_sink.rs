use super::{
    RocksSnapshotStateNodeSink, RocksSnapshotStateNodeSinkError, RocksSnapshotStateNodeSinkLimits,
    RocksSnapshotStateNodeSinkLimitsError,
    snapshot_node_sink::remove_sink_directory,
    test_support::{remove_test_directory, test_directory},
};
use std::{fs, path::Path};
use tenrai_primitives::Hash384;
use tenrai_traidag::{MAX_SNAPSHOT_FRAME_VALUE_BYTES, SnapshotStateNodeSink, patricia::NodeReader};

const MASK_KEY: [u8; 32] = [17; 32];

fn id(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn directory_contains(path: &Path, needle: &[u8]) -> bool {
    fs::read_dir(path).unwrap().any(|entry| {
        let entry = entry.unwrap();
        let metadata = entry.metadata().unwrap();
        if metadata.is_dir() {
            directory_contains(&entry.path(), needle)
        } else {
            fs::read(entry.path())
                .unwrap()
                .windows(needle.len())
                .any(|window| window == needle)
        }
    })
}

#[test]
fn walked_nodes_stay_out_of_the_closure_read_back_and_are_masked_on_disk() {
    let path = test_directory("snapshot-node-sink-walked");
    {
        let mut sink = RocksSnapshotStateNodeSink::create_with_mask_key(
            &path,
            RocksSnapshotStateNodeSinkLimits::default(),
            MASK_KEY,
        )
        .unwrap();
        sink.insert_state_node(id(2), b"visited node").unwrap();
        sink.insert_walked_node(id(3), b"walked node three")
            .unwrap();
        sink.insert_walked_node(id(1), b"walked node one").unwrap();
        assert_eq!(sink.node_count().unwrap(), 3);
        assert_eq!(sink.node_bytes().unwrap(), 12 + 17 + 15);

        sink.begin_closure_check().unwrap();
        assert_eq!(
            sink.read_node(id(1)).unwrap(),
            Some(b"walked node one".to_vec())
        );
        assert_eq!(sink.read_node(id(9)).unwrap(), None);
        // Only the node outside the walked maps has to be reached.
        assert_eq!(
            sink.read_node(id(2)).unwrap(),
            Some(b"visited node".to_vec())
        );
        sink.require_complete_closure().unwrap();
        assert_eq!(
            sink.read_node(id(3)).unwrap(),
            Some(b"walked node three".to_vec())
        );

        let mut copied = Vec::new();
        sink.for_each_state_node::<()>(|id, bytes| {
            copied.push((id, bytes.to_vec()));
            Ok(())
        })
        .unwrap();
        copied.sort();
        assert_eq!(
            copied,
            vec![
                (id(1), b"walked node one".to_vec()),
                (id(2), b"visited node".to_vec()),
                (id(3), b"walked node three".to_vec()),
            ]
        );
    }
    assert!(!directory_contains(&path, b"walked node"));
    remove_test_directory(path);
}

#[test]
fn walked_nodes_may_only_arrive_before_the_closure_check() {
    let path = test_directory("snapshot-node-sink-walked-phase");
    {
        let mut sink = RocksSnapshotStateNodeSink::create_with_mask_key(
            &path,
            RocksSnapshotStateNodeSinkLimits::default(),
            MASK_KEY,
        )
        .unwrap();
        sink.begin_closure_check().unwrap();
        assert!(matches!(
            sink.insert_walked_node(id(1), b"late"),
            Err(RocksSnapshotStateNodeSinkError::InvalidPhase)
        ));
        assert!(matches!(
            sink.insert_walked_node(id(1), b""),
            Err(RocksSnapshotStateNodeSinkError::InvalidPhase)
        ));
    }
    remove_test_directory(path);
}

#[test]
fn a_walked_node_needs_bytes_within_the_frame_limit() {
    let path = test_directory("snapshot-node-sink-walked-bytes");
    {
        let mut sink = RocksSnapshotStateNodeSink::create_with_mask_key(
            &path,
            RocksSnapshotStateNodeSinkLimits::default(),
            MASK_KEY,
        )
        .unwrap();
        assert!(matches!(
            sink.insert_walked_node(id(1), b""),
            Err(RocksSnapshotStateNodeSinkError::NodeBytes)
        ));
        assert!(matches!(
            sink.insert_walked_node(id(1), &vec![0; MAX_SNAPSHOT_FRAME_VALUE_BYTES + 1]),
            Err(RocksSnapshotStateNodeSinkError::NodeBytes)
        ));
    }
    remove_test_directory(path);
}

#[test]
fn fresh_rocks_sink_reads_only_supplied_nodes_and_seals_a_complete_closure() {
    let path = test_directory("snapshot-node-sink-complete");
    {
        let mut sink = RocksSnapshotStateNodeSink::create_with_mask_key(
            &path,
            RocksSnapshotStateNodeSinkLimits::default(),
            MASK_KEY,
        )
        .unwrap();
        sink.insert_state_node(id(1), b"one").unwrap();
        sink.insert_state_node(id(2), b"two").unwrap();
        assert_eq!(sink.node_count().unwrap(), 2);
        assert_eq!(sink.node_bytes().unwrap(), 6);

        sink.begin_closure_check().unwrap();
        assert_eq!(sink.read_node(id(9)).unwrap(), None);
        assert_eq!(sink.read_node(id(1)).unwrap(), Some(b"one".to_vec()));
        assert_eq!(sink.read_node(id(2)).unwrap(), Some(b"two".to_vec()));
        sink.require_complete_closure().unwrap();
        let mut copied = Vec::new();
        sink.for_each_state_node::<()>(|id, bytes| {
            copied.push((id, bytes.to_vec()));
            Ok(())
        })
        .unwrap();
        assert_eq!(
            copied,
            vec![(id(1), b"one".to_vec()), (id(2), b"two".to_vec())]
        );
    }
    remove_test_directory(path);
}

#[test]
fn rocks_sink_rejects_an_incomplete_closure_without_another_state_source() {
    let path = test_directory("snapshot-node-sink-incomplete");
    {
        let mut sink = RocksSnapshotStateNodeSink::create_with_mask_key(
            &path,
            RocksSnapshotStateNodeSinkLimits::default(),
            MASK_KEY,
        )
        .unwrap();
        sink.insert_state_node(id(1), b"one").unwrap();
        sink.insert_state_node(id(2), b"two").unwrap();

        sink.begin_closure_check().unwrap();
        assert_eq!(sink.read_node(id(1)).unwrap(), Some(b"one".to_vec()));
        assert!(matches!(
            sink.require_complete_closure(),
            Err(RocksSnapshotStateNodeSinkError::ClosureMismatch)
        ));
    }
    remove_test_directory(path);
}

#[test]
fn rocks_sink_rejects_duplicate_nodes_and_reused_destinations() {
    let path = test_directory("snapshot-node-sink-duplicate");
    {
        let limits = RocksSnapshotStateNodeSinkLimits::new(
            MAX_SNAPSHOT_FRAME_VALUE_BYTES + super::local_mask::LOCAL_MASK_FRAME_OVERHEAD + 48,
        )
        .unwrap();
        let mut sink =
            RocksSnapshotStateNodeSink::create_with_mask_key(&path, limits, MASK_KEY).unwrap();
        let frame = vec![7; MAX_SNAPSHOT_FRAME_VALUE_BYTES];
        sink.insert_state_node(id(1), &frame).unwrap();
        assert!(matches!(
            sink.insert_state_node(id(1), b"after-flush"),
            Err(RocksSnapshotStateNodeSinkError::DuplicateNode)
        ));
        sink.insert_state_node(id(2), b"two").unwrap();
        assert!(matches!(
            sink.insert_state_node(id(2), b"within-batch"),
            Err(RocksSnapshotStateNodeSinkError::DuplicateNode)
        ));
        assert!(matches!(
            RocksSnapshotStateNodeSink::create_with_mask_key(&path, limits, MASK_KEY),
            Err(RocksSnapshotStateNodeSinkError::DestinationExists)
        ));
    }
    remove_test_directory(path);
}

#[test]
fn rocks_sink_batch_limit_accepts_one_full_snapshot_frame() {
    assert_eq!(
        RocksSnapshotStateNodeSinkLimits::new(
            MAX_SNAPSHOT_FRAME_VALUE_BYTES + super::local_mask::LOCAL_MASK_FRAME_OVERHEAD + 47
        ),
        Err(RocksSnapshotStateNodeSinkLimitsError::BatchTooSmall)
    );
    assert!(
        RocksSnapshotStateNodeSinkLimits::new(
            MAX_SNAPSHOT_FRAME_VALUE_BYTES + super::local_mask::LOCAL_MASK_FRAME_OVERHEAD + 48
        )
        .is_ok()
    );
}

#[test]
fn rocks_sink_closes_before_removing_its_private_directory() {
    let path = test_directory("snapshot-node-sink-cleanup");
    let sink = RocksSnapshotStateNodeSink::create_with_mask_key(
        &path,
        RocksSnapshotStateNodeSinkLimits::default(),
        MASK_KEY,
    )
    .unwrap();

    sink.close_and_remove().unwrap();
    assert!(!path.exists());
}

#[test]
fn rocks_sink_masks_values_without_changing_the_verified_node_bytes() {
    let path = test_directory("snapshot-node-sink-masked-values");
    let marker = b"TENRAI_AV_TEST_MARKER_2026";
    let mut sink =
        RocksSnapshotStateNodeSink::create(&path, RocksSnapshotStateNodeSinkLimits::default())
            .unwrap();
    sink.insert_state_node(id(7), marker).unwrap();
    sink.begin_closure_check().unwrap();
    assert_eq!(sink.read_node(id(7)).unwrap(), Some(marker.to_vec()));
    sink.require_complete_closure().unwrap();
    let stored = sink.stored_state_node(id(7)).unwrap().unwrap();
    assert!(!stored.windows(marker.len()).any(|window| window == marker));
    drop(sink);
    assert!(!directory_contains(&path, marker));
    remove_test_directory(path);
}

#[test]
fn rocks_sink_rejects_a_tampered_value_through_its_public_reader() {
    let path = test_directory("snapshot-node-sink-tampered-value");
    let mut sink = RocksSnapshotStateNodeSink::create_with_mask_key(
        &path,
        RocksSnapshotStateNodeSinkLimits::default(),
        MASK_KEY,
    )
    .unwrap();
    sink.insert_state_node(id(8), b"verified").unwrap();
    sink.begin_closure_check().unwrap();

    let mut stored = sink.stored_state_node(id(8)).unwrap().unwrap();
    *stored.last_mut().unwrap() ^= 1;
    sink.replace_stored_state_node(id(8), &stored).unwrap();
    assert!(sink.read_node(id(8)).is_err());

    drop(sink);
    remove_test_directory(path);
}

#[test]
fn cleanup_rejects_a_non_directory_target() {
    let path = test_directory("snapshot-node-sink-cleanup-file");
    fs::write(&path, b"not a snapshot store").unwrap();

    assert!(matches!(
        remove_sink_directory(&path),
        Err(RocksSnapshotStateNodeSinkError::CleanupTargetNotDirectory)
    ));
    fs::remove_file(path).unwrap();
}

#[cfg(unix)]
#[test]
fn cleanup_rejects_a_symbolic_link_target() {
    let path = test_directory("snapshot-node-sink-cleanup-link");
    let target = test_directory("snapshot-node-sink-cleanup-link-target");
    fs::create_dir(&target).unwrap();
    std::os::unix::fs::symlink(&target, &path).unwrap();

    assert!(matches!(
        remove_sink_directory(&path),
        Err(RocksSnapshotStateNodeSinkError::CleanupTargetSymlink)
    ));
    assert!(target.exists());
    fs::remove_file(&path).unwrap();
    remove_test_directory(target);
}

#[test]
fn a_sink_that_writes_at_a_set_rate_keeps_and_reads_its_nodes_as_any_other() {
    assert_eq!(
        RocksSnapshotStateNodeSinkLimits::default().write_bytes_per_second(),
        None,
        "a node that restores itself writes as fast as it can"
    );
    let limits = RocksSnapshotStateNodeSinkLimits::default().writing_at_most(1 << 20);
    assert_eq!(limits.write_bytes_per_second(), Some(1 << 20));
    let path = test_directory("snapshot-node-sink-rate");
    {
        let mut sink =
            RocksSnapshotStateNodeSink::create_with_mask_key(&path, limits, MASK_KEY).unwrap();
        sink.insert_state_node(id(3), b"three").unwrap();
        sink.insert_state_node(id(4), b"four").unwrap();
        sink.begin_closure_check().unwrap();
        assert_eq!(sink.read_node(id(3)).unwrap(), Some(b"three".to_vec()));
        assert_eq!(sink.read_node(id(4)).unwrap(), Some(b"four".to_vec()));
        sink.require_complete_closure().unwrap();
    }
    remove_test_directory(path);
}

#[test]
fn a_sink_whose_node_stops_ends_every_later_write_and_read() {
    let path = test_directory("snapshot-node-sink-stop");
    {
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut sink = RocksSnapshotStateNodeSink::create_with_mask_key(
            &path,
            RocksSnapshotStateNodeSinkLimits::default(),
            MASK_KEY,
        )
        .unwrap()
        .stopping_with(std::sync::Arc::clone(&stop));
        sink.insert_state_node(id(5), b"five").unwrap();
        stop.store(true, std::sync::atomic::Ordering::Release);
        assert!(matches!(
            sink.insert_state_node(id(6), b"six"),
            Err(RocksSnapshotStateNodeSinkError::Stopped)
        ));
        assert!(sink.read_node(id(5)).is_err());
    }
    remove_test_directory(path);
}
