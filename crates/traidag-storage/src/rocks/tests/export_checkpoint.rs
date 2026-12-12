use super::*;
use crate::StoreIdentity;
use crate::rocks::test_support::{remove_test_directory, test_directory};
use rocksdb::WriteBatch;
use tenrai_primitives::Hash384;

fn identity() -> StoreIdentity {
    StoreIdentity::new(Hash384([1; 48]), Hash384([2; 48]), Hash384([3; 48])).unwrap()
}

fn put(store: &TraiDagStore, marker: u8, bytes: &[u8]) {
    let mut batch = WriteBatch::default();
    store
        .put_value(&mut batch, schema::CF_STATE_NODE, &[marker; 48], bytes)
        .unwrap();
    store.db.write(batch).unwrap();
}

fn delete(store: &TraiDagStore, marker: u8) {
    let mut batch = WriteBatch::default();
    batch.delete_cf(&store.cf(schema::CF_STATE_NODE).unwrap(), [marker; 48]);
    store.db.write(batch).unwrap();
}

fn read(store: &TraiDagStore, marker: u8) -> Option<Vec<u8>> {
    store
        .get_value_uncached(schema::CF_STATE_NODE, &[marker; 48], None)
        .unwrap()
}

#[test]
fn a_checkpoint_keeps_its_moment_while_the_store_moves_on_and_across_a_restart() {
    let path = test_directory("export-checkpoint");
    let live = TraiDagStore::open(&path, identity()).unwrap();
    put(&live, 1, b"at the epoch end");
    live.write_export_checkpoint(7).unwrap();
    assert!(live.has_export_checkpoint(7));

    delete(&live, 1);
    put(&live, 2, b"after it");
    let checkpoint = live.open_export_checkpoint(7).unwrap();
    assert_eq!(
        read(&checkpoint, 1).as_deref(),
        Some(&b"at the epoch end"[..])
    );
    assert_eq!(read(&checkpoint, 2), None, "later writes stay out");
    assert_eq!(read(&live, 1), None, "the store let go meanwhile");
    drop(checkpoint);

    drop(live);
    let live = TraiDagStore::open(&path, identity()).unwrap();
    assert!(
        live.has_export_checkpoint(7),
        "a restart keeps the checkpoint"
    );
    let checkpoint = live.open_export_checkpoint(7).unwrap();
    assert_eq!(
        read(&checkpoint, 1).as_deref(),
        Some(&b"at the epoch end"[..])
    );
    drop(checkpoint);

    live.write_export_checkpoint(8).unwrap();
    assert!(
        !live.has_export_checkpoint(7),
        "a newer epoch end replaces it"
    );
    assert!(live.has_export_checkpoint(8));
    live.remove_export_checkpoints_except(Some(8)).unwrap();
    assert!(live.has_export_checkpoint(8));
    live.remove_export_checkpoints_except(None).unwrap();
    assert!(!live.has_export_checkpoint(8));
    drop(live);
    remove_test_directory(path);
}

#[test]
fn a_checkpoint_that_broke_off_is_cleared_before_the_next_one() {
    let path = test_directory("export-checkpoint-partial");
    let live = TraiDagStore::open(&path, identity()).unwrap();
    let partial = partial_path(&live.export_checkpoint_path(9));
    std::fs::create_dir_all(partial.join("leftover")).unwrap();
    assert!(
        !live.has_export_checkpoint(9),
        "only a whole checkpoint counts"
    );

    put(&live, 3, b"kept");
    live.write_export_checkpoint(9).unwrap();
    assert!(!partial.exists());
    let checkpoint = live.open_export_checkpoint(9).unwrap();
    assert_eq!(read(&checkpoint, 3).as_deref(), Some(&b"kept"[..]));
    drop(checkpoint);
    live.remove_export_checkpoints_except(None).unwrap();
    drop(live);
    remove_test_directory(path);
}

#[test]
fn a_checkpoint_name_leads_back_to_its_store() {
    let path = test_directory("export-checkpoint-name");
    let live = TraiDagStore::open(&path, identity()).unwrap();
    let store = path.file_name().unwrap().to_str().unwrap();
    let checkpoint = live.export_checkpoint_path(u64::MAX);
    let checkpoint = checkpoint.file_name().unwrap().to_str().unwrap();
    assert_eq!(export_checkpoint_store_name(checkpoint), Some(store));
    let partial = partial_path(&live.export_checkpoint_path(345_599));
    let partial = partial.file_name().unwrap().to_str().unwrap();
    assert_eq!(export_checkpoint_store_name(partial), Some(store));
    for other in [
        store,
        "snapshot-01.export-1",
        "snapshot-01.export-0000000000000000000x",
    ] {
        assert_eq!(export_checkpoint_store_name(other), None, "{other}");
    }
    drop(live);
    remove_test_directory(path);
}

#[test]
fn a_stopped_export_ends_the_walks_of_its_checkpoint_alone() {
    let path = test_directory("export-checkpoint-own-stop");
    let live = TraiDagStore::open(&path, identity()).unwrap();
    live.write_export_checkpoint(5).unwrap();
    let checkpoint = live.open_export_checkpoint(5).unwrap();
    checkpoint.stop_export();
    assert!(checkpoint.walks_stopped());
    assert!(!live.walks_stopped(), "the store walks on");
    drop(checkpoint);
    let again = live.open_export_checkpoint(5).unwrap();
    assert!(!again.walks_stopped(), "the next export starts afresh");
    drop(again);
    live.remove_export_checkpoints_except(None).unwrap();
    drop(live);
    remove_test_directory(path);
}

#[test]
fn a_checkpoint_shares_the_stop_signal_of_its_store() {
    let path = test_directory("export-checkpoint-stop");
    let live = TraiDagStore::open(&path, identity()).unwrap();
    live.write_export_checkpoint(5).unwrap();
    let checkpoint = live.open_export_checkpoint(5).unwrap();
    assert!(!checkpoint.walks_stopped());
    live.stop_whole_state_walks();
    assert!(
        checkpoint.walks_stopped(),
        "a stopping node ends the export's walks"
    );
    drop(checkpoint);
    live.remove_export_checkpoints_except(None).unwrap();
    drop(live);
    remove_test_directory(path);
}

#[test]
fn an_export_walk_steps_back_while_its_store_writes_slowly() {
    let path = test_directory("export-checkpoint-slow-sync");
    let live = TraiDagStore::open(&path, identity()).unwrap();
    live.write_export_checkpoint(5).unwrap();
    let checkpoint = live.open_export_checkpoint(5).unwrap();
    assert!(!checkpoint.walk_steps_back());
    let slow = super::super::SLOW_SYNC_WRITE;
    live.note_slow_sync(
        std::time::Duration::ZERO,
        slow,
        std::panic::Location::caller(),
    );
    assert!(
        checkpoint.walk_steps_back(),
        "the export reads of a checkpoint give way to the node's slow writes"
    );
    drop(checkpoint);
    live.remove_export_checkpoints_except(None).unwrap();
    drop(live);
    remove_test_directory(path);
}

#[test]
fn a_released_checkpoint_goes_alone_and_leaves_the_store_the_files_it_shared() {
    let path = test_directory("export-checkpoint-release");
    let live = TraiDagStore::open(&path, identity()).unwrap();
    put(&live, 1, b"at the epoch end");
    live.write_export_checkpoint(7).unwrap();
    let other = partial_path(&live.export_checkpoint_path(9));
    std::fs::create_dir_all(&other).unwrap();
    let carry_on = AtomicBool::new(false);

    assert!(
        live.release_export_checkpoint(7, u64::MAX, &carry_on)
            .unwrap()
    );
    assert!(!live.holds_export_checkpoint(7));
    assert!(other.exists(), "the checkpoint of another epoch end stays");
    assert_eq!(
        read(&live, 1).as_deref(),
        Some(&b"at the epoch end"[..]),
        "the store keeps the files it shared"
    );
    assert!(
        live.release_export_checkpoint(7, u64::MAX, &carry_on)
            .unwrap(),
        "a second release finds nothing left"
    );
    drop(live);
    let live = TraiDagStore::open(&path, identity()).unwrap();
    assert_eq!(read(&live, 1).as_deref(), Some(&b"at the epoch end"[..]));
    drop(live);
    remove_test_directory(path);
}

#[test]
fn a_release_that_yields_or_stops_goes_on_the_next_time_also_after_a_restart() {
    let path = test_directory("export-checkpoint-release-resume");
    let live = TraiDagStore::open(&path, identity()).unwrap();
    put(&live, 1, b"at the epoch end");
    live.write_export_checkpoint(7).unwrap();

    assert!(
        !live
            .release_export_checkpoint(7, u64::MAX, &AtomicBool::new(true))
            .unwrap()
    );
    assert!(
        !live.has_export_checkpoint(7),
        "a checkpoint being let go is none to open"
    );
    assert!(live.holds_export_checkpoint(7), "the rest waits");
    live.stop_whole_state_walks();
    assert!(
        !live
            .release_export_checkpoint(7, u64::MAX, &AtomicBool::new(false))
            .unwrap(),
        "a stopping node ends it too"
    );
    assert!(live.holds_export_checkpoint(7));

    drop(live);
    let live = TraiDagStore::open(&path, identity()).unwrap();
    assert!(
        live.release_export_checkpoint(7, u64::MAX, &AtomicBool::new(false))
            .unwrap()
    );
    assert!(!live.holds_export_checkpoint(7));
    assert_eq!(read(&live, 1).as_deref(), Some(&b"at the epoch end"[..]));
    drop(live);
    remove_test_directory(path);
}

#[cfg(unix)]
#[test]
fn a_release_frees_space_no_faster_than_its_rate_and_waits_for_no_shared_file() {
    let path = test_directory("export-checkpoint-release-pace");
    let checkpoint = path.join("checkpoint");
    std::fs::create_dir_all(&checkpoint).unwrap();
    std::fs::write(checkpoint.join("a"), vec![0_u8; 1 << 20]).unwrap();
    std::fs::write(checkpoint.join("b"), vec![0_u8; 1 << 20]).unwrap();
    std::fs::write(path.join("shared"), vec![0_u8; 8 << 20]).unwrap();
    std::fs::hard_link(path.join("shared"), checkpoint.join("shared")).unwrap();

    let started = Instant::now();
    assert!(remove_paced(&checkpoint, 4 << 20, &|| false).unwrap());
    let took = started.elapsed();
    assert!(
        took >= Duration::from_millis(500),
        "two MiB freed at four a second: {took:?}"
    );
    assert!(
        took < Duration::from_secs(2),
        "the shared file frees nothing to wait for: {took:?}"
    );
    assert!(!checkpoint.exists());
    assert!(path.join("shared").exists(), "its other link stays");
    remove_test_directory(path);
}
