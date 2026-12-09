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
