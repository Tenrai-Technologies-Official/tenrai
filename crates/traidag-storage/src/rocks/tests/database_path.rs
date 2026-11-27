use crate::{
    StoreIdentity,
    rocks::{
        RocksSnapshotStateNodeSink, RocksSnapshotStateNodeSinkError,
        RocksSnapshotStateNodeSinkLimits, TraiDagStore, schema,
        snapshot_node_spool::SnapshotNodeSpool,
        test_support::{remove_test_directory, test_directory},
    },
};
use rocksdb::WriteBatch;
use std::{fs, os::windows::ffi::OsStrExt, path::PathBuf};
use tenrai_primitives::Hash384;
use tenrai_traidag::{SnapshotNodeOutput, SnapshotStateNodeSink, patricia::NodeReader};

fn deep(label: &str) -> (PathBuf, PathBuf) {
    let root = test_directory(label);
    assert!(!root.exists());
    let mut path = root.clone();
    while path.as_os_str().encode_wide().count() < 340 {
        path.push("snapshot-long-path-größe-同期");
    }
    assert!(
        path.join("OPTIONS-000006.dbtmp")
            .as_os_str()
            .encode_wide()
            .count()
            > 260
    );
    (root, path)
}

fn identity() -> StoreIdentity {
    StoreIdentity::new(Hash384([21; 48]), Hash384([22; 48]), Hash384([23; 48])).unwrap()
}

#[test]
fn long_unicode_store_paths_keep_masked_values_identity_and_metadata_after_cold_reopen() {
    let (root, path) = deep("windows-long-rocks-store");
    let key = [25; 48];
    let value = vec![26; 65_536];
    let store = TraiDagStore::open_masked(&path, identity(), [24; 32]).unwrap();
    let mut batch = WriteBatch::default();
    store
        .put_value(&mut batch, schema::CF_WORK_BODY, &key, &value)
        .unwrap();
    store.write_sync(batch).unwrap();
    store
        .db
        .flush_cf(&store.cf(schema::CF_WORK_BODY).unwrap())
        .unwrap();
    assert_eq!(
        store.get_value(schema::CF_WORK_BODY, &key).unwrap(),
        Some(value.clone())
    );
    drop(store);
    assert!(TraiDagStore::local_value_mask_metadata_present(&path).unwrap());
    let reopened = TraiDagStore::open_masked(&path, identity(), [24; 32]).unwrap();
    assert_eq!(reopened.identity(), identity());
    assert_eq!(
        reopened.get_value(schema::CF_WORK_BODY, &key).unwrap(),
        Some(value)
    );
    drop(reopened);
    assert!(path.join("CURRENT").is_file());
    assert!(fs::read_dir(&path).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("OPTIONS-")
    }));
    remove_test_directory(root);
}

#[test]
fn long_unicode_snapshot_sink_paths_write_read_and_cleanup_the_original_directory() {
    let (root, path) = deep("windows-long-rocks-sink");
    let mut sink = RocksSnapshotStateNodeSink::create_with_mask_key(
        &path,
        RocksSnapshotStateNodeSinkLimits::default(),
        [27; 32],
    )
    .unwrap();
    assert_eq!(sink.path(), path);
    let id = Hash384([28; 48]);
    sink.insert_state_node(id, b"long-path authenticated local frame")
        .unwrap();
    sink.begin_closure_check().unwrap();
    assert_eq!(
        sink.read_node(id).unwrap(),
        Some(b"long-path authenticated local frame".to_vec())
    );
    sink.require_complete_closure().unwrap();
    assert!(matches!(
        RocksSnapshotStateNodeSink::create_with_mask_key(
            &path,
            RocksSnapshotStateNodeSinkLimits::default(),
            [29; 32]
        ),
        Err(RocksSnapshotStateNodeSinkError::DestinationExists)
    ));
    sink.close_and_remove().unwrap();
    assert!(!path.exists());
    remove_test_directory(root);
}

#[test]
fn long_unicode_snapshot_spool_paths_seal_read_and_cleanup_without_path_aliases() {
    let (root, path) = deep("windows-long-rocks-spool");
    let mut spool = SnapshotNodeSpool::create(&path).unwrap();
    let id = Hash384([30; 48]);
    spool.write_node(id, b"long-path spool node").unwrap();
    spool.seal().unwrap();
    let mut seen = 0;
    spool
        .for_each_node::<()>(|found, bytes| {
            assert_eq!(found, id);
            assert_eq!(bytes, b"long-path spool node");
            seen += 1;
            Ok(())
        })
        .unwrap();
    assert_eq!(seen, 1);
    spool.close_and_remove().unwrap();
    assert!(!path.exists());
    remove_test_directory(root);
}
