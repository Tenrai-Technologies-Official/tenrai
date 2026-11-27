use super::*;
use crate::StoreIdentity;
use crate::rocks::test_support::{remove_test_directory, test_directory};
use rocksdb::{DB, Options, WriteBatch};
use tenrai_primitives::Hash384;

fn identity(marker: u8) -> StoreIdentity {
    StoreIdentity::new(
        Hash384([marker; 48]),
        Hash384([marker.wrapping_add(1); 48]),
        Hash384([marker.wrapping_add(2); 48]),
    )
    .unwrap()
}

fn assert_current_column_families(path: &std::path::Path) {
    let mut columns = DB::list_cf(&Options::default(), path).unwrap();
    let mut expected_columns: Vec<_> = schema::COLUMN_FAMILY_NAMES
        .into_iter()
        .map(str::to_owned)
        .collect();
    columns.sort_unstable();
    expected_columns.sort_unstable();
    assert_eq!(columns, expected_columns);
}

fn directory_contains(root: &std::path::Path, marker: &[u8]) -> bool {
    for entry in std::fs::read_dir(root).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        let metadata = entry.metadata().unwrap();
        if metadata.is_dir() {
            if directory_contains(&path, marker) {
                return true;
            }
        } else if metadata.is_file()
            && std::fs::read(path)
                .unwrap()
                .windows(marker.len())
                .any(|window| window == marker)
        {
            return true;
        }
    }
    false
}

#[test]
fn first_open_commits_identity_and_survives_restart() {
    let path = test_directory("storage-identity");
    let expected = identity(1);
    let store = TraiDagStore::open(&path, expected).unwrap();
    assert_eq!(store.identity(), expected);
    assert!(store.assert_identity(expected).is_ok());
    drop(store);

    assert_current_column_families(&path);

    let reopened = TraiDagStore::open(&path, expected).unwrap();
    assert_eq!(reopened.identity(), expected);
    drop(reopened);
    remove_test_directory(path);
}

#[test]
fn existing_store_rejects_each_identity_mismatch() {
    let path = test_directory("storage-wrong-identity");
    let expected = identity(4);
    let store = TraiDagStore::open(&path, expected).unwrap();
    drop(store);

    assert!(matches!(
        TraiDagStore::open(&path, identity(5)),
        Err(StoreError::WrongChainId)
    ));
    let wrong_genesis = StoreIdentity::new(
        expected.chain_id(),
        Hash384([9; 48]),
        expected.params_hash(),
    )
    .unwrap();
    assert!(matches!(
        TraiDagStore::open(&path, wrong_genesis),
        Err(StoreError::WrongGenesis)
    ));
    let wrong_params = StoreIdentity::new(
        expected.chain_id(),
        expected.genesis_hash(),
        Hash384([10; 48]),
    )
    .unwrap();
    assert!(matches!(
        TraiDagStore::open(&path, wrong_params),
        Err(StoreError::WrongParameters)
    ));
    remove_test_directory(path);
}

#[test]
fn schema_tampering_fails_closed() {
    let path = test_directory("storage-schema");
    let expected = identity(11);
    let store = TraiDagStore::open(&path, expected).unwrap();
    let meta = store.cf(CF_META).unwrap();
    store
        .db
        .put_cf(&meta, META_SCHEMA, b"other-schema")
        .unwrap();
    drop(meta);
    drop(store);

    assert!(matches!(
        TraiDagStore::open(&path, expected),
        Err(StoreError::Schema)
    ));
    remove_test_directory(path);
}

#[test]
fn prior_state_commitment_layout_is_rejected_before_state_decode() {
    let path = test_directory("storage-prior-state-layout");
    let expected = identity(12);
    let store = TraiDagStore::open(&path, expected).unwrap();
    let meta = store.cf(CF_META).unwrap();
    store
        .db
        .put_cf(&meta, META_SCHEMA, b"tenrai-traidag-rocks-v1")
        .unwrap();
    drop(meta);
    drop(store);

    assert!(matches!(
        TraiDagStore::open(&path, expected),
        Err(StoreError::Schema)
    ));
    remove_test_directory(path);
}

#[test]
fn incompatible_column_family_layout_is_rejected() {
    let path = test_directory("storage-layout");
    let mut options = Options::default();
    options.create_if_missing(true);
    let db = DB::open(&options, &path).unwrap();
    drop(db);

    assert!(matches!(
        TraiDagStore::open(&path, identity(14)),
        Err(StoreError::Schema)
    ));
    remove_test_directory(path);
}

#[test]
fn non_database_directory_is_not_initialized_implicitly() {
    let path = test_directory("storage-non-database");
    std::fs::create_dir_all(&path).unwrap();
    std::fs::write(path.join("unrelated-file"), b"keep").unwrap();

    assert!(matches!(
        TraiDagStore::open(&path, identity(17)),
        Err(StoreError::UninitializedDirectory)
    ));
    remove_test_directory(path);
}

#[test]
fn synchronous_batch_is_visible_after_restart() {
    let path = test_directory("storage-batch");
    let expected = identity(20);
    let store = TraiDagStore::open(&path, expected).unwrap();
    let manifest = store.cf(schema::CF_MANIFEST).unwrap();
    let mut batch = WriteBatch::default();
    batch.put_cf(&manifest, b"test-record", b"persisted");
    store.write_sync(batch).unwrap();
    drop(manifest);
    drop(store);

    let reopened = TraiDagStore::open(&path, expected).unwrap();
    let manifest = reopened.cf(schema::CF_MANIFEST).unwrap();
    assert_eq!(
        reopened.db.get_cf(&manifest, b"test-record").unwrap(),
        Some(b"persisted".to_vec())
    );
    drop(manifest);
    drop(reopened);
    remove_test_directory(path);
}

#[test]
fn masked_values_hide_selected_records_and_survive_restart() {
    let path = test_directory("storage-masked-values");
    let expected = identity(23);
    let mask_key = [7; 32];
    let payload = b"TENRAI_LOCAL_DISK_PAYLOAD_MARKER_2026";
    let unmasked_payload = b"TENRAI_MANIFEST_VALUE";
    let store = TraiDagStore::open_masked(&path, expected, mask_key).unwrap();
    let mut batch = WriteBatch::default();
    store
        .put_value(&mut batch, schema::CF_WORK_BODY, b"work-a", payload)
        .unwrap();
    store
        .put_value(
            &mut batch,
            schema::CF_WORK_AVAILABILITY,
            b"availability-a",
            payload,
        )
        .unwrap();
    store
        .put_value(
            &mut batch,
            schema::CF_WORK_AVAILABILITY_HISTORY,
            b"availability-history-a",
            payload,
        )
        .unwrap();
    store
        .put_value(
            &mut batch,
            schema::CF_TSP2_ARENA_CELL,
            b"\0\0\0\x01",
            payload,
        )
        .unwrap();
    store
        .put_value(&mut batch, schema::CF_TSP2_ENVELOPE, b"pending-a", payload)
        .unwrap();
    store
        .put_value(
            &mut batch,
            schema::CF_TSP2_CAPSULE,
            b"private-note-a",
            payload,
        )
        .unwrap();
    store
        .put_value(
            &mut batch,
            schema::CF_MANIFEST,
            b"manifest-a",
            unmasked_payload,
        )
        .unwrap();
    store.write_sync(batch).unwrap();

    let work_body = store.cf(schema::CF_WORK_BODY).unwrap();
    let raw = store.db.get_cf(&work_body, b"work-a").unwrap().unwrap();
    assert!(!raw.windows(payload.len()).any(|window| window == payload));
    let arena_cell = store.cf(schema::CF_TSP2_ARENA_CELL).unwrap();
    let raw = store
        .db
        .get_cf(&arena_cell, b"\0\0\0\x01")
        .unwrap()
        .unwrap();
    assert!(!raw.windows(payload.len()).any(|window| window == payload));
    let envelope = store.cf(schema::CF_TSP2_ENVELOPE).unwrap();
    let raw = store.db.get_cf(&envelope, b"pending-a").unwrap().unwrap();
    assert!(!raw.windows(payload.len()).any(|window| window == payload));
    let capsule = store.cf(schema::CF_TSP2_CAPSULE).unwrap();
    let raw = store
        .db
        .get_cf(&capsule, b"private-note-a")
        .unwrap()
        .unwrap();
    assert!(!raw.windows(payload.len()).any(|window| window == payload));
    assert_eq!(
        store
            .stored_value_len(schema::CF_WORK_BODY, payload.len())
            .unwrap(),
        raw.len()
    );
    assert_eq!(
        store.get_value(schema::CF_WORK_BODY, b"work-a").unwrap(),
        Some(payload.to_vec())
    );
    assert_eq!(
        store
            .get_value(schema::CF_WORK_AVAILABILITY, b"availability-a")
            .unwrap(),
        Some(payload.to_vec())
    );
    assert_eq!(
        store
            .get_value(
                schema::CF_WORK_AVAILABILITY_HISTORY,
                b"availability-history-a",
            )
            .unwrap(),
        Some(payload.to_vec())
    );
    assert_eq!(
        store
            .get_value(schema::CF_TSP2_ARENA_CELL, b"\0\0\0\x01")
            .unwrap(),
        Some(payload.to_vec())
    );
    assert_eq!(
        store
            .get_value(schema::CF_TSP2_ENVELOPE, b"pending-a")
            .unwrap(),
        Some(payload.to_vec())
    );
    assert_eq!(
        store
            .get_value(schema::CF_TSP2_CAPSULE, b"private-note-a")
            .unwrap(),
        Some(payload.to_vec())
    );
    assert_eq!(
        store.get_value(schema::CF_MANIFEST, b"manifest-a").unwrap(),
        Some(unmasked_payload.to_vec())
    );
    assert_eq!(
        store
            .stored_value_len(schema::CF_MANIFEST, payload.len())
            .unwrap(),
        payload.len()
    );
    drop(work_body);
    drop(arena_cell);
    drop(envelope);
    drop(capsule);
    drop(store);
    assert!(!directory_contains(&path, payload));

    let reopened = TraiDagStore::open_masked(&path, expected, mask_key).unwrap();
    let keys: [&[u8]; 3] = [b"work-a", b"missing", b"work-a"];
    assert_eq!(
        reopened.get_values(schema::CF_WORK_BODY, &keys).unwrap(),
        vec![Some(payload.to_vec()), None, Some(payload.to_vec())]
    );
    drop(reopened);
    remove_test_directory(path);
}

#[test]
fn masked_store_requires_its_local_key_on_reopen() {
    let path = test_directory("storage-masked-key");
    let expected = identity(24);
    assert!(!TraiDagStore::local_value_mask_metadata_present(&path).unwrap());
    let store = TraiDagStore::open_masked(&path, expected, [8; 32]).unwrap();
    drop(store);

    assert!(TraiDagStore::local_value_mask_metadata_present(&path).unwrap());

    assert!(matches!(
        TraiDagStore::open_masked(&path, expected, [9; 32]),
        Err(StoreError::LocalMaskMetadata)
    ));
    assert!(matches!(
        TraiDagStore::open(&path, expected),
        Err(StoreError::LocalMaskKeyRequired)
    ));
    remove_test_directory(path);
}

#[test]
fn enabling_value_masking_requires_a_controlled_rebuild_of_raw_storage() {
    let path = test_directory("storage-mask-reset");
    let expected = identity(25);
    let store = TraiDagStore::open(&path, expected).unwrap();
    drop(store);

    assert!(!TraiDagStore::local_value_mask_metadata_present(&path).unwrap());
    assert!(matches!(
        TraiDagStore::open_masked(&path, expected, [6; 32]),
        Err(StoreError::LocalMaskResetRequired)
    ));
    remove_test_directory(path);
}
