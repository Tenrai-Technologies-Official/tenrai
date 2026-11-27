use super::*;
use crate::StoreIdentity;
use crate::rocks::test_support::{remove_test_directory, test_directory};

fn identity() -> StoreIdentity {
    StoreIdentity::new(Hash384([1; 48]), Hash384([2; 48]), Hash384([3; 48])).unwrap()
}

fn key(index: u64) -> Hash384 {
    let mut key = [0; 48];
    key[40..].copy_from_slice(&index.to_be_bytes());
    Hash384(key)
}

fn ready(store: &TraiDagStore, floor: u64, through: u64) {
    let mut batch = WriteBatch::default();
    batch.put_cf(
        &store.cf(schema::CF_RETENTION).unwrap(),
        TSP2_NULLIFIER_KEYS_READY_KEY,
        Ready { floor, through }.encode(),
    );
    store.write_sync(batch).unwrap();
}

#[test]
fn bounded_pages_advance_across_future_keys_and_survive_restart() {
    let path = test_directory("nullifier-keys-pages");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    ready(&store, 20, 30);
    let mut batch = WriteBatch::default();
    let column = store.cf(schema::CF_TSP2_NULLIFIER_KEYS).unwrap();
    for index in 0..4_100 {
        let from = if index < 4_096 { 30u64 } else { 20u64 };
        batch.put_cf(&column, index_key(key(index)), from.to_be_bytes());
    }
    store.write_sync(batch).unwrap();
    let first = store.private_nullifier_key_page(20, None, 512).unwrap();
    assert!(first.keys.is_empty());
    assert_eq!(first.next, Some(key(4_095)));
    drop(column);
    drop(store);
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let last = store
        .private_nullifier_key_page(20, first.next, 512)
        .unwrap();
    assert_eq!(last.keys, (4_096..4_100).map(key).collect::<Vec<_>>());
    assert_eq!(last.next, None);
    assert!(matches!(
        store.private_nullifier_key_page(19, None, 1),
        Err(NullifierKeyIndexError::HistoryNotHeld)
    ));
    assert!(matches!(
        store.private_nullifier_key_page(31, None, 1),
        Err(NullifierKeyIndexError::HistoryNotHeld)
    ));
    assert!(matches!(
        store.private_nullifier_key_page(20, None, 0),
        Err(NullifierKeyIndexError::Malformed)
    ));
    assert!(matches!(
        store.private_nullifier_key_page(20, None, 513),
        Err(NullifierKeyIndexError::Malformed)
    ));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn incomplete_index_is_never_served_and_replay_is_write_free() {
    let path = test_directory("nullifier-keys-replay");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let nullifier = Tsp2NoteNullifier::from_hash384(Hash384([9; 48])).unwrap();
    let mut raw_key = 1u64.to_be_bytes().to_vec();
    raw_key.push(0);
    let records = [ApplicationRecord::new(
        ApplicationColumn::Tsp2Nullifier,
        raw_key,
        nullifier.as_hash384().as_bytes().to_vec(),
    )];
    let mut batch = WriteBatch::default();
    assert_eq!(
        store
            .stage_finalized_nullifier_keys(&mut batch, 1, &records)
            .unwrap(),
        2
    );
    store.write_sync(batch).unwrap();
    let page = store.private_nullifier_key_page(1, None, 512).unwrap();
    assert_eq!(
        page.keys,
        vec![Tsp2NullifierKeyRootCheck::key_of(nullifier)]
    );
    let mut replay = WriteBatch::default();
    assert_eq!(
        store
            .stage_finalized_nullifier_keys(&mut replay, 1, &records)
            .unwrap(),
        0
    );
    let mut gap = WriteBatch::default();
    assert_eq!(
        store
            .stage_finalized_nullifier_keys(&mut gap, 3, &[])
            .unwrap(),
        1
    );
    store.write_sync(gap).unwrap();
    assert!(matches!(
        store.private_nullifier_key_page(1, None, 512),
        Err(NullifierKeyIndexError::Unavailable)
    ));
    ready(&store, 0, 3);
    let mut building = WriteBatch::default();
    building.put_cf(&store.cf(schema::CF_RETENTION).unwrap(), BUILD_KEY, [0]);
    store.write_sync(building).unwrap();
    assert!(matches!(
        store.private_nullifier_key_page(1, None, 512),
        Err(NullifierKeyIndexError::Unavailable)
    ));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn backfill_rebuilds_exact_key_root_with_bounded_durable_checkpoint() {
    let path = test_directory("nullifier-keys-backfill");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let mut raw = WriteBatch::default();
    let mut expected = Vec::new();
    for marker in 1..=200u8 {
        let nullifier = Tsp2NoteNullifier::from_hash384(Hash384([marker; 48])).unwrap();
        expected.push(Tsp2NullifierKeyRootCheck::key_of(nullifier));
        let mut raw_key = u64::from(marker).to_be_bytes().to_vec();
        raw_key.push(0);
        raw.put_cf(
            &store.cf(schema::CF_TSP2_NULLIFIER).unwrap(),
            raw_key,
            nullifier.as_hash384().as_bytes(),
        );
    }
    store.write_sync(raw).unwrap();
    expected.sort_unstable();
    let mut complete = Tsp2NullifierKeyRootCheck::default();
    complete.insert_keys(&expected).unwrap();
    let mut build = checkpoint::Build {
        phase: 1,
        floor: 50,
        target: 200,
        root: complete.root().unwrap(),
        raw_after: None,
        key_after: None,
        frontier: Tsp2NullifierKeyRootCheck::default(),
    };
    let mut batch = WriteBatch::default();
    assert!(
        !store
            .backfill_nullifier_rows(&mut build, &mut batch)
            .unwrap()
    );
    assert_eq!(build.phase, 2);
    store.write_sync(batch).unwrap();
    let bytes = build.encode();
    assert!(bytes.len() < 20_000);
    build = checkpoint::Build::decode(&bytes).unwrap();
    assert!(store.verify_nullifier_keys(&mut build).unwrap());
    assert_eq!(build.frontier.root().unwrap(), build.root);
    // Removing a source/index row cannot make an incomplete set equal its certified root.
    let mut remove = WriteBatch::default();
    remove.delete_cf(
        &store.cf(schema::CF_TSP2_NULLIFIER_KEYS).unwrap(),
        index_key(expected[0]),
    );
    store.write_sync(remove).unwrap();
    build.frontier = Tsp2NullifierKeyRootCheck::default();
    build.key_after = None;
    assert!(store.verify_nullifier_keys(&mut build).unwrap());
    assert_ne!(build.frontier.root().unwrap(), build.root);
    let mut malformed = bytes.clone();
    malformed.push(0);
    assert!(checkpoint::Build::decode(&malformed).is_err());
    assert!(checkpoint::Build::decode(&bytes[..bytes.len() - 1]).is_err());
    drop(store);
    remove_test_directory(path);
}
