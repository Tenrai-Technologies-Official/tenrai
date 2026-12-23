use super::{
    TraiDagStore,
    install::FINALIZED_HEAD_KEY,
    retention_continuation::{BINDING_KEY, CONTINUATION_KEY, RetentionContinuationError},
    retention_tests::{finalized_head, genesis, hash, state_at},
    schema,
};
use crate::rocks::test_support::{remove_test_directory, test_directory};
use crate::{RetentionCheckpoint, RetentionFloors, SnapshotAnchor, StoreIdentity};
use rocksdb::WriteBatch;
use std::path::Path;
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    BootstrapContinuation, BootstrapContinuationError, BootstrapContinuationLimits,
    BootstrapContinuationRecord, BootstrapContinuationRecordKind, GenesisDescriptor,
    SegmentDescriptor, SnapshotNamespace, StateCommitment, StateSnapshotManifest,
};

const MARKER: &[u8] = b"TENRAI_LOCAL_DISK_PAYLOAD_MARKER_2026";
const SNAPSHOT_HEIGHT: u64 = 100;

fn limits() -> BootstrapContinuationLimits {
    BootstrapContinuationLimits::new(16, 48, 1_024, 4_096).unwrap()
}

fn continuation(work: &[u8]) -> BootstrapContinuation {
    let records = vec![
        BootstrapContinuationRecord::new(
            BootstrapContinuationRecordKind::DaaState,
            hash(81).as_bytes().to_vec(),
            b"daa state".to_vec(),
        ),
        BootstrapContinuationRecord::new(
            BootstrapContinuationRecordKind::RetainedWork,
            hash(82).as_bytes().to_vec(),
            work.to_vec(),
        ),
    ];
    BootstrapContinuation::new(records, limits()).unwrap()
}

fn store_continuation(
    store: &TraiDagStore,
    manifest: Hash384,
    continuation: &BootstrapContinuation,
) {
    let mut batch = WriteBatch::default();
    store
        .stage_retention_continuation(&mut batch, manifest, continuation)
        .unwrap();
    store.write_sync(batch).unwrap();
}

fn raw(store: &TraiDagStore, key: &[u8]) -> Option<Vec<u8>> {
    store
        .db
        .get_cf(&store.cf(schema::CF_RETENTION).unwrap(), key)
        .unwrap()
}

/// A manifest of the same snapshot whose segments differ by `marker`.
fn manifest(
    genesis: GenesisDescriptor,
    cut_id: Hash384,
    state: StateCommitment,
    marker: u8,
) -> StateSnapshotManifest {
    let segments = SnapshotNamespace::ALL
        .into_iter()
        .map(|namespace| {
            SegmentDescriptor::new(
                namespace,
                0,
                namespace.state_root(state),
                hash(namespace.as_byte().wrapping_add(marker)),
                1,
            )
            .unwrap()
        })
        .collect();
    StateSnapshotManifest::new(genesis, cut_id, state, segments).unwrap()
}

/// A store finalized at `SNAPSHOT_HEIGHT` with retention metadata of generation one.
fn retained_store(path: &Path) -> (TraiDagStore, GenesisDescriptor, RetentionCheckpoint) {
    let genesis = genesis();
    let store = TraiDagStore::open_with_genesis(path, genesis).unwrap();
    let state = state_at(genesis, SNAPSHOT_HEIGHT);
    let cut_id = hash(70);
    let finalized = finalized_head(genesis, cut_id, state);
    let mut batch = WriteBatch::default();
    batch.put_cf(
        &store.cf(schema::CF_META).unwrap(),
        FINALIZED_HEAD_KEY,
        finalized.encode(),
    );
    batch.put_cf(
        &store.cf(schema::CF_CUT_HEIGHT).unwrap(),
        SNAPSHOT_HEIGHT.to_be_bytes(),
        cut_id.as_bytes(),
    );
    batch.put_cf(
        &store.cf(schema::CF_CUT_STATE).unwrap(),
        cut_id.as_bytes(),
        state.encode(),
    );
    batch.put_cf(
        &store.cf(schema::CF_VERIFIED_FINALITY).unwrap(),
        cut_id.as_bytes(),
        finalized.encode(),
    );
    store.write_sync(batch).unwrap();
    let checkpoint = checkpoint(genesis, &manifest(genesis, cut_id, state, 20), 1);
    store
        .persist_retention_metadata(genesis, checkpoint, manifest(genesis, cut_id, state, 20))
        .unwrap();
    (store, genesis, checkpoint)
}

fn checkpoint(
    genesis: GenesisDescriptor,
    manifest: &StateSnapshotManifest,
    generation: u64,
) -> RetentionCheckpoint {
    let state = state_at(genesis, SNAPSHOT_HEIGHT);
    RetentionCheckpoint::from_finalized_head(
        StoreIdentity::from_genesis(genesis).unwrap(),
        finalized_head(genesis, manifest.anchor_cut_id(), state),
        SnapshotAnchor::new(
            SNAPSHOT_HEIGHT,
            manifest.anchor_cut_id(),
            state.root(),
            manifest.commitment(),
        )
        .unwrap(),
        RetentionFloors::new(
            SNAPSHOT_HEIGHT,
            SNAPSHOT_HEIGHT,
            SNAPSHOT_HEIGHT,
            SNAPSHOT_HEIGHT,
        ),
        generation,
    )
    .unwrap()
}

#[test]
fn a_stored_continuation_reads_back_only_for_its_snapshot() {
    let path = test_directory("retention-continuation-binding");
    {
        let store = TraiDagStore::open_with_genesis(&path, genesis()).unwrap();
        assert!(
            store
                .stored_retention_continuation(hash(60), limits())
                .unwrap()
                .is_none()
        );
        let kept = continuation(b"work");
        store_continuation(&store, hash(60), &kept);

        let read = store
            .stored_retention_continuation(hash(60), limits())
            .unwrap()
            .expect("the copy of this snapshot");
        assert_eq!(read, kept);
        assert!(
            store
                .stored_retention_continuation(hash(61), limits())
                .unwrap()
                .is_none()
        );

        let replaced = continuation(b"other work");
        store_continuation(&store, hash(61), &replaced);
        assert!(
            store
                .stored_retention_continuation(hash(60), limits())
                .unwrap()
                .is_none()
        );
        assert_eq!(
            store
                .stored_retention_continuation(hash(61), limits())
                .unwrap(),
            Some(replaced)
        );
    }
    remove_test_directory(path);
}

#[test]
fn a_stored_continuation_is_masked_and_a_damaged_copy_is_refused() {
    let path = test_directory("retention-continuation-masked");
    {
        let identity = StoreIdentity::from_genesis(genesis()).unwrap();
        let store = TraiDagStore::open_masked(&path, identity, [7; 32]).unwrap();
        store_continuation(&store, hash(60), &continuation(MARKER));

        let stored = raw(&store, CONTINUATION_KEY).unwrap();
        assert!(!stored.windows(MARKER.len()).any(|window| window == MARKER));
        let read = store
            .stored_retention_continuation(hash(60), limits())
            .unwrap()
            .unwrap();
        assert_eq!(read.records()[1].value().unwrap(), MARKER);

        assert!(store.damage_retention_continuation().unwrap());
        assert!(matches!(
            store.stored_retention_continuation(hash(60), limits()),
            Err(RetentionContinuationError::Storage(_))
        ));
    }
    remove_test_directory(path);
}

#[test]
fn a_damaged_or_cut_copy_on_an_unmasked_store_is_refused() {
    let path = test_directory("retention-continuation-damaged");
    {
        let store = TraiDagStore::open_with_genesis(&path, genesis()).unwrap();
        let kept = continuation(MARKER);
        store_continuation(&store, hash(60), &kept);
        assert!(store.damage_retention_continuation().unwrap());
        assert!(
            store
                .stored_retention_continuation(hash(60), limits())
                .is_err()
        );

        store_continuation(&store, hash(60), &kept);
        let mut stored = raw(&store, CONTINUATION_KEY).unwrap();
        stored.pop();
        store
            .db
            .put_cf(
                &store.cf(schema::CF_RETENTION).unwrap(),
                CONTINUATION_KEY,
                stored,
            )
            .unwrap();
        assert!(matches!(
            store.stored_retention_continuation(hash(60), limits()),
            Err(RetentionContinuationError::Mismatch)
        ));

        store_continuation(&store, hash(60), &kept);
        store
            .db
            .delete_cf(&store.cf(schema::CF_RETENTION).unwrap(), CONTINUATION_KEY)
            .unwrap();
        assert!(matches!(
            store.stored_retention_continuation(hash(60), limits()),
            Err(RetentionContinuationError::Mismatch)
        ));
    }
    remove_test_directory(path);
}

#[test]
fn the_byte_limit_applies_before_the_copy_is_read() {
    let path = test_directory("retention-continuation-limit");
    {
        let store = TraiDagStore::open_with_genesis(&path, genesis()).unwrap();
        let kept = continuation(MARKER);
        store_continuation(&store, hash(60), &kept);
        let tight =
            BootstrapContinuationLimits::new(16, 48, 1_024, kept.encoded_bytes() - 1).unwrap();
        assert!(matches!(
            store.stored_retention_continuation(hash(60), tight),
            Err(RetentionContinuationError::Continuation(
                BootstrapContinuationError::ByteLimit
            ))
        ));
    }
    remove_test_directory(path);
}

#[test]
fn a_new_snapshot_drops_the_copy_of_the_old_one() {
    let path = test_directory("retention-continuation-successor");
    {
        let (store, genesis, first) = retained_store(&path);
        let metadata = store.load_retention_metadata(genesis).unwrap().unwrap();
        let snapshot = metadata.artifact_manifest().commitment();
        store_continuation(&store, snapshot, &continuation(MARKER));
        assert!(!store.keeps_retention_continuation(&metadata).unwrap());
        store.record_retention_recovery_proof(&metadata).unwrap();
        assert!(store.keeps_retention_continuation(&metadata).unwrap());

        // A new checkpoint of the same snapshot keeps the copy until it is checked again.
        let state = state_at(genesis, SNAPSHOT_HEIGHT);
        let same = manifest(genesis, first.snapshot().cut_id(), state, 20);
        store
            .persist_retention_metadata(genesis, checkpoint(genesis, &same, 2), same)
            .unwrap();
        let metadata = store.load_retention_metadata(genesis).unwrap().unwrap();
        assert_eq!(metadata.artifact_manifest().commitment(), snapshot);
        assert!(!store.keeps_retention_continuation(&metadata).unwrap());
        assert!(
            store
                .stored_retention_continuation(snapshot, limits())
                .unwrap()
                .is_some()
        );
        store.record_retention_recovery_proof(&metadata).unwrap();
        assert!(store.keeps_retention_continuation(&metadata).unwrap());

        let next = manifest(genesis, first.snapshot().cut_id(), state, 40);
        assert_ne!(next.commitment(), snapshot);
        store
            .persist_retention_metadata(genesis, checkpoint(genesis, &next, 3), next)
            .unwrap();
        let metadata = store.load_retention_metadata(genesis).unwrap().unwrap();
        assert!(!store.keeps_retention_continuation(&metadata).unwrap());
        assert!(raw(&store, CONTINUATION_KEY).is_none());
        assert!(raw(&store, BINDING_KEY).is_none());
    }
    remove_test_directory(path);
}
