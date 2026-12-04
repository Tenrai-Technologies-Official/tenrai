use super::{
    BodyPruningStoreError, TraiDagStore,
    install::FINALIZED_HEAD_KEY,
    retention::{BODY_HISTORY_FLOOR_KEY, BODY_PRUNING_CURSOR_KEY},
    retention_tests::{finalized_head, genesis, hash, manifest, state_at},
    schema,
};
use crate::rocks::test_support::{
    canonical_snapshot_segments, remove_test_directory, test_directory,
};
use crate::{
    BodyPruningLimits, CutExecutionRecord, FinalizedCutExecution, RetentionCheckpoint,
    RetentionFloors, SnapshotAnchor, StoreIdentity, plan_body_pruning,
};
use rocksdb::WriteBatch;
use std::path::PathBuf;
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    CutCommitment, ExecutionSet, FINALIZED_HEAD_RECORD_BYTES, FinalizedHead, GenesisDescriptor,
    SegmentDescriptor, SnapshotSegment, StateSnapshotManifest,
};

const MAX_WORK_IDS: u32 = 256;

#[path = "body_pruning/compact.rs"]
mod compact;
#[path = "body_pruning/provider.rs"]
mod provider;

struct SourceFixture {
    source: FinalizedCutExecution,
    cut: CutCommitment,
    finalized: tenrai_traidag::DecodedFinalizedHeadRecord,
    execution: CutExecutionRecord,
}

fn prepared_pruning_store(
    path: &PathBuf,
) -> (
    TraiDagStore,
    GenesisDescriptor,
    tenrai_traidag::DecodedFinalizedHeadRecord,
    RetentionCheckpoint,
) {
    let genesis = genesis();
    let store = TraiDagStore::open_with_genesis(path, genesis).unwrap();
    let state = state_at(genesis, 100);
    let cut_id = hash(70);
    let finalized = finalized_head(genesis, cut_id, state);
    let manifest = manifest(genesis, cut_id, state);
    let checkpoint = RetentionCheckpoint::from_finalized_head(
        StoreIdentity::from_genesis(genesis).unwrap(),
        finalized,
        SnapshotAnchor::new(100, cut_id, state.root(), manifest.commitment()).unwrap(),
        RetentionFloors::new(100, 100, 100, 100),
        1,
    )
    .unwrap();

    let mut batch = WriteBatch::default();
    batch.put_cf(
        &store.cf(schema::CF_META).unwrap(),
        FINALIZED_HEAD_KEY,
        finalized.encode(),
    );
    batch.put_cf(
        &store.cf(schema::CF_CUT_HEIGHT).unwrap(),
        100_u64.to_be_bytes(),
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
    store
        .persist_retention_metadata(genesis, checkpoint, manifest)
        .unwrap();
    (store, genesis, finalized, checkpoint)
}

fn source(genesis: GenesisDescriptor, height: u64, work_ids: Vec<Hash384>) -> SourceFixture {
    let execution = ExecutionSet::new(work_ids.clone()).unwrap();
    let previous = hash(71);
    let cut = CutCommitment::new(
        genesis.chain_id(),
        genesis.protocol_version(),
        height,
        height,
        previous,
        execution.execution_id(
            genesis.chain_id(),
            genesis.protocol_version(),
            height,
            previous,
        ),
        hash(72),
        hash(73),
        hash(74),
        genesis.params_hash(),
        hash(75),
        hash(76),
        hash(77),
        tenrai_traidag::ParentPrecommitReceipt::not_sampled().id(),
    );
    let mut bytes = [0_u8; FINALIZED_HEAD_RECORD_BYTES];
    bytes[..48].copy_from_slice(cut.chain_id().as_bytes());
    bytes[48..50].copy_from_slice(&cut.protocol_version().to_be_bytes());
    bytes[50..58].copy_from_slice(&cut.height().to_be_bytes());
    bytes[58..66].copy_from_slice(&cut.pacing_slot().to_be_bytes());
    bytes[66..114].copy_from_slice(cut.id().as_bytes());
    bytes[114..162].copy_from_slice(cut.post_state_root().as_bytes());
    bytes[162..210].copy_from_slice(cut.validator_set_id().as_bytes());
    bytes[210..258].copy_from_slice(cut.params_hash().as_bytes());
    let finalized = FinalizedHead::decode_record(&bytes).unwrap();
    let execution =
        CutExecutionRecord::from_finalized_cut(finalized, cut, work_ids, MAX_WORK_IDS).unwrap();
    let source =
        FinalizedCutExecution::verify(execution.clone(), finalized, cut, MAX_WORK_IDS).unwrap();
    SourceFixture {
        source,
        cut,
        finalized,
        execution,
    }
}

fn persist_source(store: &TraiDagStore, source: &SourceFixture) {
    let cut_id = source.source.cut_id();
    let mut batch = WriteBatch::default();
    batch.put_cf(
        &store.cf(schema::CF_CUT_HEIGHT).unwrap(),
        source.source.height().to_be_bytes(),
        cut_id.as_bytes(),
    );
    batch.put_cf(
        &store.cf(schema::CF_CUT).unwrap(),
        cut_id.as_bytes(),
        source.cut.encode(),
    );
    batch.put_cf(
        &store.cf(schema::CF_VERIFIED_FINALITY).unwrap(),
        cut_id.as_bytes(),
        source.finalized.encode(),
    );
    batch.put_cf(
        &store.cf(schema::CF_CUT_EXECUTION).unwrap(),
        cut_id.as_bytes(),
        source.execution.encode(),
    );
    store.write_sync(batch).unwrap();
}

fn plan(
    store: &TraiDagStore,
    finalized: tenrai_traidag::DecodedFinalizedHeadRecord,
    checkpoint: RetentionCheckpoint,
    source: &SourceFixture,
) -> crate::BodyPruningPlan {
    plan_body_pruning(
        store.identity(),
        finalized,
        checkpoint,
        std::slice::from_ref(&source.source),
        None,
        BodyPruningLimits::new(8, 32).unwrap(),
    )
    .unwrap()
}

fn artifact_manifest(
    genesis: GenesisDescriptor,
    cut_id: Hash384,
    state: tenrai_traidag::StateCommitment,
) -> (StateSnapshotManifest, Vec<SnapshotSegment>) {
    let segments = canonical_snapshot_segments(state);
    let descriptors = segments
        .iter()
        .map(|segment| {
            SegmentDescriptor::new(
                segment.namespace(),
                segment.index(),
                segment.namespace().state_root(state),
                segment.commitment(),
                u32::try_from(segment.bytes().len()).unwrap(),
            )
            .unwrap()
        })
        .collect();
    (
        StateSnapshotManifest::new(genesis, cut_id, state, descriptors).unwrap(),
        segments,
    )
}

fn install_verified_snapshot_artifacts(
    store: &TraiDagStore,
    genesis: GenesisDescriptor,
    finalized: tenrai_traidag::DecodedFinalizedHeadRecord,
    checkpoint: RetentionCheckpoint,
) -> (
    RetentionCheckpoint,
    StateSnapshotManifest,
    Vec<SnapshotSegment>,
) {
    let state = state_at(genesis, finalized.height());
    let (manifest, segments) = artifact_manifest(genesis, checkpoint.snapshot().cut_id(), state);
    let checkpoint = RetentionCheckpoint::from_finalized_head(
        store.identity(),
        finalized,
        SnapshotAnchor::new(
            manifest.anchor_height(),
            manifest.anchor_cut_id(),
            manifest.state_root(),
            manifest.commitment(),
        )
        .unwrap(),
        checkpoint.floors(),
        checkpoint.generation() + 1,
    )
    .unwrap();
    store
        .persist_retention_metadata(genesis, checkpoint, manifest.clone())
        .unwrap();
    for segment in &segments {
        store.store_snapshot_segment(genesis, segment).unwrap();
    }
    store.seal_snapshot_artifact_commitments(genesis).unwrap();
    (checkpoint, manifest, segments)
}

fn put_body(store: &TraiDagStore, work_id: Hash384) {
    store
        .db
        .put_cf(
            &store.cf(schema::CF_WORK_BODY).unwrap(),
            work_id.as_bytes(),
            b"body",
        )
        .unwrap();
}

fn has_body(store: &TraiDagStore, work_id: Hash384) -> bool {
    store
        .db
        .get_cf(&store.cf(schema::CF_WORK_BODY).unwrap(), work_id.as_bytes())
        .unwrap()
        .is_some()
}

#[test]
fn pruning_stays_disabled_without_a_snapshot_restore_path() {
    let path = test_directory("body-pruning-restart");
    let (genesis, plan, work_ids) = {
        let (store, genesis, finalized, checkpoint) = prepared_pruning_store(&path);
        let work_ids = vec![hash(30), hash(31)];
        let source = source(genesis, 99, work_ids.clone());
        persist_source(&store, &source);
        let plan = plan(&store, finalized, checkpoint, &source);
        for work_id in &work_ids {
            put_body(&store, *work_id);
        }

        assert!(!store.verify_snapshot_artifact_commitments(genesis).unwrap());
        assert!(matches!(
            store.apply_body_pruning(genesis, &plan),
            Err(BodyPruningStoreError::SnapshotRecoveryUnverified)
        ));
        assert!(work_ids.iter().all(|work_id| has_body(&store, *work_id)));
        assert_eq!(store.load_body_pruning_cursor(genesis).unwrap(), None);
        (genesis, plan, work_ids)
    };

    {
        let reopened = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
        assert_eq!(reopened.load_body_pruning_cursor(genesis).unwrap(), None);
        assert!(matches!(
            reopened.apply_body_pruning(genesis, &plan),
            Err(BodyPruningStoreError::SnapshotRecoveryUnverified)
        ));
        assert!(work_ids.iter().all(|work_id| has_body(&reopened, *work_id)));
    }
    remove_test_directory(path);
}

#[test]
fn a_complete_snapshot_cannot_authorize_pruning_before_restore_is_available() {
    let path = test_directory("body-pruning-verified-snapshot");
    {
        let (store, genesis, finalized, checkpoint) = prepared_pruning_store(&path);
        let (checkpoint, _manifest, _segments) =
            install_verified_snapshot_artifacts(&store, genesis, finalized, checkpoint);
        assert!(store.verify_snapshot_artifact_commitments(genesis).unwrap());
        let work_id = hash(38);
        let source = source(genesis, 99, vec![work_id]);
        persist_source(&store, &source);
        let plan = plan(&store, finalized, checkpoint, &source);
        put_body(&store, work_id);

        assert!(matches!(
            store.apply_body_pruning(genesis, &plan),
            Err(BodyPruningStoreError::SnapshotRecoveryUnverified)
        ));
        assert!(has_body(&store, work_id));
        assert_eq!(store.load_body_pruning_cursor(genesis).unwrap(), None);
    }
    remove_test_directory(path);
}

#[test]
fn a_matching_recovery_proof_authorizes_one_body_batch() {
    let path = test_directory("body-pruning-recovery-proof");
    {
        let (store, genesis, finalized, checkpoint) = prepared_pruning_store(&path);
        let work_id = hash(44);
        let source = source(genesis, 99, vec![work_id]);
        persist_source(&store, &source);
        let plan = plan(&store, finalized, checkpoint, &source);
        put_body(&store, work_id);
        let metadata = store.load_retention_metadata(genesis).unwrap().unwrap();
        store.record_retention_recovery_proof(&metadata).unwrap();

        let applied = store.apply_body_pruning(genesis, &plan).unwrap();
        assert_eq!(applied.applied_work_bodies(), 1);
        assert!(!has_body(&store, work_id));
        assert_eq!(
            store.load_body_pruning_cursor(genesis).unwrap(),
            applied.resume_after()
        );
    }
    remove_test_directory(path);
}

#[test]
fn a_partial_body_prune_advances_the_advertised_floor_before_completion() {
    let path = test_directory("body-pruning-partial-history-floor");
    let (genesis, first_work_id, second_work_id) = {
        let (store, genesis, finalized, checkpoint) = prepared_pruning_store(&path);
        let first_work_id = hash(47);
        let second_work_id = hash(48);
        let first_source = source(genesis, 1, vec![first_work_id]);
        let second_source = source(genesis, 2, vec![second_work_id]);
        persist_source(&store, &first_source);
        persist_source(&store, &second_source);
        put_body(&store, first_work_id);
        put_body(&store, second_work_id);
        let metadata = store.load_retention_metadata(genesis).unwrap().unwrap();
        store.record_retention_recovery_proof(&metadata).unwrap();

        let first_plan = plan(&store, finalized, checkpoint, &first_source);
        store.apply_body_pruning(genesis, &first_plan).unwrap();
        assert!(!has_body(&store, first_work_id));
        assert!(has_body(&store, second_work_id));
        assert_eq!(store.retained_body_history_floor(genesis).unwrap(), 2);
        assert_eq!(
            store.load_body_pruning_cursor(genesis).unwrap(),
            first_plan.resume_after()
        );
        (genesis, first_work_id, second_work_id)
    };

    {
        let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
        assert!(!has_body(&store, first_work_id));
        assert!(has_body(&store, second_work_id));
        assert_eq!(store.retained_body_history_floor(genesis).unwrap(), 2);

        let second_plan = store
            .plan_next_body_pruning(genesis, BodyPruningLimits::new(1, 32).unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(second_plan.work_body_keys().len(), 1);
        assert_eq!(second_plan.work_body_keys()[0].work_id(), second_work_id);
        store.apply_body_pruning(genesis, &second_plan).unwrap();
        assert_eq!(store.retained_body_history_floor(genesis).unwrap(), 3);
        assert!(store.load_body_pruning_cursor(genesis).unwrap().is_some());
    }
    remove_test_directory(path);
}

#[test]
fn the_next_batch_is_derived_from_durable_execution_records() {
    let path = test_directory("body-pruning-durable-plan");
    {
        let (store, genesis, _finalized, _checkpoint) = prepared_pruning_store(&path);
        let work_id = hash(45);
        let source = source(genesis, 1, vec![work_id]);
        persist_source(&store, &source);
        put_body(&store, work_id);
        let metadata = store.load_retention_metadata(genesis).unwrap().unwrap();
        store.record_retention_recovery_proof(&metadata).unwrap();

        let plan = store
            .plan_next_body_pruning(genesis, BodyPruningLimits::new(1, 32).unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(plan.work_body_keys().len(), 1);
        assert_eq!(plan.work_body_keys()[0].work_id(), work_id);
        let applied = store.apply_body_pruning(genesis, &plan).unwrap();
        assert_eq!(applied.applied_work_bodies(), 1);
        assert!(!has_body(&store, work_id));
    }
    remove_test_directory(path);
}

#[test]
fn completed_pruning_advances_the_served_body_history_floor() {
    let path = test_directory("body-pruning-history-floor");
    {
        let (store, genesis, finalized, checkpoint) = prepared_pruning_store(&path);
        let work_id = hash(46);
        let source = source(genesis, 99, vec![work_id]);
        persist_source(&store, &source);
        put_body(&store, work_id);
        store
            .db
            .put_cf(
                &store.cf(schema::CF_RETENTION).unwrap(),
                BODY_HISTORY_FLOOR_KEY,
                99_u64.to_be_bytes(),
            )
            .unwrap();
        let metadata = store.load_retention_metadata(genesis).unwrap().unwrap();
        store.record_retention_recovery_proof(&metadata).unwrap();

        assert_eq!(store.retained_body_history_floor(genesis).unwrap(), 99);
        let plan = plan(&store, finalized, checkpoint, &source);
        store.apply_body_pruning(genesis, &plan).unwrap();
        assert_eq!(store.retained_body_history_floor(genesis).unwrap(), 100);
        assert!(store.load_body_pruning_cursor(genesis).unwrap().is_some());
        let deferred = std::thread::scope(|scope| {
            let guard = store.durability_lock.lock().unwrap();
            let (sender, receiver) = std::sync::mpsc::channel();
            let store = &store;
            scope.spawn(move || {
                let _ = sender.send(store.complete_body_pruning(genesis));
            });
            let result = receiver.recv_timeout(std::time::Duration::from_secs(2));
            drop(guard);
            result
        })
        .expect("body pruning must return during a durability write")
        .unwrap();
        assert_eq!(deferred, None);
        assert!(store.load_body_pruning_cursor(genesis).unwrap().is_some());
        assert_eq!(store.complete_body_pruning(genesis).unwrap(), Some(100));
        assert_eq!(store.retained_body_history_floor(genesis).unwrap(), 100);
        assert_eq!(store.load_body_pruning_cursor(genesis).unwrap(), None);
        assert!(
            store
                .plan_next_body_pruning(genesis, BodyPruningLimits::new(8, 32).unwrap())
                .unwrap()
                .is_none()
        );
    }
    remove_test_directory(path);
}

#[test]
fn a_tampered_sealed_snapshot_cannot_authorize_pruning() {
    let path = test_directory("body-pruning-tampered-snapshot");
    {
        let (store, genesis, finalized, checkpoint) = prepared_pruning_store(&path);
        let (checkpoint, manifest, _segments) =
            install_verified_snapshot_artifacts(&store, genesis, finalized, checkpoint);
        let work_id = hash(39);
        let source = source(genesis, 99, vec![work_id]);
        persist_source(&store, &source);
        let plan = plan(&store, finalized, checkpoint, &source);
        put_body(&store, work_id);

        let descriptor = manifest.segments()[0];
        store
            .db
            .put_cf(
                &store.cf(schema::CF_RETENTION).unwrap(),
                super::snapshot_artifacts::snapshot_segment_key(checkpoint, descriptor),
                b"tampered",
            )
            .unwrap();
        assert!(!store.verify_snapshot_artifact_commitments(genesis).unwrap());
        assert!(matches!(
            store.seal_snapshot_artifact_commitments(genesis),
            Err(super::SnapshotArtifactStoreError::SegmentInvalid)
        ));

        assert!(matches!(
            store.apply_body_pruning(genesis, &plan),
            Err(BodyPruningStoreError::SnapshotRecoveryUnverified)
        ));
        assert!(has_body(&store, work_id));
        assert_eq!(store.load_body_pruning_cursor(genesis).unwrap(), None);
    }
    remove_test_directory(path);
}

#[test]
fn a_snapshot_seal_for_another_prune_boundary_is_rejected() {
    let path = test_directory("body-pruning-seal-boundary");
    {
        let (store, genesis, finalized, checkpoint) = prepared_pruning_store(&path);
        let (checkpoint, _manifest, _segments) =
            install_verified_snapshot_artifacts(&store, genesis, finalized, checkpoint);
        let seal_key = super::snapshot_artifacts::snapshot_seal_key(checkpoint);
        let retention = store.cf(schema::CF_RETENTION).unwrap();
        let mut seal = store.db.get_cf(&retention, &seal_key).unwrap().unwrap();
        let offset = super::snapshot_artifacts::SNAPSHOT_ARTIFACT_SEAL_PRUNE_BEFORE_OFFSET;
        seal[offset..offset + 8].copy_from_slice(&99_u64.to_be_bytes());
        store.db.put_cf(&retention, seal_key, seal).unwrap();
        assert!(!store.verify_snapshot_artifact_commitments(genesis).unwrap());

        let work_id = hash(41);
        let source = source(genesis, 99, vec![work_id]);
        persist_source(&store, &source);
        let plan = plan(&store, finalized, checkpoint, &source);
        put_body(&store, work_id);
        assert!(matches!(
            store.apply_body_pruning(genesis, &plan),
            Err(BodyPruningStoreError::SnapshotRecoveryUnverified)
        ));
        assert!(has_body(&store, work_id));
    }
    remove_test_directory(path);
}

#[test]
fn a_segment_that_misses_its_manifest_commitment_cannot_be_sealed() {
    let path = test_directory("body-pruning-mismatched-snapshot");
    {
        let (store, genesis, finalized, checkpoint) = prepared_pruning_store(&path);
        let state = state_at(genesis, finalized.height());
        let (manifest, segments) =
            artifact_manifest(genesis, checkpoint.snapshot().cut_id(), state);
        let checkpoint = RetentionCheckpoint::from_finalized_head(
            store.identity(),
            finalized,
            SnapshotAnchor::new(
                manifest.anchor_height(),
                manifest.anchor_cut_id(),
                manifest.state_root(),
                manifest.commitment(),
            )
            .unwrap(),
            checkpoint.floors(),
            checkpoint.generation() + 1,
        )
        .unwrap();
        store
            .persist_retention_metadata(genesis, checkpoint, manifest)
            .unwrap();

        let segment = &segments[0];
        let mismatched = SnapshotSegment::new(
            segment.namespace(),
            segment.index(),
            b"different bytes".to_vec(),
        )
        .unwrap();
        assert!(matches!(
            store.store_snapshot_segment(genesis, &mismatched),
            Err(super::SnapshotArtifactStoreError::Segment(
                tenrai_traidag::SnapshotSegmentError::LengthMismatch
                    | tenrai_traidag::SnapshotSegmentError::CommitmentMismatch
            ))
        ));
        assert!(matches!(
            store.seal_snapshot_artifact_commitments(genesis),
            Err(super::SnapshotArtifactStoreError::SegmentMissing)
        ));
        assert!(!store.verify_snapshot_artifact_commitments(genesis).unwrap());

        let work_id = hash(40);
        let source = source(genesis, 99, vec![work_id]);
        persist_source(&store, &source);
        let plan = plan(&store, finalized, checkpoint, &source);
        put_body(&store, work_id);
        assert!(matches!(
            store.apply_body_pruning(genesis, &plan),
            Err(BodyPruningStoreError::SnapshotRecoveryUnverified)
        ));
        assert!(has_body(&store, work_id));
    }
    remove_test_directory(path);
}

#[test]
fn pruning_rejects_stale_heads_and_checkpoints() {
    let path = test_directory("body-pruning-stale-head");
    {
        let (store, genesis, finalized, checkpoint) = prepared_pruning_store(&path);
        let work_id = hash(32);
        let stale_head_source = source(genesis, 99, vec![work_id]);
        persist_source(&store, &stale_head_source);
        let stale_head_plan = plan(&store, finalized, checkpoint, &stale_head_source);
        put_body(&store, work_id);

        let changed_state = state_at(genesis, 101);
        let changed_head = finalized_head(genesis, hash(76), changed_state);
        store
            .db
            .put_cf(
                &store.cf(schema::CF_META).unwrap(),
                FINALIZED_HEAD_KEY,
                changed_head.encode(),
            )
            .unwrap();
        assert!(matches!(
            store.apply_body_pruning(genesis, &stale_head_plan),
            Err(BodyPruningStoreError::Retention(
                crate::RetentionStoreError::CurrentHeadHeightMissing
            ))
        ));
        assert!(has_body(&store, work_id));
    }
    remove_test_directory(path);

    let path = test_directory("body-pruning-stale-checkpoint");
    {
        let (store, genesis, finalized, checkpoint) = prepared_pruning_store(&path);
        let work_id = hash(33);
        let stale_checkpoint_source = source(genesis, 99, vec![work_id]);
        persist_source(&store, &stale_checkpoint_source);
        let stale_checkpoint_plan = plan(&store, finalized, checkpoint, &stale_checkpoint_source);
        put_body(&store, work_id);
        store
            .db
            .put_cf(
                &store.cf(schema::CF_RETENTION).unwrap(),
                BODY_PRUNING_CURSOR_KEY,
                stale_checkpoint_plan.resume_after().unwrap().encode(),
            )
            .unwrap();
        let state = state_at(genesis, 100);
        let manifest = manifest(genesis, checkpoint.snapshot().cut_id(), state);
        let successor = RetentionCheckpoint::from_finalized_head(
            StoreIdentity::from_genesis(genesis).unwrap(),
            finalized,
            SnapshotAnchor::new(
                100,
                checkpoint.snapshot().cut_id(),
                state.root(),
                manifest.commitment(),
            )
            .unwrap(),
            checkpoint.floors(),
            2,
        )
        .unwrap();
        store
            .persist_retention_metadata(genesis, successor, manifest)
            .unwrap();
        assert!(
            store
                .db
                .get_cf(
                    &store.cf(schema::CF_RETENTION).unwrap(),
                    BODY_PRUNING_CURSOR_KEY,
                )
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            store.apply_body_pruning(genesis, &stale_checkpoint_plan),
            Err(BodyPruningStoreError::PlanCheckpointMismatch)
        ));
        assert!(has_body(&store, work_id));
    }
    remove_test_directory(path);
}

#[test]
fn rejected_plan_cannot_advance_its_cursor_or_delete_a_body() {
    let path = test_directory("body-pruning-boundary");
    {
        let (store, genesis, finalized, checkpoint) = prepared_pruning_store(&path);
        let first_source = source(genesis, 99, vec![hash(34)]);
        persist_source(&store, &first_source);
        let first = plan(&store, finalized, checkpoint, &first_source);
        let second_source = source(genesis, 99, vec![hash(35)]);
        let second = plan(&store, finalized, checkpoint, &second_source);
        let first_cursor = first.resume_after().unwrap();
        let second_cursor = second.resume_after().unwrap();
        assert_ne!(first_cursor, second_cursor);
        put_body(&store, hash(34));
        store
            .db
            .put_cf(
                &store.cf(schema::CF_RETENTION).unwrap(),
                BODY_PRUNING_CURSOR_KEY,
                second_cursor.encode(),
            )
            .unwrap();

        assert!(matches!(
            store.apply_body_pruning(genesis, &first),
            Err(BodyPruningStoreError::CursorPlanMismatch)
        ));
        assert!(has_body(&store, hash(34)));
        assert_eq!(
            store
                .db
                .get_cf(
                    &store.cf(schema::CF_RETENTION).unwrap(),
                    BODY_PRUNING_CURSOR_KEY,
                )
                .unwrap()
                .unwrap(),
            second_cursor.encode()
        );
    }
    remove_test_directory(path);
}

#[test]
fn unbacked_plan_cannot_delete_a_body() {
    let path = test_directory("body-pruning-provenance");
    {
        let (store, genesis, finalized, checkpoint) = prepared_pruning_store(&path);
        let work_id = hash(37);
        let source = source(genesis, 99, vec![work_id]);
        let plan = plan(&store, finalized, checkpoint, &source);
        put_body(&store, work_id);

        assert!(matches!(
            store.apply_body_pruning(genesis, &plan),
            Err(BodyPruningStoreError::SourceHeightMissing)
        ));
        assert!(has_body(&store, work_id));
        assert_eq!(store.load_body_pruning_cursor(genesis).unwrap(), None);
    }
    remove_test_directory(path);
}

#[test]
fn pruning_leaves_every_non_body_column_untouched() {
    let path = test_directory("body-pruning-columns");
    {
        let (store, genesis, finalized, checkpoint) = prepared_pruning_store(&path);
        let work_id = hash(36);
        let source = source(genesis, 99, vec![work_id]);
        persist_source(&store, &source);
        let plan = plan(&store, finalized, checkpoint, &source);
        put_body(&store, work_id);

        let guarded: Vec<&str> = schema::COLUMN_FAMILY_NAMES
            .into_iter()
            .filter(|name| {
                !matches!(
                    *name,
                    "default" | schema::CF_WORK_BODY | schema::CF_RETENTION | schema::CF_META
                )
            })
            .collect();
        assert_eq!(guarded.len(), schema::COLUMN_FAMILY_NAMES.len() - 4);

        let mut batch = WriteBatch::default();
        for column in &guarded {
            batch.put_cf(
                &store.cf_by_name(column).unwrap(),
                work_id.as_bytes(),
                column.as_bytes(),
            );
        }
        store.write_sync(batch).unwrap();

        assert!(matches!(
            store.apply_body_pruning(genesis, &plan),
            Err(BodyPruningStoreError::SnapshotRecoveryUnverified)
        ));
        assert!(has_body(&store, work_id));
        for column in &guarded {
            assert_eq!(
                store
                    .db
                    .get_cf(&store.cf_by_name(column).unwrap(), work_id.as_bytes())
                    .unwrap()
                    .as_deref(),
                Some(column.as_bytes()),
                "{column} changed during body pruning"
            );
        }
        assert!(store.load_retention_metadata(genesis).unwrap().is_some());
    }
    remove_test_directory(path);
}
