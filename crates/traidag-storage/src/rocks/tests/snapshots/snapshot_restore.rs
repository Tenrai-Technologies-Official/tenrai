use super::{
    SnapshotArtifactStoreError, SnapshotRestoreError, SnapshotRestoreLimits,
    SnapshotRestoreStaging, TraiDagStore,
    install::FINALIZED_HEAD_KEY,
    retention_tests::{finalized_head, genesis, hash, state_at},
    schema,
};
use crate::rocks::test_support::{
    canonical_snapshot_segments, remove_test_directory, test_directory,
};
use crate::{RetentionCheckpoint, RetentionFloors, SnapshotAnchor, StoreIdentity};
use rocksdb::WriteBatch;
use std::path::PathBuf;
use tenrai_traidag::{
    GenesisDescriptor, SegmentDescriptor, SnapshotFrame, SnapshotFrameKind, SnapshotNamespace,
    SnapshotPayloadError, SnapshotSegment, StateCommitment, StateSnapshotManifest,
    encode_snapshot_frames,
};

fn frame(kind: SnapshotFrameKind, key: tenrai_primitives::Hash384) -> SnapshotFrame {
    SnapshotFrame::new(kind, key, vec![1]).unwrap()
}

fn artifact_manifest(
    genesis: GenesisDescriptor,
    cut_id: tenrai_primitives::Hash384,
    state: StateCommitment,
    segments: &[SnapshotSegment],
) -> StateSnapshotManifest {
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
        })
        .collect::<Result<_, _>>()
        .unwrap();
    StateSnapshotManifest::new(genesis, cut_id, state, descriptors).unwrap()
}

fn prepared_unsealed_artifact_store(
    path: &PathBuf,
    build_segments: impl FnOnce(StateCommitment) -> Vec<SnapshotSegment>,
) -> (
    TraiDagStore,
    GenesisDescriptor,
    RetentionCheckpoint,
    StateSnapshotManifest,
    Vec<SnapshotSegment>,
) {
    let genesis = genesis();
    let store = TraiDagStore::open_with_genesis(path, genesis).unwrap();
    let state = state_at(genesis, 100);
    let cut_id = hash(70);
    let finalized = finalized_head(genesis, cut_id, state);
    let segments = build_segments(state);
    let manifest = artifact_manifest(genesis, cut_id, state, &segments);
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
        .persist_retention_metadata(genesis, checkpoint, manifest.clone())
        .unwrap();
    for segment in &segments {
        store.store_snapshot_segment(genesis, segment).unwrap();
    }
    (store, genesis, checkpoint, manifest, segments)
}

fn prepared_artifact_store(
    path: &PathBuf,
) -> (
    TraiDagStore,
    GenesisDescriptor,
    RetentionCheckpoint,
    StateSnapshotManifest,
    Vec<SnapshotSegment>,
) {
    let (store, genesis, checkpoint, manifest, segments) =
        prepared_unsealed_artifact_store(path, canonical_snapshot_segments);
    store.seal_snapshot_artifact_commitments(genesis).unwrap();
    (store, genesis, checkpoint, manifest, segments)
}

#[test]
fn structurally_invalid_payloads_cannot_be_sealed() {
    let path = test_directory("snapshot-artifact-payload-layout");
    {
        let (store, genesis, _checkpoint, _manifest, _segments) =
            prepared_unsealed_artifact_store(&path, |state| {
                let mut segments = canonical_snapshot_segments(state);
                let segment = segments
                    .iter_mut()
                    .find(|segment| segment.namespace() == SnapshotNamespace::StateNodes)
                    .unwrap();
                *segment = SnapshotSegment::new(
                    SnapshotNamespace::StateNodes,
                    0,
                    encode_snapshot_frames(&[frame(SnapshotFrameKind::DirectValue, hash(99))])
                        .unwrap(),
                )
                .unwrap();
                segments
            });

        assert!(matches!(
            store.seal_snapshot_artifact_commitments(genesis),
            Err(SnapshotArtifactStoreError::Payload(
                SnapshotPayloadError::UnexpectedFrameKind {
                    namespace: SnapshotNamespace::StateNodes,
                    kind: SnapshotFrameKind::DirectValue,
                }
            ))
        ));
        assert!(!store.verify_snapshot_artifact_commitments(genesis).unwrap());
    }
    remove_test_directory(path);
}

fn limits(segments: &[SnapshotSegment]) -> SnapshotRestoreLimits {
    SnapshotRestoreLimits::new(
        segments.len(),
        segments
            .iter()
            .map(|segment| u64::try_from(segment.bytes().len()).unwrap())
            .sum(),
    )
    .unwrap()
}

#[test]
fn sealed_artifact_stages_once_with_its_durable_anchor() {
    let path = test_directory("snapshot-restore-stage");
    {
        let (store, genesis, checkpoint, manifest, segments) = prepared_artifact_store(&path);
        let restore_limits = limits(&segments);
        let mut staging = SnapshotRestoreStaging::new();

        store
            .stage_snapshot_artifact_for_restore(genesis, &mut staging, restore_limits)
            .unwrap();

        let first = {
            let artifact = staging.artifact().unwrap();
            assert_eq!(artifact.checkpoint(), checkpoint);
            assert_eq!(artifact.manifest(), &manifest);
            assert_eq!(artifact.segments(), segments.as_slice());
            assert_eq!(
                artifact.encoded_bytes(),
                restore_limits.maximum_encoded_bytes()
            );
            artifact.clone()
        };
        assert!(matches!(
            store.stage_snapshot_artifact_for_restore(genesis, &mut staging, restore_limits),
            Err(SnapshotRestoreError::StagingNotEmpty)
        ));
        assert_eq!(staging.artifact(), Some(&first));
    }
    remove_test_directory(path);
}

#[test]
fn commitment_seals_are_not_treated_as_semantic_seals() {
    let path = test_directory("snapshot-semantic-seal-separation");
    {
        let (store, genesis, _checkpoint, _manifest, _segments) = prepared_artifact_store(&path);
        assert!(!store.verify_snapshot_artifact_semantics(genesis).unwrap());
    }
    remove_test_directory(path);
}

#[test]
fn incomplete_or_tampered_artifacts_leave_new_staging_empty() {
    let path = test_directory("snapshot-restore-incomplete");
    {
        let (store, genesis, checkpoint, manifest, segments) = prepared_artifact_store(&path);
        let descriptor = *manifest.segments().last().unwrap();
        store
            .db
            .delete_cf(
                &store.cf(schema::CF_RETENTION).unwrap(),
                super::snapshot_artifacts::snapshot_segment_key(checkpoint, descriptor),
            )
            .unwrap();

        let mut staging = SnapshotRestoreStaging::new();
        assert!(matches!(
            store.stage_snapshot_artifact_for_restore(genesis, &mut staging, limits(&segments)),
            Err(SnapshotRestoreError::Artifact(
                SnapshotArtifactStoreError::SegmentMissing
            ))
        ));
        assert!(staging.is_empty());
    }
    remove_test_directory(path);

    let path = test_directory("snapshot-restore-tampered");
    {
        let (store, genesis, checkpoint, manifest, segments) = prepared_artifact_store(&path);
        let descriptor = manifest.segments()[0];
        store
            .db
            .put_cf(
                &store.cf(schema::CF_RETENTION).unwrap(),
                super::snapshot_artifacts::snapshot_segment_key(checkpoint, descriptor),
                b"tampered",
            )
            .unwrap();

        let mut staging = SnapshotRestoreStaging::new();
        assert!(matches!(
            store.stage_snapshot_artifact_for_restore(genesis, &mut staging, limits(&segments)),
            Err(SnapshotRestoreError::Artifact(
                SnapshotArtifactStoreError::SegmentInvalid
            ))
        ));
        assert!(staging.is_empty());
    }
    remove_test_directory(path);
}

#[test]
fn malformed_seals_and_changed_anchor_records_fail_closed() {
    let path = test_directory("snapshot-restore-seal");
    {
        let (store, genesis, checkpoint, _manifest, segments) = prepared_artifact_store(&path);
        let seal_key = super::snapshot_artifacts::snapshot_seal_key(checkpoint);
        let retention = store.cf(schema::CF_RETENTION).unwrap();
        let mut seal = store.db.get_cf(&retention, &seal_key).unwrap().unwrap();
        seal[0] ^= 1;
        store.db.put_cf(&retention, seal_key, seal).unwrap();

        let mut staging = SnapshotRestoreStaging::new();
        assert!(matches!(
            store.stage_snapshot_artifact_for_restore(genesis, &mut staging, limits(&segments)),
            Err(SnapshotRestoreError::Artifact(
                SnapshotArtifactStoreError::SealMismatch
            ))
        ));
        assert!(staging.is_empty());
    }
    remove_test_directory(path);

    let path = test_directory("snapshot-restore-manifest");
    {
        let (store, genesis, _checkpoint, _manifest, segments) = prepared_artifact_store(&path);
        store
            .db
            .put_cf(
                &store.cf(schema::CF_RETENTION).unwrap(),
                super::retention::SNAPSHOT_MANIFEST_KEY,
                b"not-a-manifest",
            )
            .unwrap();

        let mut staging = SnapshotRestoreStaging::new();
        assert!(matches!(
            store.stage_snapshot_artifact_for_restore(genesis, &mut staging, limits(&segments)),
            Err(SnapshotRestoreError::Artifact(
                SnapshotArtifactStoreError::Retention(crate::RetentionStoreError::Manifest(_))
            ))
        ));
        assert!(staging.is_empty());
    }
    remove_test_directory(path);

    let path = test_directory("snapshot-restore-anchor");
    {
        let (store, genesis, _checkpoint, _manifest, segments) = prepared_artifact_store(&path);
        store
            .db
            .put_cf(
                &store.cf(schema::CF_CUT_HEIGHT).unwrap(),
                100_u64.to_be_bytes(),
                hash(71).as_bytes(),
            )
            .unwrap();

        let mut staging = SnapshotRestoreStaging::new();
        assert!(matches!(
            store.stage_snapshot_artifact_for_restore(genesis, &mut staging, limits(&segments)),
            Err(SnapshotRestoreError::Artifact(
                SnapshotArtifactStoreError::Retention(
                    crate::RetentionStoreError::CurrentHeadHeightMismatch
                )
            ))
        ));
        assert!(staging.is_empty());
    }
    remove_test_directory(path);

    let path = test_directory("snapshot-restore-anchor-state");
    {
        let (store, genesis, checkpoint, _manifest, segments) = prepared_artifact_store(&path);
        store
            .db
            .put_cf(
                &store.cf(schema::CF_CUT_STATE).unwrap(),
                checkpoint.snapshot().cut_id().as_bytes(),
                b"wrong-state",
            )
            .unwrap();

        let mut staging = SnapshotRestoreStaging::new();
        assert!(matches!(
            store.stage_snapshot_artifact_for_restore(genesis, &mut staging, limits(&segments)),
            Err(SnapshotRestoreError::Artifact(
                SnapshotArtifactStoreError::Retention(
                    crate::RetentionStoreError::CurrentHeadStateMalformed
                )
            ))
        ));
        assert!(staging.is_empty());
    }
    remove_test_directory(path);
}

#[test]
fn restore_limits_fail_before_any_segment_is_staged() {
    let path = test_directory("snapshot-restore-limits");
    {
        let (store, genesis, _checkpoint, _manifest, segments) = prepared_artifact_store(&path);
        let total = limits(&segments).maximum_encoded_bytes();
        let mut staging = SnapshotRestoreStaging::new();
        let too_few = SnapshotRestoreLimits::new(segments.len() - 1, total).unwrap();
        assert!(matches!(
            store.stage_snapshot_artifact_for_restore(genesis, &mut staging, too_few),
            Err(SnapshotRestoreError::SegmentLimit { .. })
        ));
        assert!(staging.is_empty());

        let too_small = SnapshotRestoreLimits::new(segments.len(), total - 1).unwrap();
        assert!(matches!(
            store.stage_snapshot_artifact_for_restore(genesis, &mut staging, too_small),
            Err(SnapshotRestoreError::ByteLimit { .. })
        ));
        assert!(staging.is_empty());
    }
    remove_test_directory(path);
}

#[test]
fn sealed_artifacts_are_verified_again_after_restart() {
    let path = test_directory("snapshot-restore-restart");
    let (genesis, restore_limits, checkpoint, manifest, segments) = {
        let (_store, genesis, checkpoint, manifest, segments) = prepared_artifact_store(&path);
        (genesis, limits(&segments), checkpoint, manifest, segments)
    };

    {
        let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
        let mut staging = SnapshotRestoreStaging::new();
        store
            .stage_snapshot_artifact_for_restore(genesis, &mut staging, restore_limits)
            .unwrap();
        let artifact = staging.artifact().unwrap();
        assert_eq!(artifact.checkpoint(), checkpoint);
        assert_eq!(artifact.manifest(), &manifest);
        assert_eq!(artifact.segments(), segments.as_slice());
    }
    remove_test_directory(path);
}
