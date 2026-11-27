use super::{
    FinalizedStateLocator, PendingSnapshotArtifactLimits, SnapshotArtifactStoreError, TraiDagStore,
    epoch_snapshot_tests::prepared_store, schema,
};
use crate::{
    EpochSnapshotAnchor, EpochSnapshotAnchorOrigin,
    rocks::test_support::{remove_test_directory, test_directory},
};
use tenrai_traidag::{
    GenesisDescriptor, SegmentDescriptor, SnapshotNamespace, SnapshotSegment, StateCommitment,
    StateSnapshotManifest,
};

fn limits() -> PendingSnapshotArtifactLimits {
    PendingSnapshotArtifactLimits::new(2, 1024 * 1024, 2 * 1024 * 1024).unwrap()
}

fn historical_locator(anchor: EpochSnapshotAnchor) -> FinalizedStateLocator {
    let EpochSnapshotAnchorOrigin::Finalized(source) = anchor.origin() else {
        unreachable!("fixture uses a finalized source")
    };
    FinalizedStateLocator::new(source.height(), source.cut_id(), source.state_root())
}

fn artifact(
    genesis: GenesisDescriptor,
    locator: FinalizedStateLocator,
    state: StateCommitment,
) -> (StateSnapshotManifest, Vec<SnapshotSegment>) {
    artifact_with_marker(genesis, locator, state, 0xa5)
}

fn artifact_with_marker(
    genesis: GenesisDescriptor,
    locator: FinalizedStateLocator,
    state: StateCommitment,
    marker: u8,
) -> (StateSnapshotManifest, Vec<SnapshotSegment>) {
    let segments: Vec<_> = SnapshotNamespace::ALL
        .into_iter()
        .map(|namespace| SnapshotSegment::new(namespace, 0, vec![namespace.as_byte(), marker]))
        .collect::<Result<_, _>>()
        .unwrap();
    let descriptors: Vec<SegmentDescriptor> = segments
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
    (
        StateSnapshotManifest::new(genesis, locator.cut_id(), state, descriptors).unwrap(),
        segments,
    )
}

#[test]
fn pending_artifact_reservations_bound_local_storage() {
    let path = test_directory("pending-snapshot-quota");
    {
        let (store, genesis, profile, anchor) = prepared_store(&path);
        let locator = historical_locator(anchor);
        let state = store
            .finalized_state_at(genesis, profile.into(), locator)
            .unwrap()
            .state();
        let (first, _) = artifact(genesis, locator, state);
        let (second, _) = artifact_with_marker(genesis, locator, state, 0xa6);
        let bytes = 2 * SnapshotNamespace::ALL.len() as u64;

        let too_small = PendingSnapshotArtifactLimits::new(1, bytes - 1, bytes).unwrap();
        assert!(matches!(
            store.begin_pending_snapshot_artifact(
                genesis,
                profile.into(),
                locator,
                first.clone(),
                too_small,
            ),
            Err(SnapshotArtifactStoreError::PendingArtifactByteLimit)
        ));

        let only_one = PendingSnapshotArtifactLimits::new(1, bytes, 2 * bytes).unwrap();
        let first_id = store
            .begin_pending_snapshot_artifact(
                genesis,
                profile.into(),
                locator,
                first.clone(),
                only_one,
            )
            .unwrap();
        assert!(matches!(
            store.begin_pending_snapshot_artifact(
                genesis,
                profile.into(),
                locator,
                second.clone(),
                only_one,
            ),
            Err(SnapshotArtifactStoreError::PendingArtifactLimit)
        ));
        store
            .discard_pending_snapshot_artifact(genesis, first_id)
            .unwrap();

        let total_tight = PendingSnapshotArtifactLimits::new(2, bytes, bytes).unwrap();
        let first_id = store
            .begin_pending_snapshot_artifact(genesis, profile.into(), locator, first, total_tight)
            .unwrap();
        assert!(matches!(
            store.begin_pending_snapshot_artifact(
                genesis,
                profile.into(),
                locator,
                second.clone(),
                total_tight,
            ),
            Err(SnapshotArtifactStoreError::PendingTotalByteLimit)
        ));
        store
            .discard_pending_snapshot_artifact(genesis, first_id)
            .unwrap();
        let second_id = store
            .begin_pending_snapshot_artifact(genesis, profile.into(), locator, second, total_tight)
            .unwrap();
        store
            .discard_pending_snapshot_artifact(genesis, second_id)
            .unwrap();
    }
    remove_test_directory(path);
}

#[test]
fn detached_artifact_uses_a_historical_anchor_without_retention_metadata() {
    let path = test_directory("pending-snapshot-historical");
    let (genesis, profile, id, descriptor) = {
        let (store, genesis, profile, anchor) = prepared_store(&path);
        let locator = historical_locator(anchor);
        let state = store
            .finalized_state_at(genesis, profile.into(), locator)
            .unwrap()
            .state();
        let (manifest, segments) = artifact(genesis, locator, state);

        assert!(store.load_retention_metadata(genesis).unwrap().is_none());
        let id = store
            .begin_pending_snapshot_artifact(
                genesis,
                profile.into(),
                locator,
                manifest.clone(),
                limits(),
            )
            .unwrap();
        assert_eq!(
            id,
            store
                .begin_pending_snapshot_artifact(
                    genesis,
                    profile.into(),
                    locator,
                    manifest.clone(),
                    limits()
                )
                .unwrap()
        );
        assert!(store.load_retention_metadata(genesis).unwrap().is_none());

        for segment in &segments {
            store
                .append_pending_snapshot_segment(genesis, id, segment)
                .unwrap();
        }
        store
            .append_pending_snapshot_segment(genesis, id, &segments[0])
            .unwrap();
        store
            .seal_pending_snapshot_artifact(genesis, profile.into(), id)
            .unwrap();
        store
            .seal_pending_snapshot_artifact(genesis, profile.into(), id)
            .unwrap();

        assert!(
            store
                .verify_pending_snapshot_artifact(genesis, profile.into(), id)
                .unwrap()
        );
        let sealed = store
            .load_sealed_pending_snapshot_artifact(genesis, profile.into(), id)
            .unwrap();
        assert_eq!(sealed.id(), id);
        assert_eq!(sealed.locator(), locator);
        assert_eq!(sealed.manifest(), &manifest);
        assert_eq!(sealed.segments(), manifest.segments());
        assert_eq!(
            store
                .read_sealed_pending_snapshot_segment(
                    genesis,
                    profile.into(),
                    &sealed,
                    manifest.segments()[0],
                )
                .unwrap(),
            segments[0]
        );
        assert!(matches!(
            store.append_pending_snapshot_segment(genesis, id, &segments[0]),
            Err(SnapshotArtifactStoreError::PendingArtifactSealed)
        ));
        (genesis, profile, id, manifest.segments()[0])
    };
    {
        let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
        let sealed = store
            .load_sealed_pending_snapshot_artifact(genesis, profile.into(), id)
            .unwrap();
        assert_eq!(sealed.id(), id);
        assert_eq!(
            store
                .read_sealed_pending_snapshot_segment(genesis, profile.into(), &sealed, descriptor)
                .unwrap()
                .commitment(),
            descriptor.segment_root()
        );
    }
    remove_test_directory(path);
}

#[test]
fn incomplete_or_conflicting_pending_artifacts_fail_closed() {
    let path = test_directory("pending-snapshot-incomplete");
    {
        let (store, genesis, profile, anchor) = prepared_store(&path);
        let locator = historical_locator(anchor);
        let state = store
            .finalized_state_at(genesis, profile.into(), locator)
            .unwrap()
            .state();
        let (manifest, segments) = artifact(genesis, locator, state);
        let id = store
            .begin_pending_snapshot_artifact(
                genesis,
                profile.into(),
                locator,
                manifest.clone(),
                limits(),
            )
            .unwrap();

        store
            .append_pending_snapshot_segment(genesis, id, &segments[0])
            .unwrap();
        assert!(matches!(
            store.seal_pending_snapshot_artifact(genesis, profile.into(), id),
            Err(SnapshotArtifactStoreError::SegmentMissing)
        ));
        assert!(
            !store
                .verify_pending_snapshot_artifact(genesis, profile.into(), id)
                .unwrap()
        );

        let undeclared = SnapshotSegment::new(SnapshotNamespace::Utxo, 1, vec![1]).unwrap();
        assert!(matches!(
            store.append_pending_snapshot_segment(genesis, id, &undeclared),
            Err(SnapshotArtifactStoreError::SegmentUndeclared)
        ));
        store
            .discard_pending_snapshot_artifact(genesis, id)
            .unwrap();
        assert!(matches!(
            store.append_pending_snapshot_segment(genesis, id, &segments[0]),
            Err(SnapshotArtifactStoreError::PendingArtifactMissing)
        ));
    }
    remove_test_directory(path);

    let path = test_directory("pending-snapshot-conflict");
    {
        let (store, genesis, profile, anchor) = prepared_store(&path);
        let locator = historical_locator(anchor);
        let state = store
            .finalized_state_at(genesis, profile.into(), locator)
            .unwrap()
            .state();
        let (manifest, segments) = artifact(genesis, locator, state);
        let id = store
            .begin_pending_snapshot_artifact(genesis, profile.into(), locator, manifest, limits())
            .unwrap();
        let descriptor = SegmentDescriptor::new(
            segments[0].namespace(),
            segments[0].index(),
            segments[0].namespace().state_root(state),
            segments[0].commitment(),
            u32::try_from(segments[0].bytes().len()).unwrap(),
        )
        .unwrap();

        let retained = store.cf(schema::CF_RETENTION).unwrap();
        store
            .db
            .put_cf(
                &retained,
                super::pending_snapshot_artifacts::pending_snapshot_segment_key(id, descriptor),
                b"conflict",
            )
            .unwrap();
        assert!(matches!(
            store.append_pending_snapshot_segment(genesis, id, &segments[0]),
            Err(SnapshotArtifactStoreError::PendingSegmentConflict)
        ));
    }
    remove_test_directory(path);
}

#[test]
fn pending_artifact_rechecks_its_anchor_and_seal() {
    let path = test_directory("pending-snapshot-tamper");
    {
        let (store, genesis, profile, anchor) = prepared_store(&path);
        let locator = historical_locator(anchor);
        let state = store
            .finalized_state_at(genesis, profile.into(), locator)
            .unwrap()
            .state();
        let (manifest, segments) = artifact(genesis, locator, state);
        let wrong = FinalizedStateLocator::new(
            locator.height(),
            locator.cut_id(),
            tenrai_primitives::Hash384([0x42; 48]),
        );
        assert!(matches!(
            store.begin_pending_snapshot_artifact(
                genesis,
                profile.into(),
                wrong,
                manifest.clone(),
                limits()
            ),
            Err(SnapshotArtifactStoreError::PendingAnchorMismatch)
        ));

        let id = store
            .begin_pending_snapshot_artifact(genesis, profile.into(), locator, manifest, limits())
            .unwrap();
        for segment in &segments {
            store
                .append_pending_snapshot_segment(genesis, id, segment)
                .unwrap();
        }
        store
            .seal_pending_snapshot_artifact(genesis, profile.into(), id)
            .unwrap();

        let retained = store.cf(schema::CF_RETENTION).unwrap();
        let key = super::pending_snapshot_artifacts::pending_snapshot_seal_key(id);
        let mut seal = store.db.get_cf(&retained, &key).unwrap().unwrap();
        seal[0] ^= 1;
        store.db.put_cf(&retained, key, seal).unwrap();
        assert!(
            !store
                .verify_pending_snapshot_artifact(genesis, profile.into(), id)
                .unwrap()
        );
        assert!(matches!(
            store.load_sealed_pending_snapshot_artifact(genesis, profile.into(), id),
            Err(SnapshotArtifactStoreError::PendingSealMismatch)
        ));
    }
    remove_test_directory(path);
}
