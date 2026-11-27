use super::{
    BodyPruningStoreError, FinalizedStateLocator, PendingSnapshotArtifactLimits,
    RetentionSnapshotActivationError, SnapshotActivationError, SnapshotArtifactStoreError,
    SnapshotExportLimits, SnapshotRestoreError, SnapshotRestoreLimits, SnapshotRestoreStaging,
    TraiDagStore,
};
use crate::{
    GenesisStateNodes, RetentionFloors,
    rocks::test_support::{remove_test_directory, test_directory, validator_endpoint},
};
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_primitives::{Hash384, SpendLock};
use tenrai_traidag::{
    GenesisAllocation, GenesisAllocationManifest, GenesisValidator, SnapshotNamespace,
    SnapshotSegment, SnapshotSemanticLimits, SnapshotStateNodeLimits, StateSnapshotManifest,
    build_genesis_state, decode_snapshot_frames, encode_snapshot_frames,
};

fn semantic_limits() -> SnapshotSemanticLimits {
    SnapshotSemanticLimits::new(
        SnapshotStateNodeLimits::new(100_000, 64 * 1024 * 1024).unwrap(),
        64 * 1024 * 1024,
        100_000,
        100_000,
    )
    .unwrap()
}

fn limits() -> SnapshotExportLimits {
    SnapshotExportLimits::new(1, 64 * 1024 * 1024, 64 * 1024 * 1024, semantic_limits()).unwrap()
}

fn rolling_limits() -> SnapshotExportLimits {
    SnapshotExportLimits::new(2, 64 * 1024 * 1024, 128 * 1024 * 1024, semantic_limits()).unwrap()
}

fn lock(marker: u8) -> SpendLock {
    SpendLock::key_mldsa65([marker; 40]).unwrap()
}

fn exportable_store(
    path: &std::path::PathBuf,
) -> (
    TraiDagStore,
    tenrai_traidag::GenesisDescriptor,
    tenrai_traidag::ConsensusProfile,
) {
    let profile = super::epoch_snapshot_tests::profile();
    let bond = profile.stake_admission_policy().minimum_self_bond_atoms();
    let total = profile.emission().developer_allocation_atoms();
    let allocations = GenesisAllocationManifest::new(
        profile.emission(),
        vec![
            GenesisAllocation::new(lock(10), bond).unwrap(),
            GenesisAllocation::new(lock(11), total - bond).unwrap(),
        ],
    )
    .unwrap();
    let validator = GenesisValidator {
        validator_id: Hash384([12; 48]),
        owner_lock: lock(10),
        reward_lock: lock(13),
        consensus_public_key: MlDsa65KeygenSeed::from_bytes([14; 32])
            .public_key()
            .to_bytes(),
        endpoint: validator_endpoint(14),
        self_bond_allocation: 0,
        commission_bps: 100,
    };
    let state = build_genesis_state(profile, &allocations, &[validator]).unwrap();
    let genesis = state.descriptor();
    let nodes = GenesisStateNodes::new(state.nodes().iter().cloned()).unwrap();
    let store = TraiDagStore::open_with_genesis_state(path, profile.into(), state.bundle(), &nodes)
        .unwrap();
    (store, genesis, profile)
}

#[test]
fn fresh_genesis_accepts_a_nonblocking_head_read_without_a_qc() {
    let path = test_directory("fresh-genesis-nonblocking-head");
    {
        let (store, genesis, profile) = exportable_store(&path);
        assert_eq!(
            store.try_finalized_head(genesis, profile.into()).unwrap(),
            genesis.finalized_head()
        );
        assert_eq!(store.history_serving_anchor_floor(genesis).unwrap(), 0);

        let head = genesis.finalized_head();
        let locator = FinalizedStateLocator::new(0, head.cut_id(), head.state_root());
        let artifact = store
            .export_finalized_snapshot(genesis, profile.into(), locator, limits())
            .unwrap();
        let activation = store
            .activate_retention_snapshot(
                genesis,
                profile.into(),
                &artifact,
                RetentionFloors::new(0, 0, 0, 0),
            )
            .unwrap();
        assert_eq!(activation.checkpoint().finalized_height(), 0);
        assert!(store.load_retention_metadata(genesis).unwrap().is_some());
    }
    remove_test_directory(path);
}

#[test]
fn finalized_snapshot_export_is_semantically_sealed_but_stays_detached() {
    let path = test_directory("detached-finalized-snapshot-export");
    let (genesis, profile, artifact_id, locator, commitment) = {
        let (store, genesis, profile) = exportable_store(&path);
        let head = genesis.finalized_head();
        let locator = FinalizedStateLocator::new(0, head.cut_id(), head.state_root());

        assert!(store.load_retention_metadata(genesis).unwrap().is_none());
        let artifact = store
            .export_finalized_snapshot(genesis, profile.into(), locator, limits())
            .unwrap();
        let artifact_id =
            super::pending_snapshot_artifacts::PendingSnapshotArtifactId::from_manifest(
                artifact.manifest(),
            );

        assert_eq!(artifact.locator(), locator);
        assert_eq!(artifact.commitment(), artifact.manifest().commitment());
        let sealed = store
            .load_semantically_sealed_pending_snapshot_artifact(
                genesis,
                profile.into(),
                artifact_id,
            )
            .unwrap();
        assert_eq!(sealed.locator(), locator);
        assert_eq!(sealed.manifest(), artifact.manifest());

        assert!(store.load_retention_metadata(genesis).unwrap().is_none());
        let mut staging = SnapshotRestoreStaging::new();
        assert!(matches!(
            store.stage_snapshot_artifact_for_restore(
                genesis,
                &mut staging,
                SnapshotRestoreLimits::new(1, 1).unwrap(),
            ),
            Err(SnapshotRestoreError::Artifact(
                SnapshotArtifactStoreError::RetentionMetadataMissing
            ))
        ));
        assert!(staging.is_empty());
        assert!(matches!(
            store.load_body_pruning_cursor(genesis),
            Err(BodyPruningStoreError::RetentionMetadataMissing)
        ));
        (
            genesis,
            profile,
            artifact_id,
            locator,
            artifact.commitment(),
        )
    };

    {
        let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
        let artifact = store
            .load_semantically_sealed_pending_snapshot_artifact(
                genesis,
                profile.into(),
                artifact_id,
            )
            .unwrap();
        assert_eq!(artifact.locator(), locator);
        assert_eq!(artifact.manifest().commitment(), commitment);
        assert!(store.load_retention_metadata(genesis).unwrap().is_none());
    }
    remove_test_directory(path);
}

#[test]
fn a_sealed_snapshot_activation_survives_restart() {
    let path = test_directory("active-finalized-snapshot");
    let (genesis, profile, expected) = {
        let (store, genesis, profile) = exportable_store(&path);
        let head = genesis.finalized_head();
        let locator = FinalizedStateLocator::new(0, head.cut_id(), head.state_root());
        let artifact = store
            .export_finalized_snapshot(genesis, profile.into(), locator, limits())
            .unwrap();

        let active = store
            .activate_finalized_snapshot(genesis, profile.into(), &artifact)
            .unwrap();
        assert_eq!(active.generation(), 1);
        assert_eq!(active.artifact_commitment(), artifact.commitment());
        assert_eq!(active.locator(), locator);
        assert_eq!(active.activation_head().encode(), head.encode());
        assert_eq!(
            store
                .active_snapshot_reference(genesis, profile.into())
                .unwrap(),
            Some(active)
        );
        assert_eq!(
            store
                .activate_finalized_snapshot(genesis, profile.into(), &artifact)
                .unwrap(),
            active
        );
        (genesis, profile, active)
    };

    {
        let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
        assert_eq!(
            store
                .active_snapshot_reference(genesis, profile.into())
                .unwrap(),
            Some(expected)
        );
    }
    remove_test_directory(path);
}

#[test]
fn an_active_snapshot_is_not_recycled_for_a_new_export() {
    let path = test_directory("active-snapshot-retention");
    let (store, genesis, profile) = exportable_store(&path);
    let head = genesis.finalized_head();
    let locator = FinalizedStateLocator::new(0, head.cut_id(), head.state_root());
    let first = store
        .export_finalized_snapshot(genesis, profile.into(), locator, limits())
        .unwrap();
    let first_id = super::pending_snapshot_artifacts::PendingSnapshotArtifactId::from_manifest(
        first.manifest(),
    );
    let active = store
        .activate_finalized_snapshot(genesis, profile.into(), &first)
        .unwrap();
    let sealed = store
        .load_semantically_sealed_pending_snapshot_artifact(genesis, profile.into(), first_id)
        .unwrap();
    let original = sealed
        .manifest()
        .segments()
        .iter()
        .map(|descriptor| {
            store.read_sealed_pending_snapshot_segment(
                genesis,
                profile.into(),
                &sealed,
                *descriptor,
            )
        })
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let (replacement, _) =
        resegmented_manifest(genesis, locator, sealed.manifest().state(), original);
    let one_artifact =
        PendingSnapshotArtifactLimits::new(1, 64 * 1024 * 1024, 64 * 1024 * 1024).unwrap();

    assert!(matches!(
        store.begin_pending_snapshot_artifact(
            genesis,
            profile.into(),
            locator,
            replacement,
            one_artifact,
        ),
        Err(SnapshotArtifactStoreError::PendingArtifactLimit)
    ));
    assert_eq!(
        store
            .active_snapshot_reference(genesis, profile.into())
            .unwrap(),
        Some(active)
    );
    assert!(
        store
            .load_semantically_sealed_pending_snapshot_artifact(genesis, profile.into(), first_id)
            .is_ok()
    );

    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_retention_activation_never_leaves_an_unpaired_active_snapshot() {
    let path = test_directory("retention-activation-atomic");
    let (store, genesis, profile) = exportable_store(&path);
    let head = genesis.finalized_head();
    let locator = FinalizedStateLocator::new(0, head.cut_id(), head.state_root());
    let artifact = store
        .export_finalized_snapshot(genesis, profile.into(), locator, limits())
        .unwrap();

    assert!(matches!(
        store.activate_retention_snapshot(
            genesis,
            profile.into(),
            &artifact,
            RetentionFloors::new(0, 0, 1, 0),
        ),
        Err(RetentionSnapshotActivationError::Checkpoint(_))
    ));
    assert!(
        store
            .active_snapshot_reference(genesis, profile.into())
            .unwrap()
            .is_none()
    );
    let retention = store.cf(super::schema::CF_RETENTION).unwrap();
    assert!(
        store
            .db
            .get_cf(&retention, super::retention::CHECKPOINT_KEY)
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .db
            .get_cf(&retention, super::retention::SNAPSHOT_MANIFEST_KEY)
            .unwrap()
            .is_none()
    );

    drop(retention);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn an_active_snapshot_leaves_room_for_a_sealed_candidate() {
    let path = test_directory("retention-snapshot-candidate");
    let (store, genesis, profile) = exportable_store(&path);
    let head = genesis.finalized_head();
    let locator = FinalizedStateLocator::new(0, head.cut_id(), head.state_root());
    let first = store
        .export_finalized_snapshot(genesis, profile.into(), locator, rolling_limits())
        .unwrap();
    let first_id = super::pending_snapshot_artifacts::PendingSnapshotArtifactId::from_manifest(
        first.manifest(),
    );
    let active = store
        .activate_finalized_snapshot(genesis, profile.into(), &first)
        .unwrap();
    let sealed = store
        .load_semantically_sealed_pending_snapshot_artifact(genesis, profile.into(), first_id)
        .unwrap();
    let original = sealed
        .manifest()
        .segments()
        .iter()
        .map(|descriptor| {
            store.read_sealed_pending_snapshot_segment(
                genesis,
                profile.into(),
                &sealed,
                *descriptor,
            )
        })
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let (candidate_manifest, candidate_segments) =
        resegmented_manifest(genesis, locator, sealed.manifest().state(), original);
    let candidate_id = store
        .begin_pending_snapshot_artifact(
            genesis,
            profile.into(),
            locator,
            candidate_manifest.clone(),
            PendingSnapshotArtifactLimits::new(2, 64 * 1024 * 1024, 128 * 1024 * 1024).unwrap(),
        )
        .unwrap();
    for segment in &candidate_segments {
        store
            .append_pending_snapshot_segment(genesis, candidate_id, segment)
            .unwrap();
    }
    store
        .seal_pending_snapshot_artifact(genesis, profile.into(), candidate_id)
        .unwrap();
    store
        .seal_pending_snapshot_artifact_semantics(
            genesis,
            profile.into(),
            candidate_id,
            semantic_limits(),
        )
        .unwrap();

    assert_eq!(
        store
            .active_snapshot_reference(genesis, profile.into())
            .unwrap(),
        Some(active)
    );
    assert!(
        store
            .load_semantically_sealed_pending_snapshot_artifact(genesis, profile.into(), first_id)
            .is_ok()
    );
    assert_eq!(
        store
            .load_semantically_sealed_pending_snapshot_artifact(
                genesis,
                profile.into(),
                candidate_id
            )
            .unwrap()
            .manifest(),
        &candidate_manifest
    );

    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_damaged_active_snapshot_fails_closed() {
    let path = test_directory("damaged-active-snapshot");
    let (store, genesis, profile) = exportable_store(&path);
    let head = genesis.finalized_head();
    let locator = FinalizedStateLocator::new(0, head.cut_id(), head.state_root());
    let artifact = store
        .export_finalized_snapshot(genesis, profile.into(), locator, limits())
        .unwrap();
    let id = super::pending_snapshot_artifacts::PendingSnapshotArtifactId::from_manifest(
        artifact.manifest(),
    );
    store
        .activate_finalized_snapshot(genesis, profile.into(), &artifact)
        .unwrap();
    let descriptor = artifact.manifest().segments()[0];
    store
        .db
        .delete_cf(
            &store.cf(super::schema::CF_RETENTION).unwrap(),
            super::pending_snapshot_artifacts::pending_snapshot_segment_key(id, descriptor),
        )
        .unwrap();

    assert!(matches!(
        store.active_snapshot_reference(genesis, profile.into()),
        Err(SnapshotActivationError::Artifact(
            SnapshotArtifactStoreError::SegmentMissing
        ))
    ));

    drop(store);
    remove_test_directory(path);
}

#[test]
fn export_resumes_a_complete_artifact_missing_its_structural_seal() {
    let path = test_directory("detached-snapshot-export-resume");
    let (store, genesis, profile) = exportable_store(&path);
    let head = genesis.finalized_head();
    let locator = FinalizedStateLocator::new(0, head.cut_id(), head.state_root());
    let first = store
        .export_finalized_snapshot(genesis, profile.into(), locator, limits())
        .unwrap();
    let id = super::pending_snapshot_artifacts::PendingSnapshotArtifactId::from_manifest(
        first.manifest(),
    );

    store
        .db
        .delete_cf(
            &store.cf(super::schema::CF_RETENTION).unwrap(),
            super::pending_snapshot_artifacts::pending_snapshot_seal_key(id),
        )
        .unwrap();
    assert!(matches!(
        store.load_semantically_sealed_pending_snapshot_artifact(genesis, profile.into(), id),
        Err(SnapshotArtifactStoreError::PendingSealMissing)
    ));

    let resumed = store
        .export_finalized_snapshot(genesis, profile.into(), locator, limits())
        .unwrap();
    assert_eq!(resumed.commitment(), first.commitment());
    assert_eq!(
        store
            .load_semantically_sealed_pending_snapshot_artifact(genesis, profile.into(), id)
            .unwrap()
            .manifest(),
        first.manifest()
    );

    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_semantically_sealed_export_reclaims_an_equivalent_older_artifact() {
    let path = test_directory("detached-snapshot-rotation");
    let (store, genesis, profile) = exportable_store(&path);
    let head = genesis.finalized_head();
    let locator = FinalizedStateLocator::new(0, head.cut_id(), head.state_root());
    let first = store
        .export_finalized_snapshot(genesis, profile.into(), locator, limits())
        .unwrap();
    let first_id = super::pending_snapshot_artifacts::PendingSnapshotArtifactId::from_manifest(
        first.manifest(),
    );
    let sealed = store
        .load_semantically_sealed_pending_snapshot_artifact(genesis, profile.into(), first_id)
        .unwrap();
    let original = sealed
        .manifest()
        .segments()
        .iter()
        .map(|descriptor| {
            store.read_sealed_pending_snapshot_segment(
                genesis,
                profile.into(),
                &sealed,
                *descriptor,
            )
        })
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let (manifest, segments) =
        resegmented_manifest(genesis, locator, sealed.manifest().state(), original);
    assert_ne!(manifest.commitment(), first.commitment());

    let pending =
        PendingSnapshotArtifactLimits::new(1, 64 * 1024 * 1024, 64 * 1024 * 1024).unwrap();
    let second_id = store
        .begin_pending_snapshot_artifact(
            genesis,
            profile.into(),
            locator,
            manifest.clone(),
            pending,
        )
        .unwrap();
    for segment in &segments {
        store
            .append_pending_snapshot_segment(genesis, second_id, segment)
            .unwrap();
    }
    store
        .seal_pending_snapshot_artifact(genesis, profile.into(), second_id)
        .unwrap();
    store
        .seal_pending_snapshot_artifact_semantics(
            genesis,
            profile.into(),
            second_id,
            semantic_limits(),
        )
        .unwrap();

    assert!(matches!(
        store.load_semantically_sealed_pending_snapshot_artifact(genesis, profile.into(), first_id),
        Err(SnapshotArtifactStoreError::PendingArtifactMissing)
    ));
    assert_eq!(
        store
            .load_semantically_sealed_pending_snapshot_artifact(genesis, profile.into(), second_id)
            .unwrap()
            .manifest(),
        &manifest
    );

    drop(store);
    remove_test_directory(path);
}

fn resegmented_manifest(
    genesis: tenrai_traidag::GenesisDescriptor,
    locator: FinalizedStateLocator,
    state: tenrai_traidag::StateCommitment,
    segments: Vec<SnapshotSegment>,
) -> (StateSnapshotManifest, Vec<SnapshotSegment>) {
    let mut retained = Vec::new();
    let mut nodes = Vec::new();
    for segment in segments {
        if segment.namespace() == SnapshotNamespace::StateNodes {
            nodes.extend(decode_snapshot_frames(segment.bytes()).unwrap());
        } else {
            retained.push(segment);
        }
    }
    assert!(nodes.len() > 1);
    let midpoint = nodes.len() / 2;
    retained.push(
        SnapshotSegment::new(
            SnapshotNamespace::StateNodes,
            0,
            encode_snapshot_frames(&nodes[..midpoint]).unwrap(),
        )
        .unwrap(),
    );
    retained.push(
        SnapshotSegment::new(
            SnapshotNamespace::StateNodes,
            1,
            encode_snapshot_frames(&nodes[midpoint..]).unwrap(),
        )
        .unwrap(),
    );
    retained.sort_unstable_by_key(|segment| (segment.namespace(), segment.index()));
    let descriptors = retained
        .iter()
        .map(|segment| {
            tenrai_traidag::SegmentDescriptor::new(
                segment.namespace(),
                segment.index(),
                segment.namespace().state_root(state),
                segment.commitment(),
                u32::try_from(segment.bytes().len()).unwrap(),
            )
        })
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let manifest =
        StateSnapshotManifest::new(genesis, locator.cut_id(), state, descriptors).unwrap();
    (manifest, retained)
}
