use super::{
    BootstrapContinuationModelError, BootstrapRecoveryError, BootstrapRecoveryStreamVerifier,
    FinalizedStateLocator, RocksSnapshotStateNodeSink, RocksSnapshotStateNodeSinkLimits,
    SNAPSHOT_STATE_NODE_SINK_DIRECTORY, SnapshotExportLimits, TraiDagStore,
    VerifiedBootstrapRecovery,
    test_support::{remove_test_directory, test_directory, validator_endpoint},
};
use crate::{
    BootstrapBundlePackage, BootstrapBundlePackageArtifacts, BootstrapBundlePackageLimits,
    GenesisStateNodes, SnapshotRestoreLimits,
};
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_primitives::{Hash384, SpendLock};
use tenrai_traidag::{
    BootstrapContinuation, BootstrapContinuationLimits, BootstrapContinuationRecord,
    BootstrapContinuationRecordKind, GenesisAllocation, GenesisAllocationManifest,
    GenesisValidator, SnapshotSemanticLimits, SnapshotStateNodeLimits, TrustedFinalizedCheckpoint,
};

const VALIDATOR_SEED: [u8; 32] = [14; 32];

fn semantic_limits() -> SnapshotSemanticLimits {
    SnapshotSemanticLimits::new(
        SnapshotStateNodeLimits::new(100_000, 64 * 1024 * 1024).unwrap(),
        64 * 1024 * 1024,
        100_000,
        100_000,
    )
    .unwrap()
}

fn export_limits() -> SnapshotExportLimits {
    SnapshotExportLimits::new(1, 64 * 1024 * 1024, 64 * 1024 * 1024, semantic_limits()).unwrap()
}

fn continuation_limits() -> BootstrapContinuationLimits {
    BootstrapContinuationLimits::new(8, 48, 64 * 1024, 256 * 1024).unwrap()
}

fn package_limits(
    manifest: &tenrai_traidag::StateSnapshotManifest,
) -> BootstrapBundlePackageLimits {
    let segment_bytes = manifest
        .segments()
        .iter()
        .map(|descriptor| u64::from(descriptor.encoded_bytes()))
        .sum();
    BootstrapBundlePackageLimits::new(
        SnapshotRestoreLimits::new(manifest.segments().len(), segment_bytes).unwrap(),
        continuation_limits(),
        128 * 1024 * 1024,
    )
    .unwrap()
}

fn lock(marker: u8) -> SpendLock {
    SpendLock::key_mldsa65([marker; 40]).unwrap()
}

fn genesis_store(
    path: &std::path::Path,
) -> (
    TraiDagStore,
    tenrai_traidag::GenesisState,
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
        consensus_public_key: MlDsa65KeygenSeed::from_bytes(VALIDATOR_SEED)
            .public_key()
            .to_bytes(),
        endpoint: validator_endpoint(14),
        self_bond_allocation: 0,
        commission_bps: 100,
    };
    let state = tenrai_traidag::build_genesis_state(profile, &allocations, &[validator]).unwrap();
    let nodes = GenesisStateNodes::new(state.nodes().iter().cloned()).unwrap();
    let store = TraiDagStore::open_with_genesis_state(path, profile.into(), state.bundle(), &nodes)
        .unwrap();
    (store, state, profile)
}

fn continuation(
    store: &TraiDagStore,
    genesis: tenrai_traidag::GenesisDescriptor,
    profile: tenrai_traidag::ConsensusProfile,
    extra_state_node: bool,
) -> BootstrapContinuation {
    let daa = store
        .finalized_state(genesis, profile.into())
        .unwrap()
        .daa_record()
        .unwrap();
    let mut records = vec![BootstrapContinuationRecord::new(
        BootstrapContinuationRecordKind::DaaState,
        daa.commitment().as_bytes().to_vec(),
        daa.as_bytes().to_vec(),
    )];
    if extra_state_node {
        records.push(BootstrapContinuationRecord::new(
            BootstrapContinuationRecordKind::StateNode,
            vec![9; 48],
            vec![1],
        ));
    }
    BootstrapContinuation::new(records, continuation_limits()).unwrap()
}

#[test]
fn streamed_recovery_verifies_against_an_isolated_disk_sink() {
    let path = test_directory("bootstrap-recovery-stream");
    let restored_path = test_directory("bootstrap-recovery-stream-restored");
    let sink_path = restored_path.join(SNAPSHOT_STATE_NODE_SINK_DIRECTORY);
    let (store, genesis_state, profile) = genesis_store(&path);
    let genesis = genesis_state.descriptor();
    let head = genesis.finalized_head();
    let artifact = store
        .export_finalized_snapshot(
            genesis,
            profile.into(),
            FinalizedStateLocator::new(0, head.cut_id(), head.state_root()),
            export_limits(),
        )
        .unwrap();
    let id = super::pending_snapshot_artifacts::PendingSnapshotArtifactId::from_manifest(
        artifact.manifest(),
    );
    let sealed = store
        .load_semantically_sealed_pending_snapshot_artifact(genesis, profile.into(), id)
        .unwrap();
    let segments = sealed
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
    let continuation = continuation(&store, genesis, profile, false);
    let sink = RocksSnapshotStateNodeSink::create_with_mask_key(
        &sink_path,
        RocksSnapshotStateNodeSinkLimits::default(),
        [19; 32],
    )
    .unwrap();
    let checkpoint = TrustedFinalizedCheckpoint::for_test(genesis.genesis_id(), head);
    let mut verifier = BootstrapRecoveryStreamVerifier::new(
        genesis,
        checkpoint,
        &[],
        profile.into(),
        artifact.manifest(),
        &continuation,
        semantic_limits(),
        sink,
    )
    .unwrap();
    for segment in &segments {
        verifier = verifier.accept_segment(segment).unwrap();
    }
    let verified = verifier.finish().unwrap();
    assert_eq!(verified.head(), head);
    assert_eq!(verified.metadata().state(), artifact.manifest().state());
    assert!(verified.state_nodes().node_count().unwrap() > 0);

    let parts = verified.into_parts();
    assert_eq!(parts.head, head);
    assert_eq!(parts.metadata.state(), artifact.manifest().state());
    let restored_nodes = GenesisStateNodes::new(genesis_state.nodes().iter().cloned()).unwrap();
    let restored = TraiDagStore::restore_verified_snapshot_stream_to_fresh_path(
        &restored_path,
        profile.into(),
        genesis_state.bundle(),
        &restored_nodes,
        &parts,
    )
    .unwrap();
    assert_eq!(
        restored.finalized_head(genesis, profile.into()).unwrap(),
        head
    );
    assert!(restored.recovered_snapshot_marker().unwrap().is_none());
    assert!(parts.state_nodes.path().is_dir());
    drop(restored);
    parts.state_nodes.close_and_remove().unwrap();
    drop(store);
    remove_test_directory(path);
    remove_test_directory(restored_path);
}

#[test]
fn verified_recovery_rejects_unneeded_continuation_records() {
    let path = test_directory("bootstrap-recovery-closure");
    let (store, genesis_state, profile) = genesis_store(&path);
    let genesis = genesis_state.descriptor();
    let head = genesis.finalized_head();
    let artifact = store
        .export_finalized_snapshot(
            genesis,
            profile.into(),
            FinalizedStateLocator::new(0, head.cut_id(), head.state_root()),
            export_limits(),
        )
        .unwrap();
    let id = super::pending_snapshot_artifacts::PendingSnapshotArtifactId::from_manifest(
        artifact.manifest(),
    );
    let sealed = store
        .load_semantically_sealed_pending_snapshot_artifact(genesis, profile.into(), id)
        .unwrap();
    let segments = sealed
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
    let checkpoint = TrustedFinalizedCheckpoint::for_test(genesis.genesis_id(), head);

    let valid = store
        .export_bootstrap_continuation_for_artifact(
            genesis,
            profile.into(),
            &artifact,
            semantic_limits().state_nodes(),
            continuation_limits(),
        )
        .unwrap();
    assert_eq!(*valid, continuation(&store, genesis, profile, false));
    let package_path = test_directory("bootstrap-recovery-package");
    let package = BootstrapBundlePackage::write_new(
        &package_path,
        genesis,
        profile.into(),
        package_limits(artifact.manifest()),
        BootstrapBundlePackageArtifacts {
            manifest: artifact.manifest(),
            continuation: &valid,
            segments: &segments,
        },
    )
    .unwrap();
    let verified = package.verify(checkpoint, &[], semantic_limits()).unwrap();
    let restored_path = test_directory("bootstrap-recovery-fresh");
    let restored_nodes = GenesisStateNodes::new(genesis_state.nodes().iter().cloned()).unwrap();
    let restored = TraiDagStore::restore_verified_snapshot_to_fresh_path(
        &restored_path,
        profile.into(),
        genesis_state.bundle(),
        &restored_nodes,
        verified,
    )
    .unwrap();
    assert_eq!(
        restored.finalized_head(genesis, profile.into()).unwrap(),
        head
    );
    assert!(restored.recovered_snapshot_marker().unwrap().is_none());
    drop(restored);

    let surplus = continuation(&store, genesis, profile, true);
    assert!(matches!(
        VerifiedBootstrapRecovery::verify(
            genesis,
            checkpoint,
            &[],
            profile.into(),
            artifact.manifest(),
            &surplus,
            &segments,
            semantic_limits(),
        ),
        Err(BootstrapRecoveryError::Continuation(
            BootstrapContinuationModelError::ClosureMismatch {
                kind: BootstrapContinuationRecordKind::StateNode
            }
        ))
    ));

    drop(store);
    remove_test_directory(path);
    remove_test_directory(restored_path);
    remove_test_directory(package_path);
}
