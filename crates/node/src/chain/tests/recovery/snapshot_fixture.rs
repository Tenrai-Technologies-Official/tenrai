use crate::StorageConfig;
use crate::chain::bootstrap::{ChainStore, ChainStoreError, StagedSnapshotRecovery};
use crate::chain::engine::CutEngine;
use std::path::Path;
use tenrai_traidag::{
    BootstrapContinuation, BootstrapContinuationLimits, BootstrapContinuationRecord,
    BootstrapContinuationRecordKind, Certificate, GenesisState, SnapshotSemanticLimits,
    SnapshotStateNodeLimits, TrustedFinalizedCheckpoint,
};
use tenrai_traidag_storage::{
    BootstrapBundlePackageLimits, BootstrapBundlePackageMetadata, FinalizedStateLocator,
    LocalMaskedBootstrapBundlePackageStaging, RawCertifiedCutRecord, SnapshotExportLimits,
    SnapshotRestoreLimits,
};

fn semantic_limits() -> SnapshotSemanticLimits {
    SnapshotSemanticLimits::new(
        SnapshotStateNodeLimits::new(524_288, 256 * 1024 * 1024).unwrap(),
        256 * 1024 * 1024,
        524_288,
        524_288,
    )
    .unwrap()
}

fn export_limits() -> SnapshotExportLimits {
    SnapshotExportLimits::new(1, 256 * 1024 * 1024, 256 * 1024 * 1024, semantic_limits()).unwrap()
}

pub(crate) fn continuation_limits() -> BootstrapContinuationLimits {
    BootstrapContinuationLimits::new(64, 48, 8 * 1024 * 1024, 16 * 1024 * 1024).unwrap()
}

/// Starts `target_root` from a certified snapshot of the source's current head, as a fresh
/// node does, and returns the activated store.
pub(crate) fn restore_snapshot(
    source: &CutEngine,
    genesis_state: GenesisState,
    target_root: &Path,
    package_path: &Path,
    storage: StorageConfig,
) -> ChainStore {
    stage_snapshot(
        source,
        genesis_state,
        target_root,
        package_path,
        storage,
        |continuation| continuation,
    )
    .unwrap()
    .activate_at_snapshot()
    .unwrap()
}

/// Stages a snapshot of the source's head whose continuation `change` may alter on the way, as
/// a provider could.
pub(crate) fn stage_snapshot(
    source: &CutEngine,
    genesis_state: GenesisState,
    target_root: &Path,
    package_path: &Path,
    storage: StorageConfig,
    change: impl FnOnce(BootstrapContinuation) -> BootstrapContinuation,
) -> Result<StagedSnapshotRecovery, ChainStoreError> {
    let chain = source.chain();
    let (rules, genesis) = (chain.rules(), chain.genesis());
    let head = chain.finalized_head().unwrap();
    let store = chain.store();
    let artifact = store
        .export_finalized_snapshot(
            genesis,
            rules,
            FinalizedStateLocator::new(head.height(), head.cut_id(), head.state_root()),
            export_limits(),
        )
        .unwrap();
    let continuation = store
        .export_bootstrap_continuation_for_artifact(
            genesis,
            rules,
            &artifact,
            semantic_limits().state_nodes(),
            continuation_limits(),
        )
        .unwrap();
    let continuation = change((*continuation).clone());
    let package_limits = BootstrapBundlePackageLimits::new(
        SnapshotRestoreLimits::new(u16::MAX as usize, 256 * 1024 * 1024).unwrap(),
        continuation_limits(),
        512 * 1024 * 1024,
    )
    .unwrap();
    let mut staging = LocalMaskedBootstrapBundlePackageStaging::begin(
        package_path,
        [0x73; 32],
        genesis,
        rules,
        package_limits,
        BootstrapBundlePackageMetadata::new(artifact.manifest().encode(), continuation.encode())
            .unwrap(),
    )
    .unwrap();
    for segment in artifact.segments() {
        let descriptor = artifact
            .manifest()
            .segments()
            .iter()
            .copied()
            .find(|descriptor| {
                descriptor.namespace() == segment.namespace()
                    && descriptor.index() == segment.index()
            })
            .unwrap();
        staging
            .write_segment(descriptor, segment.bytes().to_vec())
            .unwrap();
    }
    let package = staging.finish().unwrap();
    let mut session = ChainStore::begin_session(target_root, rules, genesis_state).unwrap();
    session.stage_local_masked_peer_snapshot_package(
        storage,
        package,
        TrustedFinalizedCheckpoint::for_test(genesis.genesis_id(), head),
        &[],
        semantic_limits(),
        None,
    )
}

/// Breaks one signature in the certificate of every continuation cut; the cuts themselves stay
/// as they were.
pub(crate) fn forge_cut_certificates(continuation: BootstrapContinuation) -> BootstrapContinuation {
    let records = continuation
        .records()
        .iter()
        .map(|record| {
            if record.kind() != BootstrapContinuationRecordKind::CertifiedCut {
                return record.clone();
            }
            let cut = RawCertifiedCutRecord::decode(record.value(), 64, None).unwrap();
            let mut certificate = cut.certificate().encode();
            *certificate.last_mut().unwrap() ^= 1;
            let forged = RawCertifiedCutRecord::new(
                cut.candidate(),
                Certificate::from_bytes(&certificate, 64).unwrap(),
                cut.availability_receipt().clone(),
                cut.transition_proof().clone(),
                cut.parent_precommit_receipt().clone(),
            )
            .unwrap();
            BootstrapContinuationRecord::new(record.kind(), record.key().to_vec(), forged.encode())
        })
        .collect();
    BootstrapContinuation::new(records, continuation_limits()).unwrap()
}
