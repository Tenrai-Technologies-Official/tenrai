use crate::{
    StorageConfig,
    chain::{
        bootstrap::ChainStore,
        engine::{
            CutEngine,
            tests::{directory, manifest, seats},
        },
        follow::CutPayload,
        recovery_journal::RecoveryTarget,
        snapshot_slot,
    },
};
use std::path::PathBuf;
use tenrai_traidag::{
    BootstrapContinuationLimits, Certificate, FinalizedHead, SnapshotSemanticLimits,
    SnapshotStateNodeLimits, TrustedFinalizedCheckpoint,
};
use tenrai_traidag_storage::{
    BootstrapBundlePackageLimits, BootstrapBundlePackageMetadata, FinalizedStateLocator,
    LocalMaskedBootstrapBundlePackage, LocalMaskedBootstrapBundlePackageStaging,
    SnapshotExportLimits, SnapshotRestoreLimits,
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

fn continuation_limits() -> BootstrapContinuationLimits {
    BootstrapContinuationLimits::new(64, 48, 8 * 1024 * 1024, 16 * 1024 * 1024).unwrap()
}

fn package_limits() -> BootstrapBundlePackageLimits {
    BootstrapBundlePackageLimits::new(
        SnapshotRestoreLimits::new(u16::MAX as usize, 256 * 1024 * 1024).unwrap(),
        continuation_limits(),
        512 * 1024 * 1024,
    )
    .unwrap()
}

struct Fixture {
    manifest: crate::TraiDagManifest,
    storage: StorageConfig,
    source: CutEngine,
    source_path: PathBuf,
    package: Option<LocalMaskedBootstrapBundlePackage>,
    package_path: PathBuf,
    target_path: PathBuf,
    old_head: FinalizedHead,
    snapshot_head: FinalizedHead,
    tail: CutPayload,
}

impl Fixture {
    fn cleanup(self) {
        drop(self.source);
        let _ = std::fs::remove_dir_all(self.source_path);
        let _ = std::fs::remove_dir_all(self.package_path);
        let _ = std::fs::remove_dir_all(self.target_path);
    }
}

fn fixture(label: &str) -> Fixture {
    let source_path = directory(&format!("preserved-snapshot-{label}-source"));
    let package_path = directory(&format!("preserved-snapshot-{label}-package"));
    let target_path = directory(&format!("preserved-snapshot-{label}-target"));
    let manifest = manifest();
    let (rules, genesis) = manifest.build().unwrap();
    let descriptor = genesis.descriptor();
    let storage = StorageConfig::pruned(2).unwrap();

    let source_chain =
        ChainStore::open_with_storage_mode(&source_path, &manifest, storage).unwrap();
    let mut source = CutEngine::new(source_chain, seats()).unwrap();

    let common = source.advance_detailed().unwrap();
    let old_head = common.head;
    let target_chain =
        ChainStore::open_with_storage_mode(&target_path, &manifest, storage).unwrap();
    let mut target = CutEngine::new(target_chain, seats()).unwrap();
    assert_eq!(
        target.apply_certified_cut(common.payload).unwrap().head,
        old_head
    );
    drop(target);

    let snapshot_head = source.advance().unwrap();
    let (artifact, continuation) = {
        let chain = source.chain();
        let artifact = chain
            .store()
            .export_finalized_snapshot(
                descriptor,
                rules,
                FinalizedStateLocator::new(
                    snapshot_head.height(),
                    snapshot_head.cut_id(),
                    snapshot_head.state_root(),
                ),
                export_limits(),
            )
            .unwrap();
        let continuation = chain
            .store()
            .export_bootstrap_continuation_for_artifact(
                descriptor,
                rules,
                &artifact,
                semantic_limits().state_nodes(),
                continuation_limits(),
            )
            .unwrap();
        (artifact, continuation)
    };
    let mut staging = LocalMaskedBootstrapBundlePackageStaging::begin(
        &package_path,
        [0x91; 32],
        descriptor,
        rules,
        package_limits(),
        BootstrapBundlePackageMetadata::new(
            artifact.manifest().encode(),
            continuation.encode().unwrap(),
        )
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
    let tail = source.advance_detailed().unwrap().payload;

    Fixture {
        manifest,
        storage,
        source,
        source_path,
        package: Some(package),
        package_path,
        target_path,
        old_head,
        snapshot_head,
        tail,
    }
}

fn stage_then_restart(
    fixture: &mut Fixture,
) -> (
    ChainStore,
    crate::chain::bootstrap::SnapshotRecoveryActivation,
) {
    let (rules, genesis) = fixture.manifest.build().unwrap();
    let descriptor = genesis.descriptor();
    let mut session = ChainStore::begin_session(&fixture.target_path, rules, genesis).unwrap();
    session
        .require_preserved_snapshot_recovery_target()
        .unwrap();
    let staged = session
        .stage_local_masked_peer_snapshot_package_preserving_active_store(
            fixture.storage,
            fixture.package.take().expect("one authenticated package"),
            TrustedFinalizedCheckpoint::for_test(descriptor.genesis_id(), fixture.snapshot_head),
            &[],
            semantic_limits(),
            None,
        )
        .unwrap();
    let (staged_chain, staged_activation) = staged.into_parts();
    let staged_path = staged_chain.database_path().to_path_buf();
    assert!(staged_path.starts_with(fixture.target_path.join("traidag.slots")));
    assert_eq!(
        staged_chain.finalized_head().unwrap(),
        fixture.snapshot_head
    );
    drop(staged_chain);
    drop(staged_activation);
    drop(session);

    let (rules, genesis) = fixture.manifest.build().unwrap();
    let mut resumed = ChainStore::begin_session(&fixture.target_path, rules, genesis).unwrap();
    let staged = resumed
        .resume_staged_snapshot_recovery(fixture.storage)
        .unwrap()
        .expect("the durable handoff must resume its inactive slot");
    let (chain, activation) = staged.into_parts();
    drop(resumed);
    assert_eq!(chain.finalized_head().unwrap(), fixture.snapshot_head);
    (chain, activation)
}

#[test]
fn pinned_snapshot_handoff_replays_the_certified_tail_before_selecting_the_new_slot() {
    let mut fixture = fixture("tail-activation");
    let tail_head = FinalizedHead::from_candidate(fixture.tail.candidate);
    let (chain, mut activation) = stage_then_restart(&mut fixture);

    // A preserved store remains selected until the staged slot reaches its tail.
    assert!(activation.activate_for_chain(&chain).is_err());

    activation
        .begin_catch_up(RecoveryTarget::from_head(tail_head))
        .unwrap();
    let mut recovered = CutEngine::new(chain.clone(), seats()).unwrap();
    assert_eq!(
        recovered
            .apply_certified_cut(fixture.tail.clone())
            .unwrap()
            .head,
        tail_head
    );
    drop(recovered);
    assert_eq!(chain.finalized_head().unwrap(), tail_head);
    assert_eq!(
        chain.finalized_head().unwrap().state_root(),
        tail_head.state_root()
    );

    activation.authorize_preserved_replacement(&chain).unwrap();
    activation.activate_for_chain(&chain).unwrap();
    drop(chain);

    let reopened = ChainStore::open_with_storage_mode(
        &fixture.target_path,
        &fixture.manifest,
        fixture.storage,
    )
    .unwrap();
    assert_eq!(reopened.finalized_head().unwrap(), tail_head);
    assert_eq!(
        reopened.finalized_head().unwrap().state_root(),
        tail_head.state_root()
    );
    assert!(
        reopened
            .database_path()
            .starts_with(fixture.target_path.join("traidag.slots"))
    );
    drop(reopened);

    let (rules, genesis) = fixture.manifest.build().unwrap();
    assert!(
        snapshot_slot::read_recovery_journal(&fixture.target_path, genesis.descriptor(), rules)
            .unwrap()
            .is_none()
    );
    fixture.cleanup();
}

#[test]
fn a_package_bound_to_the_wrong_anchor_cannot_replace_a_stale_pruned_store() {
    let mut fixture = fixture("wrong-anchor");
    let (rules, genesis) = fixture.manifest.build().unwrap();
    let descriptor = genesis.descriptor();
    let old_root = fixture.old_head.state_root();
    let mut session = ChainStore::begin_session(&fixture.target_path, rules, genesis).unwrap();
    session
        .require_preserved_snapshot_recovery_target()
        .unwrap();

    // A bridge recovery supplies the checkpoint for the package target.  An older
    // local head is not interchangeable with that certified target.
    let wrong_target =
        TrustedFinalizedCheckpoint::for_test(descriptor.genesis_id(), fixture.old_head);
    assert!(
        session
            .stage_local_masked_peer_snapshot_package_preserving_active_store(
                fixture.storage,
                fixture.package.take().expect("one authenticated package"),
                wrong_target,
                &[],
                semantic_limits(),
                None,
            )
            .is_err()
    );
    drop(session);

    let reopened = ChainStore::open_with_storage_mode(
        &fixture.target_path,
        &fixture.manifest,
        fixture.storage,
    )
    .unwrap();
    assert_eq!(reopened.finalized_head().unwrap(), fixture.old_head);
    assert_eq!(reopened.finalized_head().unwrap().state_root(), old_root);
    assert_eq!(
        reopened.database_path(),
        fixture.target_path.join(crate::CHAIN_DATABASE_DIRECTORY)
    );
    drop(reopened);
    fixture.cleanup();
}

/// A restart after a certified tail went in, before its target was noted in the journal: the slot
/// opens with its head above the anchor and goes on from there.
#[test]
fn a_restart_between_a_tail_and_its_target_goes_on_from_the_tail() {
    let mut fixture = fixture("tail-before-target");
    let tail_head = FinalizedHead::from_candidate(fixture.tail.candidate);
    let (chain, activation) = stage_then_restart(&mut fixture);
    let mut recovered = CutEngine::new(chain.clone(), seats()).unwrap();
    recovered.apply_certified_cut(fixture.tail.clone()).unwrap();
    drop(recovered);
    drop(chain);
    drop(activation);

    let (rules, genesis) = fixture.manifest.build().unwrap();
    let mut session = ChainStore::begin_session(&fixture.target_path, rules, genesis).unwrap();
    let (chain, mut activation) = session
        .resume_staged_snapshot_recovery(fixture.storage)
        .unwrap()
        .expect("the journal still names its slot")
        .into_parts();
    drop(session);
    assert_eq!(chain.finalized_head().unwrap(), tail_head);
    activation
        .begin_catch_up(RecoveryTarget::from_head(tail_head))
        .unwrap();
    activation.authorize_preserved_replacement(&chain).unwrap();
    activation.activate_for_chain(&chain).unwrap();
    drop(chain);

    let reopened = ChainStore::open_with_storage_mode(
        &fixture.target_path,
        &fixture.manifest,
        fixture.storage,
    )
    .unwrap();
    assert_eq!(reopened.finalized_head().unwrap(), tail_head);
    drop(reopened);
    fixture.cleanup();
}

#[test]
fn invalid_tail_never_selects_or_replaces_the_preserved_store() {
    let mut fixture = fixture("tail-failure");
    let tail_head = FinalizedHead::from_candidate(fixture.tail.candidate);
    let (chain, mut activation) = stage_then_restart(&mut fixture);
    let staged_path = chain.database_path().to_path_buf();

    activation
        .begin_catch_up(RecoveryTarget::from_head(tail_head))
        .unwrap();
    let mut invalid = fixture.tail.clone();
    let mut certificate = invalid.certificate.encode();
    *certificate.last_mut().expect("certificate has bytes") ^= 1;
    invalid.certificate =
        Certificate::from_bytes(&certificate, u32::try_from(seats().len()).unwrap()).unwrap();

    let mut recovered = CutEngine::new(chain.clone(), seats()).unwrap();
    assert!(recovered.apply_certified_cut(invalid).is_err());
    assert_eq!(
        recovered.chain().finalized_head().unwrap(),
        fixture.snapshot_head
    );
    drop(recovered);
    drop(chain);

    activation.discard_preserved_recovery().unwrap();
    assert!(!staged_path.exists());

    let reopened = ChainStore::open_with_storage_mode(
        &fixture.target_path,
        &fixture.manifest,
        fixture.storage,
    )
    .unwrap();
    assert_eq!(reopened.finalized_head().unwrap(), fixture.old_head);
    assert_eq!(
        reopened.finalized_head().unwrap().state_root(),
        fixture.old_head.state_root()
    );
    assert_eq!(
        reopened.database_path(),
        fixture.target_path.join(crate::CHAIN_DATABASE_DIRECTORY)
    );
    drop(reopened);

    let (rules, genesis) = fixture.manifest.build().unwrap();
    assert!(
        snapshot_slot::read_recovery_journal(&fixture.target_path, genesis.descriptor(), rules)
            .unwrap()
            .is_none()
    );
    fixture.cleanup();
}

/// A validator journal below the package anchor puts no bound on the tail: the whole journal moves
/// onto the store at the tail's head, and the old store goes.
#[test]
fn a_journal_below_the_anchor_moves_onto_the_store_at_the_tail() {
    use tenrai_traidag::{WorkBody, WorkHeader};
    use tenrai_traidag_storage::VotedWorkError;

    let mut fixture = fixture("journal-below-anchor");
    let signer = seats().remove(0).seed.public_key();
    let old = ChainStore::open_with_storage_mode(
        &fixture.target_path,
        &fixture.manifest,
        fixture.storage,
    )
    .unwrap();
    old.store()
        .require_validator_signer_continuity(signer.as_bytes(), true)
        .unwrap();
    assert_eq!(old.finalized_head().unwrap(), fixture.old_head);
    let old_path = old.database_path().to_path_buf();
    drop(old);
    let tail_head = FinalizedHead::from_candidate(fixture.tail.candidate);
    let (chain, mut activation) = stage_then_restart(&mut fixture);

    assert_eq!(
        activation
            .maximum_tail_span(RecoveryTarget::from_head(tail_head), 77)
            .unwrap(),
        77
    );
    activation
        .begin_catch_up(RecoveryTarget::from_head(tail_head))
        .unwrap();
    let mut recovered = CutEngine::new(chain.clone(), seats()).unwrap();
    assert_eq!(
        recovered
            .apply_certified_cut(fixture.tail.clone())
            .unwrap()
            .head,
        tail_head
    );
    drop(recovered);
    activation.authorize_preserved_replacement(&chain).unwrap();
    activation.activate_for_chain(&chain).unwrap();
    assert!(
        chain
            .store()
            .has_validator_signer_continuity(signer.as_bytes())
            .unwrap()
    );
    // The old store closed its custody at its own head; the replacement keeps its own.
    assert!(matches!(
        chain.store().record_voted_work(
            tail_head.height(),
            std::iter::empty::<(&WorkHeader, &WorkBody)>()
        ),
        Err(VotedWorkError::ClosedHeight)
    ));
    drop(chain);

    let reopened = ChainStore::open_with_storage_mode(
        &fixture.target_path,
        &fixture.manifest,
        fixture.storage,
    )
    .unwrap();
    assert_eq!(reopened.finalized_head().unwrap(), tail_head);
    assert!(!old_path.exists());
    assert!(
        reopened
            .store()
            .has_validator_signer_continuity(signer.as_bytes())
            .unwrap()
    );
    drop(reopened);
    fixture.cleanup();
}
