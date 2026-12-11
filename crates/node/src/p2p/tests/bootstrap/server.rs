use super::{
    bootstrap_server::{
        BootstrapPackageResponder, BootstrapPackageResponderError, MAX_BOOTSTRAP_PACKAGES,
    },
    bootstrap_wire::{
        BootstrapArtifact, BootstrapArtifactDescriptor, BootstrapArtifactRequest,
        BootstrapOfferRequest, BootstrapReject, BootstrapRequest, BootstrapResponse,
        bootstrap_checkpoint_id,
    },
};
use crate::{
    TraiDagChainStore,
    chain::engine::{
        CutEngine,
        tests::{directory, manifest, seats},
    },
};
use std::path::PathBuf;
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    BootstrapContinuationLimits, GenesisState, RuleSchedule, SnapshotNamespace,
    SnapshotSemanticLimits, SnapshotStateNodeLimits, TrustedFinalizedCheckpoint,
};
use tenrai_traidag_storage::{
    BootstrapBundlePackage, BootstrapBundlePackageArtifacts, BootstrapBundlePackageLimits,
    FinalizedStateLocator, SnapshotExportLimits, SnapshotRestoreLimits,
};

#[path = "server_provider.rs"]
mod provider;

#[path = "server_waiting.rs"]
mod waiting;

struct Fixture {
    rules: RuleSchedule,
    genesis: GenesisState,
    checkpoint: TrustedFinalizedCheckpoint,
    package_limits: BootstrapBundlePackageLimits,
    semantic_limits: SnapshotSemanticLimits,
    source_path: PathBuf,
    package_path: PathBuf,
}

struct PackageVariant {
    path: PathBuf,
}

struct PackageRegistry {
    path: PathBuf,
}

impl Drop for PackageVariant {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

impl Drop for PackageRegistry {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.source_path);
        let _ = std::fs::remove_dir_all(&self.package_path);
    }
}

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

fn fixture(label: &str) -> Fixture {
    fixture_with(label, 1)
}

fn fixture_with(label: &str, advances: u64) -> Fixture {
    let source_path = directory(&format!("bootstrap-server-{label}-source"));
    let package_path = directory(&format!("bootstrap-server-{label}-package"));
    let source_manifest = manifest();
    let (rules, genesis) = source_manifest.build().unwrap();
    let descriptor = genesis.descriptor();
    let (head, artifact, continuation) = {
        let chain = TraiDagChainStore::open(&source_path, &source_manifest).unwrap();
        let mut engine = CutEngine::new(chain, seats()).unwrap();
        let mut head = None;
        for _ in 0..advances {
            head = Some(engine.advance().unwrap());
        }
        let head = head.expect("fixture requires at least one cut");
        let store = engine.chain().store();
        let artifact = store
            .export_finalized_snapshot(
                descriptor,
                rules,
                FinalizedStateLocator::new(head.height(), head.cut_id(), head.state_root()),
                export_limits(),
            )
            .unwrap();
        let continuation = store
            .export_bootstrap_continuation_for_artifact(
                descriptor,
                rules,
                &artifact,
                semantic_limits().state_nodes(),
                continuation_limits(),
            )
            .unwrap();
        (head, artifact, continuation)
    };
    let package_limits = package_limits();
    BootstrapBundlePackage::write_new(
        &package_path,
        descriptor,
        rules,
        package_limits,
        BootstrapBundlePackageArtifacts {
            manifest: artifact.manifest(),
            continuation: &continuation,
            segments: artifact.segments(),
        },
    )
    .unwrap();

    Fixture {
        rules,
        genesis,
        checkpoint: TrustedFinalizedCheckpoint::for_test(descriptor.genesis_id(), head),
        package_limits,
        semantic_limits: semantic_limits(),
        source_path,
        package_path,
    }
}

/// A second package for fixture's head, written from the same export.
fn copied_package(fixture: &Fixture, label: &str) -> PackageVariant {
    let path = directory(&format!("bootstrap-server-{label}-package"));
    let descriptor = fixture.genesis.descriptor();
    let head = fixture.checkpoint.head();
    let chain = TraiDagChainStore::open(&fixture.source_path, &manifest()).unwrap();
    let store = chain.store();
    let artifact = store
        .export_finalized_snapshot(
            descriptor,
            fixture.rules,
            FinalizedStateLocator::new(head.height(), head.cut_id(), head.state_root()),
            export_limits(),
        )
        .unwrap();
    let continuation = store
        .export_bootstrap_continuation_for_artifact(
            descriptor,
            fixture.rules,
            &artifact,
            semantic_limits().state_nodes(),
            continuation_limits(),
        )
        .unwrap();
    BootstrapBundlePackage::write_new(
        &path,
        descriptor,
        fixture.rules,
        fixture.package_limits,
        BootstrapBundlePackageArtifacts {
            manifest: artifact.manifest(),
            continuation: &continuation,
            segments: artifact.segments(),
        },
    )
    .unwrap();
    PackageVariant { path }
}

fn responder(fixture: &Fixture) -> BootstrapPackageResponder {
    BootstrapPackageResponder::load(
        &fixture.package_path,
        fixture.rules,
        fixture.genesis.descriptor(),
        fixture.checkpoint,
        fixture.package_limits,
        fixture.semantic_limits,
    )
    .unwrap()
}

fn insert(responder: &mut BootstrapPackageResponder, fixture: &Fixture) {
    responder
        .insert_verified_package(
            &fixture.package_path,
            fixture.rules,
            fixture.genesis.descriptor(),
            fixture.checkpoint,
            fixture.package_limits,
            fixture.semantic_limits,
        )
        .unwrap();
}

fn offer_request(fixture: &Fixture) -> BootstrapOfferRequest {
    let descriptor = fixture.genesis.descriptor();
    BootstrapOfferRequest::new(
        descriptor.chain_id(),
        descriptor.genesis_id(),
        bootstrap_checkpoint_id(fixture.checkpoint),
    )
    .unwrap()
}

fn offer(
    responder: &BootstrapPackageResponder,
    fixture: &Fixture,
) -> super::bootstrap_wire::BootstrapOffer {
    match responder.respond(BootstrapRequest::Offer(offer_request(fixture))) {
        BootstrapResponse::Offer(offer) => offer,
        response => panic!("unexpected response: {response:?}"),
    }
}

fn package(fixture: &Fixture) -> BootstrapBundlePackage {
    BootstrapBundlePackage::load(
        &fixture.package_path,
        fixture.genesis.descriptor(),
        fixture.rules,
        fixture.package_limits,
    )
    .unwrap()
}

fn package_registry(label: &str) -> PackageRegistry {
    let path = directory(&format!("bootstrap-server-registry-{label}"));
    std::fs::create_dir(&path).unwrap();
    PackageRegistry { path }
}

fn place_in_registry(registry: &PackageRegistry, fixture: &Fixture, name: &str) {
    std::fs::rename(&fixture.package_path, registry.path.join(name)).unwrap();
}

#[test]
fn a_responder_serves_the_configured_package_in_exact_ranges() {
    let fixture = fixture("exact-ranges");
    let responder = responder(&fixture);
    assert_eq!(
        responder.targets().collect::<Vec<_>>(),
        vec![fixture.checkpoint.head()]
    );
    let offer = offer(&responder, &fixture);

    let package = package(&fixture);
    let manifest_request = BootstrapArtifactRequest::new(
        offer.package_id(),
        BootstrapArtifact::Manifest,
        offer.manifest(),
        0,
    )
    .unwrap();
    let manifest = match responder.respond(BootstrapRequest::Artifact(manifest_request)) {
        BootstrapResponse::Artifact(chunk) => chunk,
        response => panic!("unexpected response: {response:?}"),
    };
    assert_eq!(manifest.request(), manifest_request);
    assert_eq!(manifest.bytes(), package.manifest_bytes());

    let descriptor = package
        .manifest()
        .segments()
        .iter()
        .copied()
        .find(|descriptor| descriptor.encoded_bytes() != 0)
        .expect("fixture package has a non-empty segment");
    let segment_request = BootstrapArtifactRequest::new(
        offer.package_id(),
        BootstrapArtifact::Segment {
            namespace: descriptor.namespace(),
            index: descriptor.index(),
        },
        BootstrapArtifactDescriptor::for_segment(descriptor).unwrap(),
        0,
    )
    .unwrap();
    let segment = match responder.respond(BootstrapRequest::Artifact(segment_request)) {
        BootstrapResponse::Artifact(chunk) => chunk,
        response => panic!("unexpected response: {response:?}"),
    };
    assert_eq!(segment.request(), segment_request);
    assert_eq!(
        segment.bytes(),
        package.load_segment(descriptor).unwrap().into_bytes()
    );
}

#[test]
fn registry_serves_each_verified_checkpoint_without_cross_selection() {
    let first = fixture_with("registry-first", 1);
    let second = fixture_with("registry-second", 2);
    assert_ne!(first.checkpoint, second.checkpoint);

    let mut responder = responder(&first);
    insert(&mut responder, &second);
    assert_eq!(
        responder.targets().collect::<Vec<_>>(),
        vec![first.checkpoint.head(), second.checkpoint.head()]
    );

    let first_offer = offer(&responder, &first);
    let second_offer = offer(&responder, &second);
    assert_ne!(first_offer.package_id(), second_offer.package_id());

    for (fixture, offered) in [(&first, first_offer), (&second, second_offer)] {
        let request = BootstrapArtifactRequest::new(
            offered.package_id(),
            BootstrapArtifact::Manifest,
            offered.manifest(),
            0,
        )
        .unwrap();
        let response = responder.respond(BootstrapRequest::Artifact(request));
        let BootstrapResponse::Artifact(chunk) = response else {
            panic!("registry did not serve its matching package");
        };
        assert_eq!(chunk.bytes(), package(fixture).manifest_bytes());
    }
}

/// Packages of one head are the same bytes on every provider but for the certificates their
/// continuations carry; a copy whose bytes were changed never passes and never displaces the
/// package the registry serves.
#[test]
fn registry_rejects_divergent_content_for_the_same_checkpoint() {
    let first = fixture_with("registry-conflict-first", 1);
    let conflicting = copied_package(&first, "registry-conflict-second");
    let continuation = conflicting.path.join("continuation.bin");
    let mut bytes = std::fs::read(&continuation).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    std::fs::write(&continuation, bytes).unwrap();

    let mut responder = responder(&first);
    let original = offer(&responder, &first);
    assert!(
        responder
            .insert_verified_package(
                &conflicting.path,
                first.rules,
                first.genesis.descriptor(),
                first.checkpoint,
                first.package_limits,
                first.semantic_limits,
            )
            .is_err()
    );
    assert_eq!(
        offer(&responder, &first).package_id(),
        original.package_id()
    );
}

#[test]
fn registry_stops_at_its_verified_package_limit() {
    let mut fixtures = Vec::with_capacity(MAX_BOOTSTRAP_PACKAGES + 1);
    for height in 1..=MAX_BOOTSTRAP_PACKAGES + 1 {
        fixtures.push(fixture_with(
            &format!("registry-limit-{height}"),
            height as u64,
        ));
    }

    let mut responder = responder(&fixtures[0]);
    for fixture in &fixtures[1..MAX_BOOTSTRAP_PACKAGES] {
        insert(&mut responder, fixture);
    }
    let overflow = &fixtures[MAX_BOOTSTRAP_PACKAGES];
    let error = responder
        .insert_verified_package(
            &overflow.package_path,
            overflow.rules,
            overflow.genesis.descriptor(),
            overflow.checkpoint,
            overflow.package_limits,
            overflow.semantic_limits,
        )
        .unwrap_err();
    assert!(matches!(
        error,
        BootstrapPackageResponderError::RegistryFull
    ));
}

#[test]
fn filesystem_registry_serves_only_its_verified_checkpoint_package() {
    let fixture = fixture("filesystem-registry");
    let registry = package_registry("verified");
    place_in_registry(&registry, &fixture, "checkpoint-1");

    let responder = BootstrapPackageResponder::load(
        &registry.path,
        fixture.rules,
        fixture.genesis.descriptor(),
        fixture.checkpoint,
        fixture.package_limits,
        fixture.semantic_limits,
    )
    .unwrap();
    assert_eq!(
        responder.targets().collect::<Vec<_>>(),
        vec![fixture.checkpoint.head()]
    );
    assert!(matches!(
        responder.respond(BootstrapRequest::Offer(offer_request(&fixture))),
        BootstrapResponse::Offer(_)
    ));
}

#[test]
fn filesystem_registry_rejects_entries_outside_its_package_layout() {
    let fixture = fixture("filesystem-registry-unexpected");
    let registry = package_registry("unexpected");
    std::fs::write(registry.path.join("notes.txt"), b"not a package").unwrap();

    assert!(matches!(
        BootstrapPackageResponder::load(
            &registry.path,
            fixture.rules,
            fixture.genesis.descriptor(),
            fixture.checkpoint,
            fixture.package_limits,
            fixture.semantic_limits,
        ),
        Err(BootstrapPackageResponderError::Registry(
            super::bootstrap_server::registry::BootstrapPackageRegistryError::UnexpectedEntry
        ))
    ));
}

#[test]
fn filesystem_registry_rejects_more_than_its_bounded_package_count() {
    let fixture = fixture("filesystem-registry-limit");
    let registry = package_registry("limit");
    for index in 0..=MAX_BOOTSTRAP_PACKAGES {
        std::fs::create_dir(registry.path.join(format!("checkpoint-{index}"))).unwrap();
    }

    assert!(matches!(
        BootstrapPackageResponder::load(
            &registry.path,
            fixture.rules,
            fixture.genesis.descriptor(),
            fixture.checkpoint,
            fixture.package_limits,
            fixture.semantic_limits,
        ),
        Err(BootstrapPackageResponderError::Registry(
            super::bootstrap_server::registry::BootstrapPackageRegistryError::PackageLimit
        ))
    ));
}

#[test]
fn filesystem_registry_does_not_advertise_an_unrooted_package() {
    let fixture = fixture("filesystem-registry-unrooted");
    let registry = package_registry("unrooted");
    place_in_registry(&registry, &fixture, "checkpoint-1");
    let untrusted = TrustedFinalizedCheckpoint::for_test(
        fixture.genesis.descriptor().genesis_id(),
        fixture.genesis.descriptor().finalized_head(),
    );

    let responder = BootstrapPackageResponder::load(
        &registry.path,
        fixture.rules,
        fixture.genesis.descriptor(),
        untrusted,
        fixture.package_limits,
        fixture.semantic_limits,
    )
    .unwrap();
    assert!(
        responder.targets().next().is_none(),
        "a package no verified head reaches waits unadvertised"
    );
}

#[test]
fn filesystem_registry_rejects_duplicate_exact_targets() {
    let fixture = fixture("filesystem-registry-duplicate");
    let duplicate = copied_package(&fixture, "filesystem-registry-duplicate-copy");
    let registry = package_registry("duplicate");
    place_in_registry(&registry, &fixture, "checkpoint-a");
    std::fs::rename(&duplicate.path, registry.path.join("checkpoint-b")).unwrap();

    assert!(matches!(
        BootstrapPackageResponder::load(
            &registry.path,
            fixture.rules,
            fixture.genesis.descriptor(),
            fixture.checkpoint,
            fixture.package_limits,
            fixture.semantic_limits,
        ),
        Err(BootstrapPackageResponderError::Registry(
            super::bootstrap_server::registry::BootstrapPackageRegistryError::DuplicateTarget
        ))
    ));
}

#[test]
fn a_responder_hides_packages_for_another_chain_or_checkpoint() {
    let fixture = fixture("wrong-target");
    let responder = responder(&fixture);
    let request = offer_request(&fixture);
    let wrong_chain = BootstrapOfferRequest::new(
        Hash384([0xA1; 48]),
        request.genesis_id(),
        request.checkpoint_id(),
    )
    .unwrap();
    let wrong_checkpoint = BootstrapOfferRequest::new(
        request.chain_id(),
        request.genesis_id(),
        Hash384([0xA2; 48]),
    )
    .unwrap();
    let wrong_genesis = BootstrapOfferRequest::new(
        request.chain_id(),
        Hash384([0xA3; 48]),
        request.checkpoint_id(),
    )
    .unwrap();

    for request in [wrong_chain, wrong_checkpoint, wrong_genesis] {
        assert_eq!(
            responder.respond(BootstrapRequest::Offer(request)),
            BootstrapResponse::Reject(BootstrapReject::Unavailable)
        );
    }
}

#[test]
fn artifact_requests_must_match_the_offer_and_chunk_boundary() {
    let fixture = fixture("request-binding");
    let responder = responder(&fixture);
    let offer = offer(&responder, &fixture);
    let wrong_package = BootstrapArtifactRequest::new(
        Hash384([0xB1; 48]),
        BootstrapArtifact::Manifest,
        offer.manifest(),
        0,
    )
    .unwrap();
    let wrong_descriptor = BootstrapArtifactRequest::new(
        offer.package_id(),
        BootstrapArtifact::Manifest,
        BootstrapArtifactDescriptor::new(Hash384([0xB2; 48]), offer.manifest().encoded_bytes())
            .unwrap(),
        0,
    )
    .unwrap();
    let unaligned_offset = BootstrapArtifactRequest::new(
        offer.package_id(),
        BootstrapArtifact::Manifest,
        offer.manifest(),
        1,
    )
    .unwrap();

    assert_eq!(
        responder.respond(BootstrapRequest::Artifact(wrong_package)),
        BootstrapResponse::Reject(BootstrapReject::Unavailable),
        "a retired or unknown package does not quarantine its honest provider"
    );
    for request in [wrong_descriptor, unaligned_offset] {
        assert_eq!(
            responder.respond(BootstrapRequest::Artifact(request)),
            BootstrapResponse::Reject(BootstrapReject::InvalidRequest)
        );
    }
}

#[test]
fn a_retired_package_offer_returns_not_held_instead_of_a_peer_fault() {
    let fixture = fixture("retired-offer");
    let previous = responder(&fixture);
    let offered = offer(&previous, &fixture);
    let request = BootstrapArtifactRequest::new(
        offered.package_id(),
        BootstrapArtifact::Manifest,
        offered.manifest(),
        0,
    )
    .unwrap();
    assert!(matches!(
        previous.respond(BootstrapRequest::Artifact(request)),
        BootstrapResponse::Artifact(_)
    ));
    assert_eq!(
        BootstrapPackageResponder::without_packages().respond(BootstrapRequest::Artifact(request)),
        BootstrapResponse::Reject(BootstrapReject::Unavailable)
    );
}

#[test]
fn an_undeclared_segment_cannot_select_a_filesystem_path() {
    let fixture = fixture("undeclared-segment");
    let responder = responder(&fixture);
    let offer = offer(&responder, &fixture);
    let marker = fixture.package_path.with_extension("outside-marker");
    std::fs::write(&marker, b"unchanged").unwrap();
    let request = BootstrapArtifactRequest::new(
        offer.package_id(),
        BootstrapArtifact::Segment {
            namespace: SnapshotNamespace::Utxo,
            index: u32::MAX,
        },
        BootstrapArtifactDescriptor::new(Hash384([0xC1; 48]), 1).unwrap(),
        0,
    )
    .unwrap();

    assert_eq!(
        responder.respond(BootstrapRequest::Artifact(request)),
        BootstrapResponse::Reject(BootstrapReject::InvalidRequest)
    );
    assert_eq!(std::fs::read(&marker).unwrap(), b"unchanged");
    std::fs::remove_file(marker).unwrap();
}

#[test]
fn package_activation_is_rejected_for_another_checkpoint() {
    let fixture = fixture("checkpoint-binding");
    let wrong_checkpoint = TrustedFinalizedCheckpoint::for_test(
        fixture.genesis.descriptor().genesis_id(),
        fixture.genesis.descriptor().finalized_head(),
    );

    let responder = BootstrapPackageResponder::load(
        &fixture.package_path,
        fixture.rules,
        fixture.genesis.descriptor(),
        wrong_checkpoint,
        fixture.package_limits,
        fixture.semantic_limits,
    )
    .unwrap();
    assert!(
        responder.targets().next().is_none(),
        "a package of another head is never served for this one"
    );
}
