use super::{
    bootstrap_sync::{
        BootstrapSegmentAdmissionError, BootstrapTransport, BootstrapTransportError,
        PeerBootstrapController, PeerBootstrapError, PeerBootstrapTarget,
    },
    bootstrap_wire::{
        BootstrapArtifact, BootstrapArtifactChunk, BootstrapOffer, BootstrapOfferRequest,
        BootstrapRequest, BootstrapResponse, MAX_BOOTSTRAP_CHUNK_BYTES,
        artifact_descriptor_for_bytes, bootstrap_checkpoint_id,
    },
};
use crate::genesis::manifest::GenesisManifest;
use crate::{ChainStoreError, SnapshotSlotError, StorageConfig, TraiDagChainStore};
use crate::{
    chain::engine::CutEngine,
    chain::engine::tests::{directory, manifest, seats},
};
use futures_util::future::BoxFuture;
use libp2p::PeerId;
use std::{
    cell::Cell,
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Mutex,
    time::Duration,
};
use tenrai_primitives::{Address, AddressNetwork, Hash384, SpendLock};
use tenrai_traidag::{
    BootstrapContinuationLimits, GenesisState, MAX_GENESIS_ALLOCATIONS,
    MAX_SNAPSHOT_FRAME_VALUE_BYTES, RuleSchedule, SegmentDescriptor, SnapshotFrame,
    SnapshotFrameKind, SnapshotNamespace, SnapshotSegment, SnapshotSemanticLimits,
    SnapshotStateNodeLimits, StateSnapshotManifest, TrustedFinalizedCheckpoint,
    encode_snapshot_frames,
};
use tenrai_traidag_storage::{
    BOOTSTRAP_PACKAGE_READY_FILE, BootstrapBundlePackage, BootstrapBundlePackageArtifacts,
    BootstrapBundlePackageError, BootstrapBundlePackageLimits, FinalizedStateLocator,
    SnapshotExportLimits, SnapshotRestoreLimits,
};
use tokio::sync::Notify;

#[path = "sync/imported.rs"]
mod imported;
#[path = "sync/offers.rs"]
mod offers;
#[path = "sync/packages.rs"]
mod packages;
#[path = "sync/provider_fallback.rs"]
mod provider_fallback;

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
enum ArtifactKey {
    Manifest,
    Continuation,
    Segment(u8, u32),
}

#[derive(Clone)]
struct ServedPackage {
    offer: BootstrapOffer,
    artifacts: BTreeMap<ArtifactKey, Vec<u8>>,
}

struct ServedPeer {
    package: ServedPackage,
    unavailable_artifacts: bool,
    corrupt_segments: bool,
    poison_finish_root: Option<PathBuf>,
}

struct MockTransport {
    peers: BTreeMap<PeerId, ServedPeer>,
}

struct BusyArtifactTransport {
    inner: MockTransport,
    busy_peer: PeerId,
    busy_requests: Cell<u32>,
}

struct BusyOfferFallbackTransport {
    inner: MockTransport,
    busy_peer: PeerId,
    busy_offers: Cell<u32>,
}

/// Its peers are out of reach for the first `gone` offer requests, as a provider that restarts.
struct RestartingOfferTransport {
    inner: MockTransport,
    gone: Cell<u32>,
}

struct DelayedOfferTransport {
    inner: MockTransport,
    slow_peer: PeerId,
    slow_offer_started: Notify,
    fast_offer_started: Notify,
    release_slow_offer: Notify,
}

struct ArtifactOrderTransport {
    inner: MockTransport,
    artifact_requests: Mutex<Vec<PeerId>>,
}

struct Fixture {
    rules: RuleSchedule,
    genesis: GenesisState,
    checkpoint: TrustedFinalizedCheckpoint,
    package_limits: BootstrapBundlePackageLimits,
    semantic_limits: SnapshotSemanticLimits,
    served: ServedPackage,
    source_path: PathBuf,
    package_path: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.source_path);
        let _ = std::fs::remove_dir_all(&self.package_path);
    }
}

impl ArtifactKey {
    fn from_artifact(artifact: BootstrapArtifact) -> Self {
        match artifact {
            BootstrapArtifact::Manifest => Self::Manifest,
            BootstrapArtifact::Continuation => Self::Continuation,
            BootstrapArtifact::Segment { namespace, index } => {
                Self::Segment(namespace.as_byte(), index)
            }
        }
    }
}

impl BootstrapTransport for MockTransport {
    fn request<'a>(
        &'a self,
        peer: PeerId,
        request: BootstrapRequest,
    ) -> BoxFuture<'a, Result<BootstrapResponse, BootstrapTransportError>> {
        Box::pin(async move {
            let served = self
                .peers
                .get(&peer)
                .ok_or(BootstrapTransportError::Unavailable)?;
            match request {
                BootstrapRequest::Offer(request) => {
                    served
                        .package
                        .offer
                        .require_request(request)
                        .map_err(|_| BootstrapTransportError::Rejected)?;
                    Ok(BootstrapResponse::Offer(served.package.offer.clone()))
                }
                BootstrapRequest::Artifact(request) => {
                    if served.unavailable_artifacts {
                        return Err(BootstrapTransportError::Unavailable);
                    }
                    if request.package_id() != served.package.offer.package_id() {
                        return Err(BootstrapTransportError::Rejected);
                    }
                    let source = served
                        .package
                        .artifacts
                        .get(&ArtifactKey::from_artifact(request.artifact()))
                        .ok_or(BootstrapTransportError::Rejected)?;
                    let offset = usize::try_from(request.offset())
                        .map_err(|_| BootstrapTransportError::Rejected)?;
                    let length = request
                        .expected_chunk_bytes()
                        .map_err(|_| BootstrapTransportError::Rejected)?;
                    let end = offset
                        .checked_add(length)
                        .ok_or(BootstrapTransportError::Rejected)?;
                    let mut bytes = source
                        .get(offset..end)
                        .ok_or(BootstrapTransportError::Rejected)?
                        .to_vec();
                    if served.corrupt_segments
                        && matches!(request.artifact(), BootstrapArtifact::Segment { .. })
                        && let Some(first) = bytes.first_mut()
                    {
                        *first ^= 0x80;
                    }
                    if let Some(root) = &served.poison_finish_root
                        && matches!(request.artifact(), BootstrapArtifact::Segment { .. })
                    {
                        let ready = root.join(BOOTSTRAP_PACKAGE_READY_FILE);
                        if !ready.exists() {
                            std::fs::create_dir(ready)
                                .map_err(|_| BootstrapTransportError::Rejected)?;
                        }
                    }
                    let chunk = BootstrapArtifactChunk::new(request, bytes)
                        .map_err(|_| BootstrapTransportError::Rejected)?;
                    Ok(BootstrapResponse::Artifact(chunk))
                }
                BootstrapRequest::SnapshotBridge(_) => Err(BootstrapTransportError::Unavailable),
                BootstrapRequest::SnapshotBridgeOffers(_) => {
                    Err(BootstrapTransportError::Unavailable)
                }
            }
        })
    }
}

impl BootstrapTransport for BusyArtifactTransport {
    fn request<'a>(
        &'a self,
        peer: PeerId,
        request: BootstrapRequest,
    ) -> BoxFuture<'a, Result<BootstrapResponse, BootstrapTransportError>> {
        if peer == self.busy_peer && matches!(request, BootstrapRequest::Artifact(_)) {
            self.busy_requests
                .set(self.busy_requests.get().saturating_add(1));
            return Box::pin(async { Err(BootstrapTransportError::Busy) });
        }
        self.inner.request(peer, request)
    }
}

/// The second artifact request loses its connection.
struct BrokenLinkTransport {
    inner: MockTransport,
    artifact_requests: Cell<u32>,
}

impl BootstrapTransport for BrokenLinkTransport {
    fn request<'a>(
        &'a self,
        peer: PeerId,
        request: BootstrapRequest,
    ) -> BoxFuture<'a, Result<BootstrapResponse, BootstrapTransportError>> {
        if matches!(request, BootstrapRequest::Artifact(_)) {
            let seen = self.artifact_requests.get();
            self.artifact_requests.set(seen.saturating_add(1));
            if seen == 1 {
                return Box::pin(async { Err(BootstrapTransportError::Unavailable) });
            }
        }
        self.inner.request(peer, request)
    }
}

impl BootstrapTransport for BusyOfferFallbackTransport {
    fn request<'a>(
        &'a self,
        peer: PeerId,
        request: BootstrapRequest,
    ) -> BoxFuture<'a, Result<BootstrapResponse, BootstrapTransportError>> {
        if peer == self.busy_peer
            && matches!(request, BootstrapRequest::Offer(_))
            && self.busy_offers.get() == 0
        {
            self.busy_offers.set(1);
            return Box::pin(async { Err(BootstrapTransportError::Busy) });
        }
        self.inner.request(peer, request)
    }
}

impl BootstrapTransport for RestartingOfferTransport {
    fn request<'a>(
        &'a self,
        peer: PeerId,
        request: BootstrapRequest,
    ) -> BoxFuture<'a, Result<BootstrapResponse, BootstrapTransportError>> {
        if matches!(request, BootstrapRequest::Offer(_)) && self.gone.get() > 0 {
            self.gone.set(self.gone.get() - 1);
            return Box::pin(async { Err(BootstrapTransportError::Unavailable) });
        }
        self.inner.request(peer, request)
    }
}

impl BootstrapTransport for DelayedOfferTransport {
    fn request<'a>(
        &'a self,
        peer: PeerId,
        request: BootstrapRequest,
    ) -> BoxFuture<'a, Result<BootstrapResponse, BootstrapTransportError>> {
        if matches!(&request, BootstrapRequest::Offer(_)) && peer == self.slow_peer {
            return Box::pin(async move {
                self.slow_offer_started.notify_one();
                self.release_slow_offer.notified().await;
                self.inner.request(peer, request).await
            });
        }
        if matches!(&request, BootstrapRequest::Offer(_)) {
            self.fast_offer_started.notify_one();
        }
        self.inner.request(peer, request)
    }
}

impl BootstrapTransport for ArtifactOrderTransport {
    fn request<'a>(
        &'a self,
        peer: PeerId,
        request: BootstrapRequest,
    ) -> BoxFuture<'a, Result<BootstrapResponse, BootstrapTransportError>> {
        if matches!(&request, BootstrapRequest::Artifact(_)) {
            self.artifact_requests.lock().unwrap().push(peer);
        }
        self.inner.request(peer, request)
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
    fixture_from(label, manifest())
}

fn fixture_from(label: &str, source_manifest: GenesisManifest) -> Fixture {
    fixture_from_with_advances(label, source_manifest, 1)
}

fn fixture_from_with_advances(
    label: &str,
    source_manifest: GenesisManifest,
    advances: usize,
) -> Fixture {
    let source_path = directory(&format!("bootstrap-sync-{label}-source"));
    let package_path = directory(&format!("bootstrap-sync-{label}-package"));
    let (rules, genesis) = source_manifest.build().unwrap();
    let descriptor = genesis.descriptor();
    let (head, artifact, continuation) = {
        let chain = TraiDagChainStore::open(&source_path, &source_manifest).unwrap();
        let mut engine = CutEngine::new(chain, seats()).unwrap();
        let mut head = engine.advance().unwrap();
        for _ in 1..advances {
            head = engine.advance().unwrap();
        }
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
    let limits = package_limits();
    let package = BootstrapBundlePackage::write_new(
        &package_path,
        descriptor,
        rules,
        limits,
        BootstrapBundlePackageArtifacts {
            manifest: artifact.manifest(),
            continuation: &continuation,
            segments: artifact.segments(),
        },
    )
    .unwrap();
    let checkpoint = TrustedFinalizedCheckpoint::for_test(descriptor.genesis_id(), head);
    let request = BootstrapOfferRequest::new(
        descriptor.chain_id(),
        descriptor.genesis_id(),
        bootstrap_checkpoint_id(checkpoint),
    )
    .unwrap();
    let served = served_package(&package, request);
    drop(package);
    Fixture {
        rules,
        genesis,
        checkpoint,
        package_limits: limits,
        semantic_limits: semantic_limits(),
        served,
        source_path,
        package_path,
    }
}

fn served_package(
    package: &BootstrapBundlePackage,
    request: BootstrapOfferRequest,
) -> ServedPackage {
    let mut artifacts = BTreeMap::new();
    artifacts.insert(ArtifactKey::Manifest, package.manifest_bytes().to_vec());
    artifacts.insert(
        ArtifactKey::Continuation,
        package
            .continuation_bytes()
            .range(0, package.continuation_bytes().len())
            .unwrap(),
    );
    for descriptor in package.manifest().segments() {
        artifacts.insert(
            ArtifactKey::Segment(descriptor.namespace().as_byte(), descriptor.index()),
            package.load_segment(*descriptor).unwrap().into_bytes(),
        );
    }
    let offer = BootstrapOffer::new(
        request,
        package.total_bytes(),
        artifact_descriptor_for_bytes(
            BootstrapArtifact::Manifest,
            artifacts.get(&ArtifactKey::Manifest).unwrap(),
        )
        .unwrap(),
        artifact_descriptor_for_bytes(
            BootstrapArtifact::Continuation,
            artifacts.get(&ArtifactKey::Continuation).unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    ServedPackage { offer, artifacts }
}

fn controller_with_limits(
    fixture: &Fixture,
    package_limits: BootstrapBundlePackageLimits,
) -> PeerBootstrapController {
    PeerBootstrapController::new(PeerBootstrapTarget::new(
        fixture.rules,
        fixture.genesis.clone(),
        fixture.checkpoint,
        package_limits,
        fixture.semantic_limits,
    ))
}

fn controller(fixture: &Fixture) -> PeerBootstrapController {
    controller_with_limits(fixture, fixture.package_limits)
}

fn ordered_peers() -> [PeerId; 2] {
    let mut peers = [PeerId::random(), PeerId::random()];
    peers.sort_unstable();
    peers
}

fn canonical_path(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap()
}

fn bootstrap_data_dir(label: &str) -> PathBuf {
    let path = directory(label);
    std::fs::create_dir(&path).unwrap();
    path
}

fn bootstrap_stage(data_dir: &Path) -> PathBuf {
    data_dir.join(".traidag-bootstrap-resume")
}
