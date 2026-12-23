use super::bootstrap_wire::{
    BootstrapArtifact, BootstrapArtifactChunk, BootstrapArtifactRequest, BootstrapOffer,
    BootstrapOfferRequest, BootstrapReject, BootstrapRequest, BootstrapResponse,
    BootstrapSnapshotBridgeChunk, BootstrapSnapshotBridgeOffer, BootstrapSnapshotBridgeOffers,
    BootstrapSnapshotBridgeOffersRequest, BootstrapSnapshotBridgeRequest, BootstrapWireError,
    MAX_BOOTSTRAP_BRIDGE_BYTES, MAX_BOOTSTRAP_BRIDGE_HOPS, artifact_descriptor_for_bytes,
    bootstrap_checkpoint_id, compare_snapshot_bridge_descriptors,
};
mod imported;
#[path = "bootstrap_server/registry.rs"]
pub(super) mod registry;
mod transfers;
use imported::PackageSource;
pub(crate) use transfers::TransferProgress;
pub(super) use transfers::acknowledge_transfer;
#[cfg(test)]
pub(super) use transfers::{
    drain_transfer_acknowledgments_for_test, occupy_transfer_progress_for_test,
};

use crate::chain::bootstrap::ChainStore;
use registry::{BootstrapPackageRegistryError, VerifiedBootstrapPackage, load_verified_packages};
pub(crate) use registry::{
    CheckLimits, PackageCheck, PackageTrust, check_scratch, check_waiting_package,
};
use std::path::{Path, PathBuf};
use std::{
    collections::BTreeMap,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tenrai_traidag::{
    CertifiedSnapshotBridgeError, CertifiedSnapshotBridgeLimits, FinalizedHead, GenesisDescriptor,
    RuleSchedule, TrustedFinalizedCheckpoint,
};
use tenrai_traidag_storage::{
    BootstrapBundlePackage, BootstrapBundlePackageError, BootstrapBundlePackageLimits,
    BootstrapBundlePackageVerificationError, VerifiedStoredSnapshotBridge,
    certified_snapshot_bridge_record_commitment,
};
use thiserror::Error;

pub(super) use registry::MAX_BOOTSTRAP_PACKAGES;
pub(crate) const MAX_BOOTSTRAP_BRIDGES: usize = MAX_BOOTSTRAP_BRIDGE_HOPS;
const MAX_BOOTSTRAP_BRIDGE_REGISTRY_BYTES: usize = 128 * 1024 * 1024;

/// Serves a bounded set of verified, immutable bootstrap packages.
pub(crate) struct BootstrapPackageResponder {
    network: Option<BootstrapNetwork>,
    packages: Vec<ServedBootstrapPackage>,
    bridges: Vec<ServedBootstrapBridge>,
    bridge_bytes: usize,
    /// The local store: every bridge it holds is offered and served as it is asked for.
    stored_bridges: Option<ChainStore>,
    metadata_deferred: bool,
    refresh_after_publish: bool,
    /// Packages awaiting a full local check.
    waiting: Vec<PathBuf>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct BootstrapNetwork {
    chain_id: tenrai_primitives::Hash384,
    genesis_id: tenrai_primitives::Hash384,
}

impl From<GenesisDescriptor> for BootstrapNetwork {
    fn from(genesis: GenesisDescriptor) -> Self {
        Self {
            chain_id: genesis.chain_id(),
            genesis_id: genesis.genesis_id(),
        }
    }
}

struct ServedBootstrapPackage {
    package: PackageSource,
    offer: BootstrapOffer,
    target: FinalizedHead,
    request: BootstrapOfferRequest,
    /// Immutable segments checked on first delivery, bounded by the manifest's descriptors.
    delivered_segments: Mutex<BTreeMap<tenrai_primitives::Hash384, Instant>>,
    failed: AtomicBool,
}

struct ServedBootstrapBridge {
    request: BootstrapSnapshotBridgeRequest,
    bytes: Vec<u8>,
}

#[derive(Debug, Error)]
pub(crate) enum BootstrapPackageResponderError {
    #[error(transparent)]
    Registry(#[from] BootstrapPackageRegistryError),
    #[error(transparent)]
    Package(#[from] BootstrapBundlePackageError),
    #[error(transparent)]
    Verification(#[from] BootstrapBundlePackageVerificationError),
    #[error(transparent)]
    Wire(#[from] BootstrapWireError),
    #[error("bootstrap package registry is full")]
    RegistryFull,
    #[error("bootstrap package registry already has different content for this checkpoint")]
    ConflictingCheckpoint,
    #[error(transparent)]
    Bridge(#[from] CertifiedSnapshotBridgeError),
    #[error("certified snapshot bridge does not match its verified storage key")]
    BridgeBinding,
    #[error("bootstrap bridge registry is full")]
    BridgeRegistryFull,
    #[error("bootstrap bridge registry exceeds its byte limit")]
    BridgeRegistryBytes,
    #[error("bootstrap bridge registry already has different content for this binding")]
    ConflictingBridge,
    #[error("bootstrap package registry mixes network identities")]
    NetworkBinding,
}

impl BootstrapPackageResponder {
    /// A provider before its first bridge and package; it answers that it has nothing.
    pub(crate) const fn without_packages() -> Self {
        Self {
            network: None,
            packages: Vec::new(),
            bridges: Vec::new(),
            bridge_bytes: 0,
            stored_bridges: None,
            metadata_deferred: false,
            refresh_after_publish: false,
            waiting: Vec::new(),
        }
    }

    /// Also offers every bridge `chain` stores, so a node walks the whole path from genesis
    /// here one epoch end at a time.
    pub(crate) fn with_stored_bridges(mut self, chain: ChainStore) -> Self {
        self.network = Some(BootstrapNetwork::from(chain.genesis()));
        self.stored_bridges = Some(chain);
        self
    }

    /// Its packages are not checked yet: package requests are answered as busy until a checked
    /// responder takes this one's place, while stored bridges are served already.
    pub(crate) fn checking_packages(mut self) -> Self {
        self.metadata_deferred = true;
        self
    }

    /// The stored bridge after `source`, as served bytes; `None` without one.
    fn stored_bridge_after(&self, source: FinalizedHead) -> Option<ServedBootstrapBridge> {
        let chain = self.stored_bridges.as_ref()?;
        let (key, bytes) = match chain.store().certified_snapshot_bridge_bytes_after(source) {
            Ok(Some(stored)) => stored,
            Ok(None) => {
                tracing::debug!(
                    height = source.height(),
                    "no stored snapshot bridge from this head"
                );
                return None;
            }
            Err(error) => {
                tracing::warn!(height = source.height(), %error, "the stored snapshot bridge from this head cannot be read");
                return None;
            }
        };
        let encoded_bytes = u64::try_from(bytes.len()).ok()?;
        if encoded_bytes > MAX_BOOTSTRAP_BRIDGE_BYTES {
            tracing::warn!(
                height = source.height(),
                encoded_bytes,
                maximum = MAX_BOOTSTRAP_BRIDGE_BYTES,
                "a stored snapshot bridge is larger than a peer may take"
            );
            return None;
        }
        let request = BootstrapSnapshotBridgeRequest::new(
            key.source_head(),
            key.target_head(),
            key.commitment(),
            encoded_bytes,
            0,
        )
        .ok()?;
        Some(ServedBootstrapBridge { request, bytes })
    }

    /// Loads and verifies the package before it can be exposed to a peer.
    #[cfg(test)]
    pub(crate) fn load(
        root: impl AsRef<Path>,
        rules: RuleSchedule,
        genesis: GenesisDescriptor,
        checkpoint: TrustedFinalizedCheckpoint,
        package_limits: BootstrapBundlePackageLimits,
        semantic_limits: tenrai_traidag::SnapshotSemanticLimits,
    ) -> Result<Self, BootstrapPackageResponderError> {
        let root = root.as_ref();
        let trust = PackageTrust {
            heads: &[checkpoint],
            committees: &[],
        };
        let load = || {
            Self::load_with_verified_snapshot_bridges(
                root,
                rules,
                genesis,
                trust,
                package_limits,
                std::iter::empty(),
                &[],
            )
        };
        let loaded = load()?;
        if loaded.waiting.is_empty() {
            return Ok(loaded);
        }
        for path in &loaded.waiting {
            check_waiting_package(
                root,
                path,
                rules,
                genesis,
                trust,
                CheckLimits {
                    package: package_limits,
                    semantic: semantic_limits,
                },
                &std::sync::Arc::default(),
            )?;
        }
        load()
    }

    /// Loads the packages in `root` that this node wrote or checked for heads `trust` names; the
    /// others wait for [`check_waiting_package`]. Bridges use the standard limits, which clients
    /// check them against.
    pub(crate) fn load_with_verified_snapshot_bridges<I>(
        root: impl AsRef<Path>,
        rules: RuleSchedule,
        genesis: GenesisDescriptor,
        trust: PackageTrust<'_>,
        package_limits: BootstrapBundlePackageLimits,
        bridges: I,
        protected_heights: &[u64],
    ) -> Result<Self, BootstrapPackageResponderError>
    where
        I: IntoIterator<Item = VerifiedStoredSnapshotBridge>,
    {
        let loaded = load_verified_packages(
            root,
            rules,
            genesis,
            trust,
            package_limits,
            protected_heights,
        )?;
        let mut responder = Self {
            network: None,
            packages: Vec::with_capacity(loaded.verified.len()),
            bridges: Vec::new(),
            bridge_bytes: 0,
            stored_bridges: None,
            metadata_deferred: loaded.metadata_deferred,
            refresh_after_publish: false,
            waiting: loaded.waiting,
        };
        for package in loaded.verified {
            responder.insert_preverified_package(package, genesis)?;
        }
        for bridge in bridges {
            responder.insert_verified_snapshot_bridge(
                rules,
                bridge,
                CertifiedSnapshotBridgeLimits::standard(),
            )?;
        }
        Ok(responder)
    }

    /// Adds one package after binding all of its bytes to the supplied checkpoint.
    #[cfg(test)]
    pub(crate) fn insert_verified_package(
        &mut self,
        root: impl AsRef<Path>,
        rules: RuleSchedule,
        genesis: GenesisDescriptor,
        checkpoint: TrustedFinalizedCheckpoint,
        package_limits: BootstrapBundlePackageLimits,
        semantic_limits: tenrai_traidag::SnapshotSemanticLimits,
    ) -> Result<(), BootstrapPackageResponderError> {
        let package = BootstrapBundlePackage::load(root, genesis, rules, package_limits)?;
        let verified = package.verify(checkpoint, &[], semantic_limits)?;
        self.insert_verified_package_parts(
            PackageSource::Export(Box::new(package)),
            genesis,
            checkpoint,
            verified.head(),
        )
    }

    fn insert_preverified_package(
        &mut self,
        package: VerifiedBootstrapPackage,
        genesis: GenesisDescriptor,
    ) -> Result<(), BootstrapPackageResponderError> {
        let (package, checkpoint, target) = package.into_parts();
        self.insert_verified_package_parts(
            PackageSource::Export(Box::new(package)),
            genesis,
            checkpoint,
            target,
        )
    }

    fn insert_verified_package_parts(
        &mut self,
        package: PackageSource,
        genesis: GenesisDescriptor,
        checkpoint: TrustedFinalizedCheckpoint,
        target: FinalizedHead,
    ) -> Result<(), BootstrapPackageResponderError> {
        let network = BootstrapNetwork::from(genesis);
        if self.network.is_some_and(|previous| previous != network) {
            return Err(BootstrapPackageResponderError::NetworkBinding);
        }
        if target != checkpoint.head() {
            return Err(BootstrapPackageResponderError::Registry(
                BootstrapPackageRegistryError::UntrustedTarget,
            ));
        }
        let request = BootstrapOfferRequest::new(
            genesis.chain_id(),
            genesis.genesis_id(),
            bootstrap_checkpoint_id(checkpoint),
        )?;
        let offer = BootstrapOffer::new(
            request,
            package.total_bytes(),
            artifact_descriptor_for_bytes(BootstrapArtifact::Manifest, package.manifest_bytes())?,
            {
                use sha2::Digest;
                use std::io::Read;
                let data = package.continuation_bytes();
                let mut digest = super::bootstrap_wire::continuation_hash(data.len() as u64);
                let mut reader = data.reader();
                let mut buffer = vec![0; data.len().min(256 * 1024)];
                loop {
                    let n = reader
                        .read(&mut buffer)
                        .map_err(BootstrapBundlePackageError::Io)?;
                    if n == 0 {
                        break;
                    }
                    digest.update(&buffer[..n]);
                }
                super::bootstrap_wire::BootstrapArtifactDescriptor::new(
                    tenrai_primitives::Hash384(digest.finalize().into()),
                    data.len() as u64,
                )?
            },
        )?;
        self.insert(ServedBootstrapPackage {
            package,
            offer,
            target,
            request,
            delivered_segments: Mutex::new(BTreeMap::new()),
            failed: AtomicBool::new(false),
        })?;
        if self.network.is_none() {
            self.network = Some(network);
        }
        Ok(())
    }

    /// Registers canonical bytes from a bridge already verified against local state.
    fn insert_verified_snapshot_bridge(
        &mut self,
        rules: RuleSchedule,
        bridge: VerifiedStoredSnapshotBridge,
        limits: CertifiedSnapshotBridgeLimits,
    ) -> Result<(), BootstrapPackageResponderError> {
        let key = bridge.key();
        if bridge.target().head() != key.target_head() {
            return Err(BootstrapPackageResponderError::BridgeBinding);
        }
        let bytes = bridge.bridge().encode(rules, limits)?;
        let encoded_bytes = u64::try_from(bytes.len())
            .map_err(|_| BootstrapPackageResponderError::BridgeRegistryBytes)?;
        if encoded_bytes == 0 || encoded_bytes > MAX_BOOTSTRAP_BRIDGE_BYTES {
            return Err(BootstrapPackageResponderError::BridgeRegistryBytes);
        }
        if certified_snapshot_bridge_record_commitment(&bytes) != key.commitment() {
            return Err(BootstrapPackageResponderError::BridgeBinding);
        }
        let request = BootstrapSnapshotBridgeRequest::new(
            key.source_head(),
            key.target_head(),
            key.commitment(),
            encoded_bytes,
            0,
        )?;
        self.insert_bridge(ServedBootstrapBridge { request, bytes })
    }

    /// Exact finalized targets advertised by this responder.
    pub(crate) fn targets(&self) -> impl Iterator<Item = FinalizedHead> + '_ {
        self.packages.iter().map(|package| package.target)
    }

    /// Keeps only the packages whose head `keep` accepts.
    pub(crate) fn retaining_targets(mut self, keep: impl Fn(FinalizedHead) -> bool) -> Self {
        self.packages.retain(|package| keep(package.target));
        self
    }

    /// The newest package the installed responder can supply over a verified genesis path.
    pub(crate) fn retention_package(&self) -> Option<(FinalizedHead, tenrai_primitives::Hash384)> {
        self.packages
            .iter()
            .max_by_key(|package| package.target.height())
            .map(|package| (package.target, package.package.manifest_commitment()))
    }

    pub(crate) const fn metadata_deferred(&self) -> bool {
        self.metadata_deferred
    }

    /// Packages awaiting a full local check.
    pub(crate) fn waiting_packages(&self) -> &[PathBuf] {
        &self.waiting
    }

    pub(crate) fn require_installations(
        mut self,
        store: &tenrai_traidag_storage::TraiDagStore,
    ) -> Result<Self, tenrai_traidag_storage::StoreError> {
        let _lifecycle = store.retention_package_lifecycle()?;
        let replacing = store.imported_continuation()?.is_some();
        let checked = store.checked_replacement()?;
        let mut candidate = None;
        for served in std::mem::take(&mut self.packages) {
            let height = served.target.height();
            let manifest = served.package.manifest_commitment();
            if store.retention_provider_rejected(height, manifest)? {
                continue;
            }
            match store.installed_retention_manifest(height)? {
                Some(id) if id == manifest => {
                    if replacing
                        && let PackageSource::Export(package) = &served.package
                        && checked != Some((height, manifest, package.continuation().commitment()))
                    {
                        if candidate
                            .as_ref()
                            .is_none_or(|(newest, _)| height > *newest)
                        {
                            candidate = Some((height, package.root().to_path_buf()));
                        }
                        continue;
                    }
                    self.packages.push(served);
                }
                Some(_) => {}
                // A restart can fall between directory publication and the database write.
                None => {
                    if let PackageSource::Export(package) = &served.package {
                        self.waiting.push(package.root().to_path_buf());
                    }
                }
            }
        }
        if let Some((height, path)) = candidate
            && self
                .retention_package()
                .is_none_or(|(head, _)| height > head.height())
        {
            self.waiting.insert(0, path);
        }
        Ok(self)
    }

    /// Returns only the exact range bound by the request descriptor.
    pub(crate) fn respond(&self, request: BootstrapRequest) -> BootstrapResponse {
        match request {
            BootstrapRequest::Offer(request) => self.package_for_request(request).map_or(
                BootstrapResponse::Reject(if self.metadata_deferred {
                    BootstrapReject::Busy
                } else {
                    BootstrapReject::Unavailable
                }),
                |package| BootstrapResponse::Offer(package.offer.clone()),
            ),
            BootstrapRequest::Artifact(request) => self.respond_artifact(request),
            BootstrapRequest::SnapshotBridge(request) => {
                let stored;
                let bridge = match self.bridge_for_request(request) {
                    Some(bridge) => Some(bridge),
                    None => {
                        stored = self.stored_bridge_after(request.source_head());
                        stored.as_ref()
                    }
                };
                bridge.map_or(
                    BootstrapResponse::Reject(BootstrapReject::Unavailable),
                    |bridge| {
                        Self::bridge_chunk(bridge, request).map_or(
                            BootstrapResponse::Reject(BootstrapReject::InvalidRequest),
                            BootstrapResponse::SnapshotBridge,
                        )
                    },
                )
            }
            BootstrapRequest::SnapshotBridgeOffers(request) => {
                if !self.matches_bridge_offer_network(request) {
                    BootstrapResponse::Reject(BootstrapReject::InvalidRequest)
                } else {
                    self.bridge_offers(request).map_or(
                        BootstrapResponse::Reject(BootstrapReject::Unavailable),
                        BootstrapResponse::SnapshotBridgeOffers,
                    )
                }
            }
        }
    }

    fn respond_artifact(&self, request: BootstrapArtifactRequest) -> BootstrapResponse {
        let Some(package) = self.package_for_artifact(request) else {
            // A previously advertised package may have been retired. Its absence must not
            // quarantine an honest provider that now serves a newer package.
            let known = self.packages.iter().any(|held| {
                held.offer.package_id() == request.package_id()
                    && !held.failed.load(Ordering::Acquire)
            });
            return BootstrapResponse::Reject(if self.metadata_deferred {
                BootstrapReject::Busy
            } else if known {
                BootstrapReject::InvalidRequest
            } else {
                BootstrapReject::Unavailable
            });
        };
        match Self::artifact_chunk(package, request) {
            Ok(chunk) => BootstrapResponse::Artifact(chunk),
            Err(local_failure) => {
                if local_failure
                    && !package.failed.swap(true, Ordering::AcqRel)
                    && let Some(chain) = &self.stored_bridges
                    && let Err(error) = chain.store().reject_retention_provider(
                        package.target.height(),
                        package.package.manifest_commitment(),
                    )
                {
                    tracing::error!(%error, "failed to persist unusable snapshot package");
                }
                BootstrapResponse::Reject(BootstrapReject::InvalidRequest)
            }
        }
    }

    fn insert(
        &mut self,
        package: ServedBootstrapPackage,
    ) -> Result<(), BootstrapPackageResponderError> {
        if let Some(existing) = self
            .packages
            .iter()
            .find(|existing| existing.request == package.request)
        {
            return if existing.offer == package.offer {
                Ok(())
            } else {
                Err(BootstrapPackageResponderError::ConflictingCheckpoint)
            };
        }
        if self.packages.len() >= MAX_BOOTSTRAP_PACKAGES {
            return Err(BootstrapPackageResponderError::RegistryFull);
        }
        self.packages.push(package);
        Ok(())
    }

    fn insert_bridge(
        &mut self,
        bridge: ServedBootstrapBridge,
    ) -> Result<(), BootstrapPackageResponderError> {
        if let Some(existing) = self
            .bridges
            .iter()
            .find(|existing| same_bridge_binding(existing.request, bridge.request))
        {
            return if existing.bytes == bridge.bytes {
                Ok(())
            } else {
                Err(BootstrapPackageResponderError::ConflictingBridge)
            };
        }
        if self.bridges.len() >= MAX_BOOTSTRAP_BRIDGES {
            return Err(BootstrapPackageResponderError::BridgeRegistryFull);
        }
        let updated_bytes = self
            .bridge_bytes
            .checked_add(bridge.bytes.len())
            .ok_or(BootstrapPackageResponderError::BridgeRegistryBytes)?;
        if updated_bytes > MAX_BOOTSTRAP_BRIDGE_REGISTRY_BYTES {
            return Err(BootstrapPackageResponderError::BridgeRegistryBytes);
        }
        self.bridge_bytes = updated_bytes;
        self.bridges.push(bridge);
        Ok(())
    }

    fn package_for_request(
        &self,
        request: BootstrapOfferRequest,
    ) -> Option<&ServedBootstrapPackage> {
        self.packages
            .iter()
            .find(|package| package.request == request && !package.failed.load(Ordering::Acquire))
    }

    fn package_for_artifact(
        &self,
        request: BootstrapArtifactRequest,
    ) -> Option<&ServedBootstrapPackage> {
        self.packages.iter().find(|package| {
            !package.failed.load(Ordering::Acquire) && request.require_offer(&package.offer).is_ok()
        })
    }

    fn bridge_for_request(
        &self,
        request: BootstrapSnapshotBridgeRequest,
    ) -> Option<&ServedBootstrapBridge> {
        self.bridges
            .iter()
            .find(|bridge| same_bridge_binding(bridge.request, request))
    }

    fn matches_bridge_offer_network(&self, request: BootstrapSnapshotBridgeOffersRequest) -> bool {
        self.network.is_some_and(|network| {
            network.chain_id == request.chain_id() && network.genesis_id == request.genesis_id()
        })
    }

    fn bridge_offers(
        &self,
        request: BootstrapSnapshotBridgeOffersRequest,
    ) -> Option<BootstrapSnapshotBridgeOffers> {
        let stored = self
            .bridges
            .iter()
            .all(|bridge| bridge.request.source_head() != request.source_head())
            .then(|| self.stored_bridge_after(request.source_head()))
            .flatten();
        let mut offers = self
            .bridges
            .iter()
            .chain(stored.as_ref())
            .filter(|bridge| bridge.request.source_head() == request.source_head())
            .map(|bridge| {
                BootstrapSnapshotBridgeOffer::new(
                    bridge.request.target_head(),
                    bridge.request.commitment(),
                    bridge.request.encoded_bytes(),
                )
            })
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        offers.sort_unstable_by(|left, right| {
            compare_snapshot_bridge_descriptors(
                left.target_head(),
                left.commitment(),
                left.encoded_bytes(),
                right.target_head(),
                right.commitment(),
                right.encoded_bytes(),
            )
        });
        offers.truncate(usize::from(request.maximum_offers()));
        if offers.is_empty() {
            tracing::debug!(
                height = request.source_head().height(),
                held = self.bridges.len(),
                stored = self.stored_bridges.is_some(),
                "no snapshot bridge to offer from this head"
            );
        }
        BootstrapSnapshotBridgeOffers::new(request, offers).ok()
    }

    fn artifact_chunk(
        package: &ServedBootstrapPackage,
        request: BootstrapArtifactRequest,
    ) -> Result<BootstrapArtifactChunk, bool> {
        request.require_offer(&package.offer).map_err(|_| false)?;
        if !request
            .offset()
            .is_multiple_of(super::bootstrap_wire::MAX_BOOTSTRAP_CHUNK_BYTES as u64)
        {
            return Err(false);
        }
        let offset = usize::try_from(request.offset()).map_err(|_| false)?;
        let length = request.expected_chunk_bytes().map_err(|_| false)?;
        let chunk = match request.artifact() {
            BootstrapArtifact::Manifest => {
                Self::range(package.package.manifest_bytes(), offset, length).map_err(|_| false)?
            }
            BootstrapArtifact::Continuation => package
                .package
                .continuation_bytes()
                .range(offset as u64, length)
                .map_err(|_| true)?,
            BootstrapArtifact::Segment { namespace, index } => {
                let descriptor = package
                    .package
                    .manifest()
                    .segment(namespace, index)
                    .ok_or(false)?;
                request.require_segment(descriptor).map_err(|_| false)?;
                let PackageSource::Export(export) = &package.package else {
                    return package
                        .package
                        .imported_chunk(request, descriptor, offset, length);
                };
                let mut checked = package.delivered_segments.lock().map_err(|_| true)?;
                let fresh = checked
                    .get(&descriptor.segment_root())
                    .is_some_and(|when| when.elapsed() < Duration::from_secs(60));
                if !fresh {
                    let segment = export.load_segment(descriptor).map_err(|_| true)?;
                    let chunk = Self::range(segment.bytes(), offset, length).map_err(|_| false)?;
                    if checked.len() >= 1_024 {
                        checked.clear();
                    }
                    checked.insert(descriptor.segment_root(), Instant::now());
                    chunk
                } else {
                    drop(checked);
                    export
                        .load_segment_range(
                            descriptor,
                            request.offset(),
                            u64::try_from(length).map_err(|_| false)?,
                        )
                        .map_err(|_| true)?
                }
            }
        };
        BootstrapArtifactChunk::new(request, chunk).map_err(|_| false)
    }

    fn range(bytes: &[u8], offset: usize, length: usize) -> Result<Vec<u8>, ()> {
        let end = offset.checked_add(length).ok_or(())?;
        Ok(bytes.get(offset..end).ok_or(())?.to_vec())
    }

    fn bridge_chunk(
        bridge: &ServedBootstrapBridge,
        request: BootstrapSnapshotBridgeRequest,
    ) -> Result<BootstrapSnapshotBridgeChunk, ()> {
        if !same_bridge_binding(bridge.request, request)
            || request.encoded_bytes() != u64::try_from(bridge.bytes.len()).map_err(|_| ())?
        {
            return Err(());
        }
        let offset = usize::try_from(request.offset()).map_err(|_| ())?;
        let length = request.expected_chunk_bytes().map_err(|_| ())?;
        let chunk =
            BootstrapSnapshotBridgeChunk::new(request, Self::range(&bridge.bytes, offset, length)?)
                .map_err(|_| ())?;
        chunk.require_request(request).map_err(|_| ())?;
        debug_assert_eq!(chunk.bytes().len(), length);
        Ok(chunk)
    }
}

fn same_bridge_binding(
    left: BootstrapSnapshotBridgeRequest,
    right: BootstrapSnapshotBridgeRequest,
) -> bool {
    left.source_head() == right.source_head()
        && left.target_head() == right.target_head()
        && left.commitment() == right.commitment()
        && left.encoded_bytes() == right.encoded_bytes()
}

#[cfg(test)]
mod tests;
