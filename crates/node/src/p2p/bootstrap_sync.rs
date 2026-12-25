use super::bootstrap_wire::{
    BootstrapArtifact, BootstrapArtifactDescriptor, BootstrapArtifactRequest, BootstrapOffer,
    BootstrapOfferRequest, BootstrapRequest, BootstrapResponse, BootstrapWireError,
    MAX_BOOTSTRAP_CHUNK_BYTES, bootstrap_artifact_commitment, bootstrap_checkpoint_id,
};
use super::{
    bootstrap_client::{
        BootstrapResumeBinding, BootstrapResumeError, BootstrapResumeStage, WalkedBridges,
    },
    persistence_mask::load_or_create_persistence_mask_key,
    swarm::BOOTSTRAP_CHUNK_REFILL,
};
use crate::{
    StorageConfig,
    chain::bootstrap::{ChainStoreSession, StagedSnapshotRecovery},
};
use futures_util::{
    future::BoxFuture,
    stream::{self, FuturesUnordered, StreamExt},
};
use libp2p::PeerId;
use std::{path::Path, sync::Arc, time::Duration};
use tenrai_traidag::{
    ActiveCommittee, FinalizedHead, GenesisState, RuleSchedule, SegmentDescriptor, SnapshotSegment,
    SnapshotSemanticLimits, StateSnapshotManifest, TrustedFinalizedCheckpoint,
    VerifiedSnapshotAnchor, VerifiedSnapshotAnchorError, require_snapshot_target,
};
use tenrai_traidag_storage::{
    BootstrapBundlePackageError, BootstrapBundlePackageLimits, BootstrapBundlePackageMetadata,
    LocalMaskedBootstrapBundlePackage, LocalMaskedBootstrapBundlePackageError,
    LocalMaskedBootstrapBundlePackageStaging, LocalMaskedBootstrapBundlePackageStagingError,
    LocalMaskedBootstrapBundlePackageStagingOpen,
};
use thiserror::Error;

mod download;

pub(crate) const MAX_BOOTSTRAP_PEERS: usize = 8;
pub(crate) const MAX_PINNED_BOOTSTRAP_PEERS: usize = 48;
const MAX_CONCURRENT_OFFER_REQUESTS: usize = MAX_BOOTSTRAP_PEERS;
/// How long a look for peers that offer a package waits for the others once one answered.
const OFFER_PROBE_GRACE: Duration = Duration::from_secs(2);
const MAX_ARTIFACT_PROVIDER_ATTEMPTS: usize = MAX_BOOTSTRAP_PEERS;
const SEGMENT_CHUNKS: usize =
    (tenrai_traidag::MAX_SNAPSHOT_SEGMENT_BYTES as usize).div_ceil(MAX_BOOTSTRAP_CHUNK_BYTES);
const MAX_BUSY_RETRY_ROUNDS: usize = 6;
const BUSY_RETRY_DELAYS: [Duration; MAX_BUSY_RETRY_ROUNDS] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
    Duration::from_secs(16),
    Duration::from_secs(30),
];
/// A provider that answers busy because this node spent its budget serves the next chunk once the
/// budget bought it again, so a chunk waits that long before it asks again. One whose connection
/// broke gets the same rounds: the next request dials it again, and what came before stays.
const CHUNK_BUSY_RETRY_DELAYS: [Duration; MAX_BUSY_RETRY_ROUNDS] = [
    BOOTSTRAP_CHUNK_REFILL,
    BOOTSTRAP_CHUNK_REFILL,
    Duration::from_secs(4),
    Duration::from_secs(8),
    Duration::from_secs(16),
    Duration::from_secs(30),
];

/// Refuses a segment write without invalidating an incomplete resumable package.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("snapshot recovery requires disk headroom before a segment write")]
pub(crate) struct BootstrapSegmentAdmissionError;

/// Checks whether one verified segment may be durably staged.
pub(crate) trait BootstrapSegmentAdmission {
    fn admit_segment(
        &mut self,
        descriptor: SegmentDescriptor,
    ) -> Result<(), BootstrapSegmentAdmissionError>;

    fn admit_continuation(&mut self, _bytes: u64) -> Result<(), BootstrapSegmentAdmissionError> {
        Ok(())
    }

    /// Called only after the manifest-bound local segment was verified and durably written.
    fn verified_segment(&mut self, _: SegmentDescriptor) {}

    /// Called once the manifest is known, before the rest of the package downloads.
    fn admit_package(
        &mut self,
        _package: u64,
        _present: u64,
    ) -> Result<(), crate::SnapshotRoomError> {
        Ok(())
    }
}

impl<F> BootstrapSegmentAdmission for F
where
    F: FnMut(SegmentDescriptor) -> Result<(), BootstrapSegmentAdmissionError>,
{
    fn admit_segment(
        &mut self,
        descriptor: SegmentDescriptor,
    ) -> Result<(), BootstrapSegmentAdmissionError> {
        self(descriptor)
    }
}

#[cfg(test)]
struct AllowBootstrapSegmentWrites;

#[cfg(test)]
impl BootstrapSegmentAdmission for AllowBootstrapSegmentWrites {
    fn admit_segment(
        &mut self,
        _: SegmentDescriptor,
    ) -> Result<(), BootstrapSegmentAdmissionError> {
        Ok(())
    }
}

/// Transport failures are retried against another authenticated peer.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub(crate) enum BootstrapTransportError {
    #[error("bootstrap peer is unavailable")]
    Unavailable,
    #[error("bootstrap peer does not hold the requested artifact")]
    NotHeld,
    #[error("bootstrap peer is busy")]
    Busy,
    #[error("bootstrap peer rejected the request")]
    Rejected,
}

/// Thin adapter for the dedicated bootstrap request-response lane.
pub(crate) trait BootstrapTransport {
    fn request<'a>(
        &'a self,
        peer: PeerId,
        request: BootstrapRequest,
    ) -> BoxFuture<'a, Result<BootstrapResponse, BootstrapTransportError>>;

    /// How long until one of `peers` may be asked again after a failure; zero when none waits.
    fn ready_in(&self, _peers: &[PeerId]) -> Duration {
        Duration::ZERO
    }
}

/// Inputs which are fixed before a snapshot is requested from any peer. A recovery keeps one per
/// peer, and clones share what is large.
#[derive(Clone)]
pub(crate) struct PeerBootstrapTarget {
    rules: RuleSchedule,
    genesis: Arc<GenesisState>,
    checkpoint: TrustedFinalizedCheckpoint,
    verified_anchor: Option<VerifiedSnapshotAnchor>,
    /// The committees that finalized the epoch ends on the bridge to the target.
    committees: Arc<[ActiveCommittee]>,
    package_limits: BootstrapBundlePackageLimits,
    semantic_limits: SnapshotSemanticLimits,
}

#[derive(Clone, Copy)]
struct WantedArtifact {
    artifact: BootstrapArtifact,
    descriptor: BootstrapArtifactDescriptor,
    local_limit: u64,
}

/// A complete package that has not changed the active local database.
pub(crate) struct PeerBootstrapRecovery {
    package: LocalMaskedBootstrapBundlePackage,
    rules: RuleSchedule,
    genesis: Arc<GenesisState>,
    checkpoint: TrustedFinalizedCheckpoint,
    verified_anchor: Option<VerifiedSnapshotAnchor>,
    committees: Arc<[ActiveCommittee]>,
    semantic_limits: SnapshotSemanticLimits,
    walked: Option<WalkedBridges>,
    source_peers: Vec<PeerId>,
}

#[derive(Debug, Error)]
pub(crate) enum PeerBootstrapError {
    #[error("peer bootstrap needs at least one authenticated peer")]
    NoPeers,
    #[error("peer bootstrap accepts at most {MAX_BOOTSTRAP_PEERS} peers per attempt")]
    PeerLimit,
    #[error("no peer offered a package for the pinned checkpoint")]
    NoOffer,
    #[error("bootstrap artifact {artifact:?} exceeds this node's local byte limit")]
    ArtifactLimit { artifact: BootstrapArtifact },
    #[error("bootstrap artifact {artifact:?} was unavailable from every eligible peer")]
    ArtifactUnavailable { artifact: BootstrapArtifact },
    #[error("bootstrap artifact {artifact:?} did not match its commitment")]
    ArtifactCommitment { artifact: BootstrapArtifact },
    #[error("bootstrap offer total does not match the completed package")]
    PackageTotal,
    #[error("cannot prepare the local bootstrap cache mask key: {source}")]
    PersistenceMask { source: std::io::Error },
    #[error(transparent)]
    Admission(#[from] BootstrapSegmentAdmissionError),
    #[error(transparent)]
    Room(#[from] crate::SnapshotRoomError),
    #[error(transparent)]
    Resume(#[from] BootstrapResumeError),
    #[error(transparent)]
    Wire(#[from] BootstrapWireError),
    #[error(transparent)]
    Package(#[from] BootstrapBundlePackageError),
    #[error(transparent)]
    LocalStaging(#[from] LocalMaskedBootstrapBundlePackageStagingError),
    #[error(transparent)]
    LocalPackage(#[from] LocalMaskedBootstrapBundlePackageError),
    #[error(transparent)]
    Target(#[from] tenrai_traidag::SnapshotTargetError),
}

#[derive(Debug, Error)]
pub(crate) enum PeerBootstrapInstallError {
    #[error("bootstrap recovery does not match the reserved chain session")]
    SessionTarget,
    #[error(transparent)]
    LocalPackage(#[from] LocalMaskedBootstrapBundlePackageError),
    #[error(transparent)]
    Chain(#[from] crate::ChainStoreError),
    #[error(transparent)]
    VerifiedAnchor(#[from] VerifiedSnapshotAnchorError),
    #[error(transparent)]
    Target(#[from] tenrai_traidag::SnapshotTargetError),
}

#[derive(Clone)]
pub(crate) struct PeerBootstrapController {
    target: PeerBootstrapTarget,
}

#[derive(Clone)]
struct OfferedPackage {
    offer: BootstrapOffer,
    peers: Vec<PeerId>,
    busy_peers: Vec<PeerId>,
}

struct ArtifactProviders {
    ready: Vec<PeerId>,
    deferred_busy: Vec<PeerId>,
    /// The chunks of one artifact come from all ready providers at once until an artifact
    /// assembled that way fails its check; which provider sent the bad chunk is not known, so
    /// from then on each artifact comes from one provider at a time.
    parallel: bool,
}

impl ArtifactProviders {
    fn from_offer(offer: &OfferedPackage) -> Self {
        Self {
            ready: offer.peers.clone(),
            deferred_busy: offer.busy_peers.clone(),
            parallel: true,
        }
    }

    fn add_ready(&mut self, peer: PeerId) -> bool {
        if self.ready.contains(&peer) {
            return false;
        }
        self.ready.push(peer);
        true
    }
}

impl PeerBootstrapTarget {
    pub(crate) fn checkpoint_id(&self) -> tenrai_primitives::Hash384 {
        bootstrap_checkpoint_id(self.checkpoint)
    }

    pub(crate) const fn snapshot_head(&self) -> FinalizedHead {
        match self.verified_anchor {
            Some(anchor) => anchor.head(),
            None => self.checkpoint.head(),
        }
    }

    pub(crate) fn new(
        rules: RuleSchedule,
        genesis: GenesisState,
        checkpoint: TrustedFinalizedCheckpoint,
        package_limits: BootstrapBundlePackageLimits,
        semantic_limits: SnapshotSemanticLimits,
    ) -> Self {
        Self {
            rules,
            genesis: Arc::new(genesis),
            checkpoint,
            verified_anchor: None,
            committees: Arc::default(),
            package_limits,
            semantic_limits,
        }
    }

    /// Builds a package target from a bridge already verified against local state.
    pub(crate) fn from_verified_snapshot_anchor(
        rules: RuleSchedule,
        genesis: GenesisState,
        anchor: VerifiedSnapshotAnchor,
        committees: Vec<ActiveCommittee>,
        package_limits: BootstrapBundlePackageLimits,
        semantic_limits: SnapshotSemanticLimits,
    ) -> Self {
        Self {
            rules,
            genesis: Arc::new(genesis),
            checkpoint: anchor.trusted_checkpoint(),
            verified_anchor: Some(anchor),
            committees: committees.into(),
            package_limits,
            semantic_limits,
        }
    }
}

impl PeerBootstrapRecovery {
    pub(crate) fn source_peers(&self) -> &[PeerId] {
        &self.source_peers
    }

    pub(crate) fn physical_bytes(&self) -> u64 {
        self.package.physical_bytes()
    }

    #[cfg(test)]
    pub(crate) fn package_root(&self) -> &Path {
        self.package.root()
    }

    /// The store this package becomes takes the bridges the walk to it passed.
    pub(crate) fn with_walked_bridges(mut self, walked: WalkedBridges) -> Self {
        self.walked = Some(walked);
        self
    }

    /// Installs a package into an inactive slot for certified tail recovery.
    #[cfg(test)]
    pub(crate) fn stage_into_session(
        self,
        mut session: ChainStoreSession,
        storage_config: StorageConfig,
    ) -> Result<StagedSnapshotRecovery, PeerBootstrapInstallError> {
        self.stage_into_session_with_active_store_policy(&mut session, storage_config, false)
    }

    /// A failed semantic check keeps the directory lease for another authenticated target.
    pub(crate) fn stage_bootstrap_attempt(
        self,
        session: &mut ChainStoreSession,
        storage_config: StorageConfig,
        preserve_active_store: bool,
    ) -> Result<StagedSnapshotRecovery, PeerBootstrapInstallError> {
        self.stage_into_session_with_active_store_policy(
            session,
            storage_config,
            preserve_active_store,
        )
    }

    fn stage_into_session_with_active_store_policy(
        self,
        session: &mut ChainStoreSession,
        storage_config: StorageConfig,
        preserve_active_store: bool,
    ) -> Result<StagedSnapshotRecovery, PeerBootstrapInstallError> {
        let Self {
            package,
            rules,
            genesis,
            checkpoint,
            verified_anchor,
            committees,
            semantic_limits,
            walked,
            source_peers: _,
        } = self;
        if !session.matches_target(rules, &genesis) {
            package
                .discard()
                .map_err(PeerBootstrapInstallError::LocalPackage)?;
            return Err(PeerBootstrapInstallError::SessionTarget);
        }
        if let Some(anchor) = verified_anchor
            && let Err(error) =
                require_snapshot_target(anchor.trusted_checkpoint(), package.manifest())
        {
            package
                .discard()
                .map_err(PeerBootstrapInstallError::LocalPackage)?;
            return Err(error.into());
        }
        if preserve_active_store {
            Ok(
                session.stage_local_masked_peer_snapshot_package_preserving_active_store(
                    storage_config,
                    package,
                    checkpoint,
                    &committees,
                    semantic_limits,
                    walked,
                )?,
            )
        } else {
            Ok(session.stage_local_masked_peer_snapshot_package(
                storage_config,
                package,
                checkpoint,
                &committees,
                semantic_limits,
                walked,
            )?)
        }
    }
}
