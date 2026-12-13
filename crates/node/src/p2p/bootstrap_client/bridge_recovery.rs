use super::super::{
    bootstrap_sync::{
        BootstrapTransport, BootstrapTransportError, MAX_BOOTSTRAP_PEERS, PeerBootstrapTarget,
    },
    bootstrap_wire::{
        BootstrapReject, BootstrapRequest, BootstrapResponse, BootstrapSnapshotBridgeOffersRequest,
        BootstrapSnapshotBridgeRequest, BootstrapWireError, MAX_BOOTSTRAP_BRIDGE_OFFERS,
        compare_snapshot_bridge_descriptors,
    },
};
use super::bridge_stage::{SnapshotBridgeStage, SnapshotBridgeStageError};
use futures_util::{
    future::{BoxFuture, FutureExt},
    stream::{FuturesUnordered, StreamExt},
};
use std::{collections::VecDeque, path::Path, time::Duration};
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    ActiveCommittee, CertifiedSnapshotBridge, CertifiedSnapshotBridgeError,
    CertifiedSnapshotBridgeLimits, FinalizedHead, GenesisDescriptor, GenesisState, RuleSchedule,
    SnapshotSemanticLimits, TrustedFinalizedCheckpoint, TrustedGenesisFinalityBundle,
    TrustedGenesisFinalityBundleError, VerifiedSnapshotAnchor,
    compiled_trusted_genesis_finality_bundle,
};
use tenrai_traidag_storage::{
    BootstrapBundlePackageLimits, CertifiedSnapshotBridgeStoreError, TraiDagStore,
    VerifiedStoredSnapshotBridge, certified_snapshot_bridge_record_commitment,
};
use thiserror::Error;

mod replay;
use replay::*;

const BUSY_RETRY_DELAYS: [Duration; 6] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
    Duration::from_secs(16),
    Duration::from_secs(30),
];
const BRIDGE_REQUEST_TIMEOUT: Duration = Duration::from_secs(45);
const BRIDGE_HEDGE_DELAY: Duration = Duration::from_secs(5);
/// Bound the wait for further bridge offers at each epoch boundary.
const BRIDGE_OFFER_GRACE: Duration = Duration::from_secs(2);
const MAX_BRIDGE_VERIFICATION_ATTEMPTS: usize = MAX_BOOTSTRAP_PEERS;
const MAX_TRANSIENT_PROVIDER_FAILURES: u8 = 2;

/// Refuses a bridge download before its staging slot is opened.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("snapshot bridge recovery requires disk headroom before staging")]
pub(crate) struct SnapshotBridgeAdmissionError;

/// Checks whether one exact bridge descriptor may be durably staged.
pub(crate) trait SnapshotBridgeAdmission {
    fn admit_bridge(
        &mut self,
        descriptor: BootstrapSnapshotBridgeRequest,
    ) -> Result<(), SnapshotBridgeAdmissionError>;

    fn release_bridge(&mut self, descriptor: BootstrapSnapshotBridgeRequest);
}

/// A local source that has already passed the finality verifier.
///
/// The height-zero variant is unconstructable outside this module. It is created only after the
/// local opening exactly matches this build's compiled mainnet genesis bundle.
#[derive(Clone, Copy)]
pub(crate) struct CompiledGenesisBridgeSource(VerifiedSnapshotAnchor);

#[derive(Clone, Copy)]
pub(crate) enum SnapshotBridgeSource {
    Genesis(CompiledGenesisBridgeSource),
    Checkpoint(TrustedFinalizedCheckpoint),
    Anchor(VerifiedSnapshotAnchor),
}

impl SnapshotBridgeSource {
    /// Returns the sole height-zero source accepted by bridge recovery.
    ///
    /// A peer cannot supply this value: the embedded bundle of the local network, schedule,
    /// descriptor, and state commitment must all agree with the local opening.
    pub(crate) fn compiled_genesis(
        rules: RuleSchedule,
        genesis: &GenesisState,
    ) -> Result<Self, SnapshotBridgeRecoveryError> {
        let (descriptor, state) = (genesis.descriptor(), genesis.bundle().state());
        let open = |bundle: TrustedGenesisFinalityBundle| {
            bundle.verified_local_opening(rules, descriptor, descriptor.finalized_head(), state)
        };
        let anchor = compiled_trusted_genesis_finality_bundle(descriptor.network())
            .or_else(|error| {
                TrustedGenesisFinalityBundle::of_test_network(rules, descriptor, state).ok_or(error)
            })
            .and_then(&open);
        #[cfg(test)]
        let anchor = anchor.or_else(|error| {
            if test_roots::trusted(descriptor.genesis_id()) {
                open(TrustedGenesisFinalityBundle::for_test(
                    rules, descriptor, state,
                ))
            } else {
                Err(error)
            }
        });
        let anchor = anchor.map_err(|error| match error {
            TrustedGenesisFinalityBundleError::LocalOpeningMismatch => {
                SnapshotBridgeRecoveryError::CompiledGenesisMismatch
            }
            error => SnapshotBridgeRecoveryError::TrustedGenesis(error),
        })?;
        Ok(Self::Genesis(CompiledGenesisBridgeSource(anchor)))
    }

    fn genesis_id(self) -> Hash384 {
        match self {
            Self::Genesis(source) => source.0.genesis_id(),
            Self::Checkpoint(checkpoint) => checkpoint.genesis_id(),
            Self::Anchor(anchor) => anchor.genesis_id(),
        }
    }

    pub(crate) const fn head(self) -> FinalizedHead {
        match self {
            Self::Genesis(source) => source.0.head(),
            Self::Checkpoint(checkpoint) => checkpoint.head(),
            Self::Anchor(anchor) => anchor.head(),
        }
    }

    const fn is_compiled_genesis(self) -> bool {
        matches!(self, Self::Genesis(_))
    }

    /// Stores a link that continues from this source, checked on its way in.
    pub(super) fn store_on(
        self,
        store: &TraiDagStore,
        rules: RuleSchedule,
        genesis: GenesisDescriptor,
        bridge: &CertifiedSnapshotBridge,
        limits: CertifiedSnapshotBridgeLimits,
    ) -> Result<VerifiedStoredSnapshotBridge, CertifiedSnapshotBridgeStoreError> {
        match self {
            Self::Genesis(source) => store.store_certified_snapshot_bridge_from_anchor(
                genesis, rules, source.0, bridge, limits,
            ),
            Self::Checkpoint(checkpoint) => store.store_certified_snapshot_bridge_from_checkpoint(
                genesis, rules, checkpoint, bridge, limits,
            ),
            Self::Anchor(anchor) => store.store_certified_snapshot_bridge_from_anchor(
                genesis, rules, anchor, bridge, limits,
            ),
        }
    }

    pub(crate) fn verify(
        self,
        rules: RuleSchedule,
        genesis: GenesisDescriptor,
        bridge: &CertifiedSnapshotBridge,
        limits: CertifiedSnapshotBridgeLimits,
    ) -> Result<(VerifiedSnapshotAnchor, Vec<ActiveCommittee>), CertifiedSnapshotBridgeError> {
        match self {
            Self::Genesis(source) => {
                bridge.verify_committees_from_anchor(rules, genesis, source.0, limits)
            }
            Self::Checkpoint(checkpoint) => {
                bridge.verify_committees_from_checkpoint(rules, genesis, checkpoint, limits)
            }
            Self::Anchor(anchor) => {
                bridge.verify_committees_from_anchor(rules, genesis, anchor, limits)
            }
        }
    }
}

/// Fetches one bounded bridge from authenticated peers without trusting their hint.
#[derive(Clone, Copy)]
pub(crate) struct SnapshotBridgeRecoveryCoordinator {
    rules: RuleSchedule,
    genesis: GenesisDescriptor,
    source: SnapshotBridgeSource,
    limits: CertifiedSnapshotBridgeLimits,
}

/// A bridge result that can seed the existing checkpoint-bound package recovery.
#[derive(Clone)]
pub(crate) struct VerifiedSnapshotBridgeRecovery {
    rules: RuleSchedule,
    genesis: GenesisDescriptor,
    anchor: VerifiedSnapshotAnchor,
    /// The committees that finalized the bridge's epoch ends, which check the package.
    committees: Vec<ActiveCommittee>,
    /// The bridge as it was checked, until the walk keeps it.
    encoded: Vec<u8>,
}

#[derive(Debug, Error)]
pub(crate) enum SnapshotBridgeRecoveryError {
    #[error("snapshot bridge source does not match the local network identity")]
    SourceIdentity,
    #[error("the local opening does not match this build's compiled mainnet genesis bundle")]
    CompiledGenesisMismatch,
    #[error("snapshot bridge request does not begin at the local trusted source")]
    SourceMismatch,
    #[error("snapshot bridge has an unsupported authenticated peer count")]
    PeerLimit,
    #[error("no authenticated peer supplied the requested snapshot bridge")]
    Unavailable,
    /// No peer answered at all: each could not be reached, was busy or did not answer in time.
    #[error("no authenticated peer answered for a snapshot bridge")]
    Unreachable,
    #[error("snapshot bridge bytes do not match the requested commitment")]
    Commitment,
    #[error("snapshot bridge bytes are not canonically encoded")]
    NonCanonical,
    #[error("the supplied genesis state does not match the verified bridge")]
    GenesisState,
    #[error(transparent)]
    Admission(#[from] SnapshotBridgeAdmissionError),
    #[error(transparent)]
    Wire(#[from] BootstrapWireError),
    #[error(transparent)]
    Bridge(#[from] CertifiedSnapshotBridgeError),
    #[error(transparent)]
    Stage(#[from] SnapshotBridgeStageError),
    #[error(transparent)]
    TrustedGenesis(#[from] TrustedGenesisFinalityBundleError),
}

impl SnapshotBridgeRecoveryCoordinator {
    pub(crate) fn new(
        rules: RuleSchedule,
        genesis: GenesisDescriptor,
        source: SnapshotBridgeSource,
        limits: CertifiedSnapshotBridgeLimits,
    ) -> Result<Self, SnapshotBridgeRecoveryError> {
        let head = source.head();
        if source.genesis_id() != genesis.genesis_id()
            || head.chain_id() != genesis.chain_id()
            || !rules.expects(head.height(), head.rules())
            || head.pacing_slot() != head.height()
            || (source.is_compiled_genesis()
                && (head.height() != 0 || head != genesis.finalized_head()))
            || (!source.is_compiled_genesis() && head.height() == 0)
        {
            return Err(SnapshotBridgeRecoveryError::SourceIdentity);
        }
        Ok(Self {
            rules,
            genesis,
            source,
            limits,
        })
    }

    /// A single recovery session has at most 48 configured peers across bounded transport groups.
    pub(crate) async fn recover_best_from_pinned_with_admission<T, A>(
        &self,
        transport: &T,
        peers: &[libp2p::PeerId],
        data_dir: impl AsRef<Path>,
        admission: &mut A,
    ) -> Result<VerifiedSnapshotBridgeRecovery, SnapshotBridgeRecoveryError>
    where
        T: BootstrapTransport,
        A: SnapshotBridgeAdmission,
    {
        let peers = normalized_peers_with_limit(
            peers,
            crate::p2p::bootstrap_sync::MAX_PINNED_BOOTSTRAP_PEERS,
        )?;
        self.recover_best_from_normalized(transport, &peers, data_dir.as_ref(), admission)
            .await
    }

    async fn recover_best_from_normalized<T, A>(
        &self,
        transport: &T,
        peers: &[libp2p::PeerId],
        data_dir: &Path,
        admission: &mut A,
    ) -> Result<VerifiedSnapshotBridgeRecovery, SnapshotBridgeRecoveryError>
    where
        T: BootstrapTransport,
        A: SnapshotBridgeAdmission,
    {
        let staged = SnapshotBridgeStage::existing_request(data_dir)?;
        let mut last_error = None;
        if let Some(request) = staged.filter(|request| self.require_request(*request).is_ok()) {
            match self
                .recover_from_normalized_peers_with_admission(
                    transport, peers, data_dir, request, admission,
                )
                .await
            {
                Ok(recovery) => return Ok(recovery),
                Err(SnapshotBridgeRecoveryError::Unavailable) => {
                    last_error = Some(SnapshotBridgeRecoveryError::Unavailable);
                }
                Err(error @ SnapshotBridgeRecoveryError::SourceMismatch)
                | Err(error @ SnapshotBridgeRecoveryError::Commitment)
                | Err(error @ SnapshotBridgeRecoveryError::NonCanonical)
                | Err(error @ SnapshotBridgeRecoveryError::Bridge(_)) => {
                    last_error = Some(error);
                }
                Err(error) => return Err(error),
            }
        } else if let Some(request) = staged {
            Self::discard_stage_and_release(data_dir, request, admission)?;
        }
        let candidates = self
            .discover_from_normalized_peers(transport, peers)
            .await?;
        for candidate in candidates {
            if staged == Some(candidate.request) {
                continue;
            }
            match self
                .recover_from_normalized_peers_with_admission(
                    transport,
                    &candidate.peers,
                    data_dir.as_ref(),
                    candidate.request,
                    admission,
                )
                .await
            {
                Ok(recovery) => return Ok(recovery),
                Err(SnapshotBridgeRecoveryError::Unavailable) => {
                    last_error = Some(SnapshotBridgeRecoveryError::Unavailable);
                }
                Err(error @ SnapshotBridgeRecoveryError::SourceMismatch)
                | Err(error @ SnapshotBridgeRecoveryError::Commitment)
                | Err(error @ SnapshotBridgeRecoveryError::NonCanonical)
                | Err(error @ SnapshotBridgeRecoveryError::Bridge(_)) => {
                    last_error = Some(error);
                }
                Err(error) => return Err(error),
            }
        }
        Err(last_error.unwrap_or(SnapshotBridgeRecoveryError::Unavailable))
    }

    async fn recover_from_normalized_peers_with_admission<T, A>(
        &self,
        transport: &T,
        peers: &[libp2p::PeerId],
        data_dir: &Path,
        request: BootstrapSnapshotBridgeRequest,
        admission: &mut A,
    ) -> Result<VerifiedSnapshotBridgeRecovery, SnapshotBridgeRecoveryError>
    where
        T: BootstrapTransport,
        A: SnapshotBridgeAdmission,
    {
        self.require_request(request)?;
        self.discard_incompatible_stage(data_dir, request, admission)?;
        admission.admit_bridge(request)?;
        let mut providers = BridgeProviders::new(peers.to_vec());
        let mut stage = match SnapshotBridgeStage::prepare(data_dir, request) {
            Ok(stage) => stage,
            Err(error) => {
                Self::release_admission_after_failed_prepare(data_dir, request, admission);
                return Err(error.into());
            }
        };
        let mut verification_attempts = 0;
        let mut busy_attempts = 0;
        loop {
            match self
                .download_missing_bytes(transport, &mut providers, &mut stage, request)
                .await
            {
                Ok(()) => {}
                Err(SnapshotBridgeRecoveryError::Unavailable) => {
                    let Some(delay) = BUSY_RETRY_DELAYS.get(busy_attempts).copied() else {
                        Self::discard_unavailable_stage(&mut stage, request, admission)?;
                        return Err(SnapshotBridgeRecoveryError::Unavailable);
                    };
                    if !providers.reactivate_deferred() {
                        Self::discard_unavailable_stage(&mut stage, request, admission)?;
                        return Err(SnapshotBridgeRecoveryError::Unavailable);
                    }
                    busy_attempts += 1;
                    tokio::time::sleep(delay).await;
                    continue;
                }
                Err(error) => return Err(error),
            }
            busy_attempts = 0;
            match self.verify_stage(&stage, request) {
                Ok((anchor, committees, encoded)) => {
                    stage.discard()?;
                    admission.release_bridge(request);
                    return Ok(VerifiedSnapshotBridgeRecovery {
                        rules: self.rules,
                        genesis: self.genesis,
                        anchor,
                        committees,
                        encoded,
                    });
                }
                Err(error @ SnapshotBridgeRecoveryError::Commitment)
                | Err(error @ SnapshotBridgeRecoveryError::NonCanonical)
                | Err(error @ SnapshotBridgeRecoveryError::Bridge(_)) => {
                    stage.reset_payload()?;
                    verification_attempts += 1;
                    if verification_attempts == MAX_BRIDGE_VERIFICATION_ATTEMPTS {
                        stage.discard()?;
                        admission.release_bridge(request);
                        return Err(error);
                    }
                }
                Err(error @ SnapshotBridgeRecoveryError::SourceMismatch) => {
                    stage.discard()?;
                    admission.release_bridge(request);
                    return Err(error);
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn discard_incompatible_stage<A>(
        &self,
        data_dir: &Path,
        request: BootstrapSnapshotBridgeRequest,
        admission: &mut A,
    ) -> Result<(), SnapshotBridgeRecoveryError>
    where
        A: SnapshotBridgeAdmission,
    {
        let Some(staged) = SnapshotBridgeStage::existing_request(data_dir)? else {
            return Ok(());
        };
        if staged != request {
            Self::discard_stage_and_release(data_dir, staged, admission)?;
        }
        Ok(())
    }

    fn discard_stage_and_release<A>(
        data_dir: &Path,
        request: BootstrapSnapshotBridgeRequest,
        admission: &mut A,
    ) -> Result<(), SnapshotBridgeRecoveryError>
    where
        A: SnapshotBridgeAdmission,
    {
        if SnapshotBridgeStage::discard_matching(data_dir, request)? {
            admission.release_bridge(request);
        }
        Ok(())
    }

    fn release_admission_after_failed_prepare<A>(
        data_dir: &Path,
        request: BootstrapSnapshotBridgeRequest,
        admission: &mut A,
    ) where
        A: SnapshotBridgeAdmission,
    {
        let has_matching_stage = matches!(
            SnapshotBridgeStage::existing_request(data_dir),
            Ok(Some(staged)) if staged == request
        );
        if !has_matching_stage {
            admission.release_bridge(request);
        }
    }

    fn discard_unavailable_stage<A>(
        stage: &mut SnapshotBridgeStage,
        request: BootstrapSnapshotBridgeRequest,
        admission: &mut A,
    ) -> Result<(), SnapshotBridgeRecoveryError>
    where
        A: SnapshotBridgeAdmission,
    {
        stage.discard()?;
        admission.release_bridge(request);
        Ok(())
    }

    async fn discover_from_normalized_peers<T: BootstrapTransport>(
        &self,
        transport: &T,
        peers: &[libp2p::PeerId],
    ) -> Result<Vec<OfferedBridge>, SnapshotBridgeRecoveryError> {
        let descriptor = self.genesis;
        let query = BootstrapSnapshotBridgeOffersRequest::new(
            descriptor.chain_id(),
            descriptor.genesis_id(),
            self.source.head(),
            u8::try_from(MAX_BOOTSTRAP_BRIDGE_OFFERS)
                .expect("bootstrap bridge offer limit fits u8"),
        )?;
        request_bridge_offers(transport, peers, query).await
    }

    fn require_request(
        &self,
        request: BootstrapSnapshotBridgeRequest,
    ) -> Result<(), SnapshotBridgeRecoveryError> {
        if request.source_head() != self.source.head() {
            return Err(SnapshotBridgeRecoveryError::SourceMismatch);
        }
        if usize::try_from(request.encoded_bytes())
            .ok()
            .is_none_or(|bytes| bytes > self.limits.maximum_encoded_bytes())
        {
            return Err(SnapshotBridgeRecoveryError::Commitment);
        }
        Ok(())
    }

    async fn download_missing_bytes<T: BootstrapTransport>(
        &self,
        transport: &T,
        providers: &mut BridgeProviders,
        stage: &mut SnapshotBridgeStage,
        descriptor: BootstrapSnapshotBridgeRequest,
    ) -> Result<(), SnapshotBridgeRecoveryError> {
        let mut offset = stage.resume_offset(descriptor)?;
        while offset < descriptor.encoded_bytes() {
            let request = BootstrapSnapshotBridgeRequest::new(
                descriptor.source_head(),
                descriptor.target_head(),
                descriptor.commitment(),
                descriptor.encoded_bytes(),
                offset,
            )?;
            let bytes = request_bridge_chunk(transport, providers, request).await?;
            stage.append(request, &bytes)?;
            offset = offset
                .checked_add(u64::try_from(bytes.len()).expect("bridge chunk length fits u64"))
                .ok_or(SnapshotBridgeRecoveryError::Commitment)?;
        }
        Ok(())
    }

    fn verify_stage(
        &self,
        stage: &SnapshotBridgeStage,
        request: BootstrapSnapshotBridgeRequest,
    ) -> Result<(VerifiedSnapshotAnchor, Vec<ActiveCommittee>, Vec<u8>), SnapshotBridgeRecoveryError>
    {
        let bytes = stage.read_complete(request)?;
        if certified_snapshot_bridge_record_commitment(&bytes) != request.commitment() {
            return Err(SnapshotBridgeRecoveryError::Commitment);
        }
        let bridge = CertifiedSnapshotBridge::decode(self.rules, &bytes, self.limits)?;
        drop(bytes);
        let canonical = bridge.encode(self.rules, self.limits)?;
        if certified_snapshot_bridge_record_commitment(&canonical) != request.commitment() {
            return Err(SnapshotBridgeRecoveryError::NonCanonical);
        }
        let (anchor, committees) =
            self.source
                .verify(self.rules, self.genesis, &bridge, self.limits)?;
        if anchor.head() != request.target_head() {
            return Err(SnapshotBridgeRecoveryError::SourceMismatch);
        }
        Ok((anchor, committees, canonical))
    }
}

/// Test chains have their own genesis; a test names those whose genesis is their root, as the
/// compiled one is for real chains.
#[cfg(test)]
pub(crate) mod test_roots;

#[cfg(test)]
#[path = "bridge_recovery_tests.rs"]
mod tests;
