//! The node's part in snapshot bridges: it signs each epoch end it finalized with its seats,
//! gathers the committee's signatures until they reach a quorum, rebuilds the bridges peers
//! serve from its own chain, and finds the next bridge it still lacks.

use super::{
    bootstrap_provider::{SnapshotProviderBridgeError, stored_link_source},
    host::HostError,
    wire::MAX_SNAPSHOT_BRIDGE_BYTES,
};
use crate::chain::bootstrap::{ChainStore, ChainStoreError};
use crate::chain::snapshot_bridges::{
    Gathered, SnapshotBridgeCollector, SnapshotBridgeGatherError,
};
use std::sync::{Mutex, MutexGuard};
use tenrai_traidag::{
    ActiveCommittee, CertifiedSnapshotBridge, CertifiedSnapshotBridgeError,
    CertifiedSnapshotBridgeLimits, CertifiedSnapshotBridgeLimitsError, FinalizedHead,
    SnapshotBridgeBody, SnapshotBridgeCertificate, SnapshotBridgeCertificateError,
    SnapshotBridgeSignature, TrustedGenesisFinalityBundle, VerifiedSnapshotAnchor,
    compiled_trusted_genesis_finality_bundle, next_snapshot_bridge_anchor_height,
};
use tenrai_traidag_storage::{CertifiedSnapshotBridgeKey, CertifiedSnapshotBridgeStoreError};
use thiserror::Error;
use tracing::debug;

#[derive(Debug, Error)]
pub(crate) enum SnapshotBridgeRelayError {
    #[error(transparent)]
    Gather(#[from] SnapshotBridgeGatherError),
    #[error(transparent)]
    Host(#[from] HostError),
    #[error(transparent)]
    Chain(#[from] ChainStoreError),
    #[error(transparent)]
    Store(#[from] CertifiedSnapshotBridgeStoreError),
    #[error("the served snapshot bridge is malformed: {0}")]
    Malformed(#[from] CertifiedSnapshotBridgeError),
    #[error("the served snapshot bridge covers another range than asked")]
    WrongRange,
    #[error("the served snapshot bridge holds no quorum")]
    NoQuorum,
    #[error("this node's own bridge signatures do not form a certificate: {0}")]
    Own(#[source] SnapshotBridgeCertificateError),
    #[error("the next epoch end is out of range: {0}")]
    Height(#[source] CertifiedSnapshotBridgeError),
    #[error(transparent)]
    Limits(#[from] CertifiedSnapshotBridgeLimitsError),
    #[error(transparent)]
    StoredLink(#[from] SnapshotProviderBridgeError),
    #[error("the snapshot bridge state lock is poisoned")]
    Poisoned,
}

impl SnapshotBridgeRelayError {
    /// Whether the peer that sent the signatures or the bridge is to blame.
    pub(crate) const fn is_peer_fault(&self) -> bool {
        match self {
            Self::Gather(error) => error.is_peer_fault(),
            Self::Malformed(_) | Self::WrongRange | Self::NoQuorum => true,
            Self::Host(_)
            | Self::Chain(_)
            | Self::Store(_)
            | Self::Own(_)
            | Self::Height(_)
            | Self::Limits(_)
            | Self::StoredLink(_)
            | Self::Poisoned => false,
        }
    }
}

/// The first bridge this node lacks although it finalized the epoch end the bridge reaches.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct MissingBridge {
    pub(crate) source: FinalizedHead,
    pub(crate) target: u64,
    /// No later epoch end is finalized here yet, so the committee may still be gathering it.
    pub(crate) latest: bool,
    pub(crate) recovery_probe: bool,
}

/// What one bridge step leaves for the swarm.
#[derive(Debug, Default)]
pub(crate) struct BridgeStep {
    /// Signatures checked here that go on to peers.
    pub(crate) forward: Vec<SnapshotBridgeCertificate>,
    pub(crate) missing: Option<MissingBridge>,
    /// Present only after a trusted-path certificate was verified, never a peer status claim.
    pub(crate) verified_tip: Option<FinalizedHead>,
    /// The current stored path frontier, also reported when no range was missing before work.
    pub(crate) stored_path_height: u64,
}

impl BridgeStep {
    /// A failed step may already have advanced the hub: report its frontier again on success.
    fn with_stored_path(mut self, state: &HubState) -> Self {
        self.stored_path_height = state.reached_by.map_or(0, |key| key.target_head().height());
        self
    }
}

#[derive(Default)]
struct HubState {
    collector: SnapshotBridgeCollector,
    /// The head the first missing bridge starts from, found once by walking the stored path.
    next_source: Option<FinalizedHead>,
    /// The stored link that reaches it.
    reached_by: Option<CertifiedSnapshotBridgeKey>,
    checked_tip: Option<FinalizedHead>,
    /// This node's own signatures of the range it waits for, sent again until the bridge exists.
    own: Option<SnapshotBridgeCertificate>,
}

pub(crate) struct SnapshotBridgeHub {
    genesis_anchor: VerifiedSnapshotAnchor,
    state: Mutex<HubState>,
}

impl SnapshotBridgeHub {
    /// `None` on a chain this build holds no genesis root for: no bridge path from it could be
    /// checked by anyone.
    pub(crate) fn open(chain: &ChainStore) -> Option<Self> {
        let genesis_anchor = genesis_anchor(chain);
        if genesis_anchor.is_none() {
            debug!("snapshot bridges are off: this build holds no genesis root for this chain");
        }
        Some(Self {
            genesis_anchor: genesis_anchor?,
            state: Mutex::default(),
        })
    }

    /// The trust root every bridge path starts from.
    pub(crate) const fn genesis_anchor(&self) -> VerifiedSnapshotAnchor {
        self.genesis_anchor
    }

    /// Takes signatures a peer sent.
    pub(crate) fn offer(
        &self,
        chain: &ChainStore,
        votes: SnapshotBridgeCertificate,
    ) -> Result<BridgeStep, SnapshotBridgeRelayError> {
        let mut state = self.lock()?;
        let mut step = BridgeStep::default();
        if let Gathered::New(new) = state.collector.offer(chain, self.genesis_anchor, votes)? {
            step.forward.push(new);
        }
        step.missing = advance(&mut state, chain)?;
        Ok(step.with_stored_path(&state))
    }

    /// Works on the first bridge this node lacks: signs its range with the node's seats, offers
    /// the signatures that arrived before the node got there, and sends its own ones again.
    pub(crate) fn check(
        &self,
        chain: &ChainStore,
        sign: impl FnOnce(
            SnapshotBridgeBody,
            &ActiveCommittee,
        ) -> Result<Vec<SnapshotBridgeSignature>, HostError>,
    ) -> Result<BridgeStep, SnapshotBridgeRelayError> {
        let mut state = self.lock()?;
        let mut step = BridgeStep::default();
        let Some(missing) = advance(&mut state, chain)? else {
            state
                .collector
                .forget_finalized(chain.finalized_head()?.height());
            state.own = None;
            step.verified_tip = verified_path_tip(&mut state, chain, self.genesis_anchor)?;
            return Ok(step.with_stored_path(&state));
        };
        state.collector.forget_before(missing.target);
        let head = chain.finalized_head()?.height();
        for early in state.collector.take_reached(head) {
            match state.collector.offer(chain, self.genesis_anchor, early) {
                Ok(Gathered::New(new)) => step.forward.push(new),
                Ok(_) => {}
                // Drop invalid buffered bridges when their original sender is unknown.
                Err(error) if error.is_peer_fault() => {
                    debug!(%error, "dropped early snapshot bridge signatures");
                }
                Err(error) => return Err(error.into()),
            }
        }
        let own_target = state
            .own
            .as_ref()
            .map(|own| own.body().target_head().height());
        if own_target != Some(missing.target) {
            state.own = None;
            if let Some((body, committee)) = state.collector.range(chain, missing.target)? {
                let signatures = sign(body, &committee)?;
                if !signatures.is_empty() {
                    let own = SnapshotBridgeCertificate::new(body, signatures)
                        .map_err(SnapshotBridgeRelayError::Own)?;
                    state
                        .collector
                        .offer(chain, self.genesis_anchor, own.clone())?;
                    state.own = Some(own);
                }
            }
        }
        step.forward.extend(state.own.clone());
        step.missing = advance(&mut state, chain)?;
        if step.missing.map(|missing| missing.target) != Some(missing.target) {
            state.own = None;
        }
        Ok(step.with_stored_path(&state))
    }

    /// Takes the bridge a peer served for `source`. Only its committee signatures count: they
    /// are checked like any offer, and the bridge is rebuilt from this node's own chain. A node
    /// that let go of that epoch end cannot rebuild it, so it checks the bridge as any client
    /// does, from where its path ends.
    pub(crate) fn pulled(
        &self,
        chain: &ChainStore,
        source: FinalizedHead,
        bytes: &[u8],
    ) -> Result<BridgeStep, SnapshotBridgeRelayError> {
        let limits = CertifiedSnapshotBridgeLimits::new(1, MAX_SNAPSHOT_BRIDGE_BYTES)?;
        let bridge = CertifiedSnapshotBridge::decode(chain.rules(), bytes, limits)?;
        let certificate = bridge
            .links()
            .first()
            .map(|link| link.bridge_certificate().clone())
            .ok_or(CertifiedSnapshotBridgeError::Empty)?;
        let next = next_snapshot_bridge_anchor_height(chain.rules(), source.height())
            .map_err(SnapshotBridgeRelayError::Height)?;
        let body = certificate.body();
        if body.source_head() != source || body.target_head().height() != next {
            return Err(SnapshotBridgeRelayError::WrongRange);
        }
        let mut state = self.lock()?;
        let future = body.target_head().height() > chain.finalized_head()?.height();
        // A future range is verified from the trusted path, not accumulated as unjudged votes.
        if !future {
            match state
                .collector
                .offer(chain, self.genesis_anchor, certificate)?
            {
                Gathered::New(_) | Gathered::Known => {
                    if chain
                        .store()
                        .certified_snapshot_bridge_successor(source)?
                        .is_none()
                    {
                        return Err(SnapshotBridgeRelayError::NoQuorum);
                    }
                }
                Gathered::Unjudged | Gathered::Early => {}
            }
        }
        let verified_tip = self.store_as_served(chain, &state, source, &bridge)?;
        Ok(BridgeStep {
            forward: Vec::new(),
            missing: advance(&mut state, chain)?,
            verified_tip,
            ..BridgeStep::default()
        }
        .with_stored_path(&state))
    }
    /// A status gap can request proof of one next epoch end; it cannot certify the result.
    pub(crate) fn probe_ahead(
        &self,
        chain: &ChainStore,
    ) -> Result<BridgeStep, SnapshotBridgeRelayError> {
        let mut state = self.lock()?;
        let _ = advance(&mut state, chain)?;
        let source = state
            .next_source
            .unwrap_or_else(|| chain.genesis().finalized_head());
        let target = next_snapshot_bridge_anchor_height(chain.rules(), source.height())
            .map_err(SnapshotBridgeRelayError::Height)?;
        let verified_tip = verified_path_tip(&mut state, chain, self.genesis_anchor)?;
        Ok(BridgeStep {
            verified_tip,
            missing: Some(MissingBridge {
                source,
                target,
                latest: false,
                recovery_probe: true,
            }),
            ..BridgeStep::default()
        }
        .with_stored_path(&state))
    }

    /// The stored bridge from `source` to the next epoch end, if one answer carries it.
    pub(crate) fn served(
        chain: &ChainStore,
        source: FinalizedHead,
    ) -> Result<Option<Vec<u8>>, SnapshotBridgeRelayError> {
        let Some((key, bytes)) = chain
            .store()
            .certified_snapshot_bridge_bytes_after(source)?
        else {
            return Ok(None);
        };
        let next = next_snapshot_bridge_anchor_height(chain.rules(), source.height())
            .map_err(SnapshotBridgeRelayError::Height)?;
        Ok(
            (key.target_head().height() == next && bytes.len() <= MAX_SNAPSHOT_BRIDGE_BYTES)
                .then_some(bytes),
        )
    }

    /// Stores a bridge this node cannot judge from its own chain, if it continues the stored path.
    fn store_as_served(
        &self,
        chain: &ChainStore,
        state: &HubState,
        source: FinalizedHead,
        bridge: &CertifiedSnapshotBridge,
    ) -> Result<Option<FinalizedHead>, SnapshotBridgeRelayError> {
        let limits = CertifiedSnapshotBridgeLimits::standard();
        let (genesis, rules, store) = (chain.genesis(), chain.rules(), chain.store());
        let anchor = if source.height() == 0 {
            self.genesis_anchor
        } else {
            // Ignore a response for a superseded bridge request.
            let Some(key) = state.reached_by.filter(|key| key.target_head() == source) else {
                return Ok(None);
            };
            let start = stored_link_source(chain, self.genesis_anchor, key)?;
            store
                .load_certified_snapshot_bridge_from_anchor(genesis, rules, start, key, limits)?
                .ok_or(CertifiedSnapshotBridgeStoreError::MissingSuccessorRecord)?
                .target()
        };
        bridge.verify_from_anchor(rules, genesis, anchor, limits)?;
        store
            .store_certified_snapshot_bridge_from_anchor(genesis, rules, anchor, bridge, limits)?;
        Ok(Some(
            bridge
                .links()
                .last()
                .ok_or(CertifiedSnapshotBridgeError::Empty)?
                .bridge_certificate()
                .body()
                .target_head(),
        ))
    }

    fn lock(&self) -> Result<MutexGuard<'_, HubState>, SnapshotBridgeRelayError> {
        self.state
            .lock()
            .map_err(|_| SnapshotBridgeRelayError::Poisoned)
    }
}

/// A restarted process rechecks the newest stored future link once before using its tip.
fn verified_path_tip(
    state: &mut HubState,
    chain: &ChainStore,
    genesis_anchor: VerifiedSnapshotAnchor,
) -> Result<Option<FinalizedHead>, SnapshotBridgeRelayError> {
    let Some(key) = state.reached_by else {
        return Ok(None);
    };
    let target = key.target_head();
    if target.height() <= chain.finalized_head()?.height() {
        return Ok(None);
    }
    if state.checked_tip == Some(target) {
        return Ok(Some(target));
    }
    let source = stored_link_source(chain, genesis_anchor, key)?;
    let verified = chain
        .store()
        .load_certified_snapshot_bridge_from_anchor(
            chain.genesis(),
            chain.rules(),
            source,
            key,
            CertifiedSnapshotBridgeLimits::standard(),
        )?
        .ok_or(CertifiedSnapshotBridgeStoreError::MissingSuccessorRecord)?;
    let tip = verified.target().head();
    state.checked_tip = Some(tip);
    Ok(Some(tip))
}

/// Walks the stored path from where it stood to the first bridge still missing. A node that lets
/// go of its history asks for it all the same: every store holds the whole path.
fn advance(
    state: &mut HubState,
    chain: &ChainStore,
) -> Result<Option<MissingBridge>, SnapshotBridgeRelayError> {
    let store = chain.store();
    let mut source = state
        .next_source
        .unwrap_or_else(|| chain.genesis().finalized_head());
    while let Some(key) = store.certified_snapshot_bridge_successor(source)? {
        state.reached_by = Some(key);
        source = key.target_head();
    }
    state.next_source = Some(source);
    let rules = chain.rules();
    let target = next_snapshot_bridge_anchor_height(rules, source.height())
        .map_err(SnapshotBridgeRelayError::Height)?;
    let head = chain.finalized_head()?.height();
    if head < target {
        return Ok(None);
    }
    let after = next_snapshot_bridge_anchor_height(rules, target)
        .map_err(SnapshotBridgeRelayError::Height)?;
    Ok(Some(MissingBridge {
        source,
        target,
        latest: head < after,
        recovery_probe: false,
    }))
}

fn genesis_anchor(chain: &ChainStore) -> Option<VerifiedSnapshotAnchor> {
    let genesis = chain.genesis_state();
    let open = |bundle: TrustedGenesisFinalityBundle| {
        bundle
            .verified_local_opening(
                chain.rules(),
                chain.genesis(),
                genesis.head(),
                genesis.state(),
            )
            .ok()
    };
    let compiled = compiled_trusted_genesis_finality_bundle(chain.genesis().network())
        .ok()
        .or_else(|| {
            TrustedGenesisFinalityBundle::of_test_network(
                chain.rules(),
                chain.genesis(),
                genesis.state(),
            )
        })
        .and_then(open);
    // Test chains have their own genesis; their root is the one they opened.
    #[cfg(test)]
    let compiled = compiled.or_else(|| {
        open(TrustedGenesisFinalityBundle::for_test(
            chain.rules(),
            chain.genesis(),
            genesis.state(),
        ))
    });
    compiled
}

#[cfg(test)]
#[path = "tests/bootstrap/snapshot_bridge_ahead.rs"]
mod ahead_tests;

#[cfg(test)]
#[path = "tests/bootstrap/snapshot_bridge_collection.rs"]
mod collection_tests;
