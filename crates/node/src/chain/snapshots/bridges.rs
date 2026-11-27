//! Gathers the committee's signatures of each bridge range this node has finalized until they
//! reach a quorum, then builds the bridge from the node's own chain and stores it.

use super::bootstrap::{ChainStore, ChainStoreError};
use std::collections::{BTreeMap, btree_map::Entry};
use tenrai_traidag::{
    ActiveCommittee, RuleSchedule, SnapshotBridgeBody, SnapshotBridgeCertificate,
    SnapshotBridgeCertificateError, SnapshotBridgeSignature, VerifiedSnapshotAnchor,
    next_snapshot_bridge_anchor_height,
};
use tenrai_traidag_storage::SnapshotBridgeBuildError;
use thiserror::Error;

/// Signatures kept for the next epoch end before the node has finalized it; unchecked until
/// then, so few. Peers that miss them pull the finished bridge later.
const EARLY_SIGNATURES: usize = 256;

#[derive(Debug, Error)]
pub(crate) enum SnapshotBridgeGatherError {
    #[error("the signed range is not the one this node finalized at that height")]
    ForeignRange,
    #[error(transparent)]
    Signature(#[from] SnapshotBridgeCertificateError),
    #[error(transparent)]
    Build(#[from] SnapshotBridgeBuildError),
    #[error(transparent)]
    Chain(#[from] ChainStoreError),
    #[error(transparent)]
    Store(#[from] tenrai_traidag_storage::CertifiedSnapshotBridgeStoreError),
    #[error("the signed weight overflowed")]
    Weight,
}

impl SnapshotBridgeGatherError {
    /// Only a peer sends a range nobody finalized or a signature the committee did not make;
    /// every other failure is this node's own.
    pub(crate) const fn is_peer_fault(&self) -> bool {
        matches!(self, Self::ForeignRange | Self::Signature(_))
    }
}

/// What one offer of signatures did.
#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "a single result, unpacked where the offer returns it"
)]
pub(crate) enum Gathered {
    /// These signatures were new here; they go on to other peers.
    New(SnapshotBridgeCertificate),
    /// The node had every one of them, or already stores the bridge.
    Known,
    /// The range ends after the local head; the signatures wait until the node gets there.
    Early,
    /// The node lacks the history of that epoch end, so it cannot judge the range.
    Unjudged,
}

/// One range on its way to a quorum.
struct Gathering {
    body: SnapshotBridgeBody,
    committee: ActiveCommittee,
    signatures: BTreeMap<u32, SnapshotBridgeSignature>,
    weight: u128,
}

impl Gathering {
    fn load(chain: &ChainStore, height: u64) -> Result<Option<Self>, SnapshotBridgeGatherError> {
        let store = chain.store();
        let Some(body) = store.snapshot_bridge_body_at(chain.genesis(), chain.rules(), height)?
        else {
            return Ok(None);
        };
        let committee = store.snapshot_bridge_committee(chain.genesis(), chain.rules(), body)?;
        Ok(Some(Self {
            body,
            committee,
            signatures: BTreeMap::new(),
            weight: 0,
        }))
    }

    /// Validate the whole offer before retaining any of it.
    fn admit(
        &mut self,
        offered: &SnapshotBridgeCertificate,
    ) -> Result<Vec<SnapshotBridgeSignature>, SnapshotBridgeGatherError> {
        let body = offered.body();
        if self.body != body {
            return Err(SnapshotBridgeGatherError::ForeignRange);
        }
        let mut added = Vec::new();
        let mut weight = self.weight;
        for signature in offered.signatures() {
            let signed_weight = signature.verify(body, &self.committee)?;
            if !self.signatures.contains_key(&signature.signer_index()) {
                weight = weight
                    .checked_add(signed_weight)
                    .ok_or(SnapshotBridgeGatherError::Weight)?;
                added.push(signature.clone());
            }
        }
        for signature in &added {
            self.signatures
                .insert(signature.signer_index(), signature.clone());
        }
        self.weight = weight;
        Ok(added)
    }
}

#[derive(Default)]
pub(crate) struct SnapshotBridgeCollector {
    gathering: BTreeMap<u64, Gathering>,
    early: BTreeMap<u64, Vec<SnapshotBridgeCertificate>>,
}

impl SnapshotBridgeCollector {
    /// Takes signatures a peer or the local signer offered. Every signature is checked against
    /// the committee and the range this node finalized; one bad signature rejects the offer.
    pub(crate) fn offer(
        &mut self,
        chain: &ChainStore,
        genesis_anchor: VerifiedSnapshotAnchor,
        offered: SnapshotBridgeCertificate,
    ) -> Result<Gathered, SnapshotBridgeGatherError> {
        let body = offered.body();
        let height = body.target_head().height();
        if !is_bridge_target(chain.rules(), height) {
            return Err(SnapshotBridgeGatherError::ForeignRange);
        }
        let head = chain.finalized_head()?.height();
        if height > head {
            // Queue only the next epoch end until its predecessor is verified.
            if next_snapshot_bridge_anchor_height(chain.rules(), head).ok() == Some(height) {
                let kept = self.early.entry(height).or_default();
                let held = kept
                    .iter()
                    .map(|offer| offer.signatures().len())
                    .sum::<usize>();
                if held + offered.signatures().len() <= EARLY_SIGNATURES {
                    kept.push(offered);
                }
            }
            return Ok(Gathered::Early);
        }
        let store = chain.store();
        if store
            .certified_snapshot_bridge_successor(body.source_head())?
            .is_some()
        {
            return Ok(Gathered::Known);
        }
        let (gathering, added) = match self.gathering.entry(height) {
            Entry::Occupied(entry) => {
                let gathering = entry.into_mut();
                let added = gathering.admit(&offered)?;
                (gathering, added)
            }
            Entry::Vacant(entry) => {
                let Some(mut gathering) = Gathering::load(chain, height)? else {
                    return Ok(Gathered::Unjudged);
                };
                let added = gathering.admit(&offered)?;
                (entry.insert(gathering), added)
            }
        };
        if gathering.weight >= gathering.committee.quorum_weight() {
            let certificate = SnapshotBridgeCertificate::new(
                body,
                gathering.signatures.values().cloned().collect(),
            )?;
            self.gathering.remove(&height);
            let bridge =
                store.certified_snapshot_bridge(chain.genesis(), chain.rules(), certificate)?;
            store.store_snapshot_bridge_on_local_chain(
                chain.genesis(),
                chain.rules(),
                &bridge,
                genesis_anchor,
            )?;
        }
        if added.is_empty() {
            return Ok(Gathered::Known);
        }
        Ok(Gathered::New(SnapshotBridgeCertificate::new(body, added)?))
    }

    /// The range of the epoch end at `height` and the committee that signs it, as this node
    /// finalized them; `None` when the node cannot judge that epoch end.
    pub(crate) fn range(
        &mut self,
        chain: &ChainStore,
        height: u64,
    ) -> Result<Option<(SnapshotBridgeBody, ActiveCommittee)>, SnapshotBridgeGatherError> {
        let gathering = match self.gathering.entry(height) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let Some(gathering) = Gathering::load(chain, height)? else {
                    return Ok(None);
                };
                entry.insert(gathering)
            }
        };
        Ok(Some((gathering.body, gathering.committee.clone())))
    }

    /// Signatures kept for epoch ends the node has finalized since; offer them again.
    pub(crate) fn take_reached(&mut self, head: u64) -> Vec<SnapshotBridgeCertificate> {
        let later = head
            .checked_add(1)
            .map(|after| self.early.split_off(&after))
            .unwrap_or_default();
        let reached = std::mem::replace(&mut self.early, later);
        reached.into_values().flatten().collect()
    }

    /// Drops ranges below `height` that never reached a quorum here; a peer that stores their
    /// bridge serves it instead.
    pub(crate) fn forget_before(&mut self, height: u64) {
        self.gathering = self.gathering.split_off(&height);
        self.early = self.early.split_off(&height);
    }

    /// With no missing finalized range, only a future epoch end can still need these votes.
    pub(crate) fn forget_finalized(&mut self, head: u64) {
        self.gathering.retain(|height, _| *height > head);
        self.early.retain(|height, _| *height > head);
    }
}

/// True for the last cut of an epoch, the only height a bridge range ends at.
pub(crate) fn is_bridge_target(rules: RuleSchedule, height: u64) -> bool {
    height
        .checked_sub(1)
        .and_then(|before| next_snapshot_bridge_anchor_height(rules, before).ok())
        == Some(height)
}

/// The newest epoch end at or below `height`, the newest height a package can be of.
pub(crate) fn newest_bridge_target(rules: RuleSchedule, height: u64) -> Option<u64> {
    if is_bridge_target(rules, height) {
        return Some(height);
    }
    let epochs = rules.at(height).epoch_rules();
    epochs
        .epoch_start_height(epochs.epoch_at_finalized_height(height))
        .ok()?
        .checked_sub(1)
}

#[cfg(test)]
#[path = "../tests/recovery/snapshot_bridge_collector.rs"]
mod tests;
