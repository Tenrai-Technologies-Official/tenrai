use super::bootstrap_server::{MAX_BOOTSTRAP_BRIDGES, MAX_BOOTSTRAP_PACKAGES};
use crate::chain::bootstrap::ChainStore;
use std::collections::VecDeque;
use tenrai_traidag::{
    ActiveCommittee, CertifiedSnapshotBridgeLimits, ResolvedFinalizedState,
    ResolvedFinalizedStateError, TrustedFinalizedCheckpoint, VerifiedSnapshotAnchor,
    VerifiedSnapshotAnchorError,
};
use tenrai_traidag_storage::{
    CertifiedSnapshotBridgeKey, CertifiedSnapshotBridgeStoreError, VerifiedStoredSnapshotBridge,
};
use thiserror::Error;

/// Stored links checked again for serving; packages are served for the epoch ends they reach.
const SERVED_LINKS: usize = MAX_BOOTSTRAP_PACKAGES;

#[derive(Debug, Error)]
pub(crate) enum SnapshotProviderBridgeError {
    #[error(transparent)]
    Store(#[from] tenrai_traidag_storage::StoreError),
    #[error(transparent)]
    Storage(#[from] CertifiedSnapshotBridgeStoreError),
    #[error(transparent)]
    Resolved(#[from] ResolvedFinalizedStateError),
    #[error(transparent)]
    Anchor(#[from] VerifiedSnapshotAnchorError),
    #[error("the stored bridge path does not climb after height {0}")]
    Regression(u64),
}

/// The newest links of the stored bridge path, checked again from this node's own finalized
/// state, with the committees that finalized the epoch ends they reach.
pub(crate) struct ServedSnapshotBridges {
    bridges: Vec<VerifiedStoredSnapshotBridge>,
    committees: Vec<ActiveCommittee>,
}

impl ServedSnapshotBridges {
    /// The epoch ends the links reach.
    pub(crate) fn targets(&self) -> Vec<TrustedFinalizedCheckpoint> {
        self.bridges
            .iter()
            .map(|bridge| bridge.target().trusted_checkpoint())
            .collect()
    }

    pub(crate) fn committees(&self) -> &[ActiveCommittee] {
        &self.committees
    }

    /// The newest links, which every node that starts from a snapshot asks for last.
    pub(crate) fn into_newest_bridges(self) -> Vec<VerifiedStoredSnapshotBridge> {
        let older = self.bridges.len().saturating_sub(MAX_BOOTSTRAP_BRIDGES);
        self.bridges.into_iter().skip(older).collect()
    }
}

/// Where a stored link starts: `genesis_anchor`, or the source state the node recorded when it
/// checked the link. The cuts of that height may be long gone here.
pub(crate) fn stored_link_source(
    chain: &ChainStore,
    genesis_anchor: VerifiedSnapshotAnchor,
    key: CertifiedSnapshotBridgeKey,
) -> Result<VerifiedSnapshotAnchor, SnapshotProviderBridgeError> {
    let source = key.source_head();
    if source.height() == 0 {
        return Ok(genesis_anchor);
    }
    let state = chain.store().stored_snapshot_bridge_source_state(
        chain.rules(),
        key,
        CertifiedSnapshotBridgeLimits::standard(),
    )?;
    let resolved = ResolvedFinalizedState::new(chain.rules(), source, state)?;
    Ok(VerifiedSnapshotAnchor::from_local_finalized_state(
        chain.genesis(),
        resolved,
    )?)
}

/// Checks the newest stored links again, from where the first of them starts.
pub(crate) fn load_served_snapshot_bridges(
    chain: &ChainStore,
    genesis_anchor: VerifiedSnapshotAnchor,
) -> Result<ServedSnapshotBridges, SnapshotProviderBridgeError> {
    let (genesis, rules, store) = (chain.genesis(), chain.rules(), chain.store());
    let links = newest_stored_links(chain)?;
    let mut served = ServedSnapshotBridges {
        bridges: Vec::with_capacity(links.len()),
        committees: Vec::with_capacity(links.len()),
    };
    let Some(first) = links.front() else {
        return Ok(served);
    };
    let mut anchor = stored_link_source(chain, genesis_anchor, *first)?;
    for key in links {
        if anchor.head() != key.source_head() {
            anchor = stored_link_source(chain, genesis_anchor, key)?;
        }
        let (bridge, committees) = store
            .load_certified_snapshot_bridge_with_committees(
                genesis,
                rules,
                anchor,
                key,
                CertifiedSnapshotBridgeLimits::standard(),
            )?
            .ok_or(CertifiedSnapshotBridgeStoreError::MissingSuccessorRecord)?;
        anchor = bridge.target();
        served.bridges.push(bridge);
        served.committees.extend(committees);
    }
    Ok(served)
}

/// The keys of the last `SERVED_LINKS` links of the path stored from genesis.
fn newest_stored_links(
    chain: &ChainStore,
) -> Result<VecDeque<CertifiedSnapshotBridgeKey>, SnapshotProviderBridgeError> {
    let store = chain.store();
    let mut source = chain.genesis().finalized_head();
    let mut kept = store.retained_transfer_packages()?;
    if let Some((height, _)) = store.retained_provider_package()? {
        kept.push(height);
    } else if let Some(anchor) = chain.recovery_snapshot_anchor()
        && store.imported_continuation()?.is_some()
    {
        kept.push(anchor.height());
    }
    kept.sort_unstable();
    kept.dedup();
    let mut protected = Vec::with_capacity(kept.len());
    let mut links = VecDeque::with_capacity(SERVED_LINKS);
    while let Some(key) = store.certified_snapshot_bridge_successor(source)? {
        if key.target_head().height() <= source.height() {
            return Err(SnapshotProviderBridgeError::Regression(source.height()));
        }
        if links.len() == SERVED_LINKS {
            links.pop_front();
        }
        if kept.contains(&key.target_head().height()) {
            protected.push(key);
        }
        links.push_back(key);
        source = key.target_head();
    }
    for key in protected {
        if links.iter().any(|candidate| *candidate == key) {
            continue;
        }
        if links.len() == SERVED_LINKS {
            let removable = links
                .iter()
                .position(|candidate| !kept.contains(&candidate.target_head().height()))
                .ok_or(tenrai_traidag_storage::StoreError::Corrupt)?;
            links.remove(removable);
        }
        links.push_front(key);
    }
    Ok(links)
}
