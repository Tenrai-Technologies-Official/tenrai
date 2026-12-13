use crate::chain::engine::CutEngine;
use crate::p2p::host::NodeHost;
use crate::p2p::network_status::PeerStatus;
use std::time::Duration;
use tenrai_client_api::{
    ApiVersion, AtomAmount, HistorySyncBlocker, HistorySyncStatus, MempoolInfo, PeerInfo, PeerList,
    SyncStatus,
};
use tenrai_primitives::params::node::{SYNC_GRACE, SYNC_GRACE_CUTS};
const NO_PEERS: &str = "the node has no peer to confirm its height; it hands out work once one connects, or start it with --mine-when-not-synced, as for a new chain or a lone test node";
const CATCHING_UP: &str =
    "the node is still catching up with its peers; it hands out work once it is synchronized";

/// Unverified peer heights may only withhold `synced`; `behind_by` stays the verified distance.
pub fn sync_status(node: &NodeHost, finalized_height: u64) -> SyncStatus {
    let network = node.network_status();
    let mut status = verified_status(node, &network, finalized_height);
    status.synced &= !peers_report_far_ahead(finalized_height, &network.peers);
    status
}

/// Verified heights only, so that peer claims cannot hold mining and transaction admission shut.
pub(crate) fn verified_sync_status(node: &NodeHost, finalized_height: u64) -> SyncStatus {
    verified_status(node, &node.network_status(), finalized_height)
}

fn verified_status(
    node: &NodeHost,
    network: &crate::p2p::network_status::NetworkStatus,
    finalized_height: u64,
) -> SyncStatus {
    let authenticated = network
        .peers
        .iter()
        .filter(|peer| peer.authenticated)
        .count();
    let best_peer_height = node.verified_sync_height();
    let behind_by =
        best_peer_height.map_or(0, |verified| verified.saturating_sub(finalized_height));
    let isolated = network.swarm_running && authenticated == 0;
    SyncStatus {
        api_version: ApiVersion::V1,
        synced: !isolated && behind_by == 0,
        finalized_height,
        best_peer_height,
        behind_by,
        peers: u32::try_from(authenticated).unwrap_or(u32::MAX),
    }
}

fn peers_report_far_ahead(local_height: u64, peers: &[PeerStatus]) -> bool {
    let limit = local_height.saturating_add(SYNC_GRACE_CUTS);
    let (reporting, ahead) = peers
        .iter()
        .filter(|peer| peer.authenticated)
        .filter_map(|peer| peer.finalized_height)
        .fold((0_usize, 0_usize), |(reporting, ahead), height| {
            (reporting + 1, ahead + usize::from(height > limit))
        });
    ahead * 2 > reporting
}

/// A successor QC or bridge verified locally names unapplied finalized state.
/// Peer status claims do not pause transaction admission.
pub(crate) fn catching_up_by(node: &NodeHost) -> Option<u64> {
    verified_backlog_by(&verified_sync_status(node, node.try_head().ok()?.height()))
}

fn verified_backlog_by(sync: &SyncStatus) -> Option<u64> {
    (sync.behind_by > 0).then_some(sync.behind_by)
}

/// Waits up to `limit` for one cut to install. A larger backlog returns immediately.
pub(crate) async fn backlog_after_install<T: Clone>(
    backlog: impl Fn() -> Option<u64>,
    installed: &mut tokio::sync::broadcast::Receiver<T>,
    limit: Duration,
) -> Option<u64> {
    use tokio::sync::broadcast::error::RecvError;
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        match backlog() {
            Some(1) => {}
            other => return other,
        }
        match tokio::time::timeout_at(deadline, installed.recv()).await {
            Ok(Ok(_) | Err(RecvError::Lagged(_))) => {}
            Ok(Err(RecvError::Closed)) | Err(_) => return backlog(),
        }
    }
}

/// Refusal reason when an unsynchronized node falls outside the grace period
/// and the operator has not allowed mining during catch-up.
pub(crate) fn mining_refusal(
    sync: &SyncStatus,
    allowed: bool,
    synced_ago: Option<Duration>,
) -> Option<&'static str> {
    let dip = synced_ago.is_some_and(|ago| ago < SYNC_GRACE) && sync.behind_by <= SYNC_GRACE_CUTS;
    if sync.synced || allowed || dip {
        return None;
    }
    Some(if sync.peers == 0 {
        NO_PEERS
    } else {
        CATCHING_UP
    })
}

/// Reports when no currently connected authenticated peer advertises a direct
/// retained-history bridge from the local head.
pub(crate) fn history_sync_status(node: &NodeHost, finalized_height: u64) -> HistorySyncStatus {
    HistorySyncStatus {
        api_version: ApiVersion::V1,
        blocker: history_sync_blocker(finalized_height, &node.network_status().peers),
    }
}

fn history_sync_blocker(local_height: u64, peers: &[PeerStatus]) -> Option<HistorySyncBlocker> {
    let mut best_peer_height = None;
    let mut lowest_advertised_floor = None;

    for peer in peers.iter().filter(|peer| peer.authenticated) {
        let (Some(height), Some(floor)) = (peer.finalized_height, peer.advertised_history_floor)
        else {
            continue;
        };
        if height <= local_height || floor > height {
            continue;
        }
        if floor <= local_height {
            return None;
        }
        best_peer_height = Some(best_peer_height.map_or(height, |best: u64| best.max(height)));
        lowest_advertised_floor =
            Some(lowest_advertised_floor.map_or(floor, |known: u64| known.min(floor)));
    }

    Some(HistorySyncBlocker {
        local_height,
        best_peer_height: best_peer_height?,
        lowest_advertised_floor: lowest_advertised_floor?,
    })
}

pub(crate) fn peer_list(node: &NodeHost) -> PeerList {
    let network = node.network_status();
    let mut peers = network
        .peers
        .iter()
        .map(|peer| PeerInfo {
            peer_id: peer.peer_id.clone(),
            address: peer.address.clone(),
            outbound: peer.outbound,
            authenticated: peer.authenticated,
            finalized_height: peer.finalized_height,
            connected_seconds: peer.connected_at.map(|since| since.elapsed().as_secs()),
        })
        .collect::<Vec<_>>();
    peers.sort_by(|left, right| left.peer_id.cmp(&right.peer_id));
    PeerList {
        api_version: ApiVersion::V1,
        peers,
    }
}

pub(crate) fn mempool_info(engine: &CutEngine) -> MempoolInfo {
    let mempool = engine.mempool();
    let (max_transactions, max_wire_bytes, max_mass) = mempool.capacity();
    let lowest_fee_per_mass = mempool
        .by_priority()
        .last()
        .map(|entry| AtomAmount::new(fee_per_mass(entry.fee_atoms, entry.mass)));
    MempoolInfo {
        api_version: ApiVersion::V1,
        transactions: saturating_u32(mempool.len()),
        mass: mempool.mass(),
        wire_bytes: u64::try_from(mempool.wire_bytes()).unwrap_or(u64::MAX),
        max_transactions: saturating_u32(max_transactions),
        max_mass,
        max_wire_bytes: u64::try_from(max_wire_bytes).unwrap_or(u64::MAX),
        held_blocks: saturating_u32(engine.pool().len()),
        queued_blocks: saturating_u32(engine.queue().entries().len()),
        lowest_fee_per_mass,
    }
}

pub(crate) fn fee_per_mass(fee_atoms: u128, mass: u64) -> u128 {
    if mass == 0 {
        return 0;
    }
    fee_atoms / u128::from(mass)
}

pub(crate) fn saturating_u32(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

#[cfg(test)]
#[path = "tests/live.rs"]
mod tests;
