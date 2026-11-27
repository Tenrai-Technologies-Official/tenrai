use libp2p::PeerId;
use std::collections::HashMap;
use tracing::debug;

/// What this node asked of each connected peer and what came back, for the logs: how the
/// block requests spread over the peers, how many answers came too late to count, how the
/// transactions travelled each way, and why a peer got no share of the sync bodies.
#[derive(Default)]
pub(super) struct RequestStats {
    peers: HashMap<PeerId, PeerRequests>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct PeerRequests {
    /// Sync body requests and the bodies they named.
    pub(super) body_requests: u64,
    pub(super) bodies_asked: u64,
    /// Of those, requests that asked again for bodies a slow peer owed.
    pub(super) hedged_requests: u64,
    pub(super) bodies_taken: u64,
    /// Bodies that came after another peer had brought them.
    pub(super) bodies_stale: u64,
    /// Blocks asked for over the relay.
    pub(super) relay_blocks_asked: u64,
    /// Blocks the local finality waits for, asked whole because their compact form lacked
    /// transactions.
    pub(super) wanted_whole: u64,
    /// Transactions announced to the peer, held back for a free announcement slot, and left
    /// out for good because the peer's announcement budget was spent.
    pub(super) transactions_announced: u64,
    pub(super) transactions_held_back: u64,
    pub(super) transactions_over_budget: u64,
    /// Transactions the peer announced, asked of it, received from it, and how their
    /// admission ended.
    pub(super) transactions_offered: u64,
    pub(super) transactions_asked: u64,
    pub(super) transactions_received: u64,
    pub(super) transactions_admitted: u64,
    pub(super) transactions_refused: u64,
    /// Batches of the peer's transactions admitted, and the time that took altogether.
    pub(super) transaction_batches: u64,
    pub(super) transaction_admission_ms: u64,
    pub(super) shares: SyncShares,
}

/// Sync body request counts by assignment outcome. The heights record the last
/// queued cut range the peer could not serve and its reported height at the time.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct SyncShares {
    pub(super) given: u64,
    pub(super) not_serving: u64,
    pub(super) deferred: u64,
    pub(super) silent: u64,
    pub(super) no_room: u64,
    pub(super) remote_height: u64,
    pub(super) from: u64,
    pub(super) through: u64,
}

impl RequestStats {
    pub(super) fn peer(&mut self, peer: PeerId) -> &mut PeerRequests {
        self.peers.entry(peer).or_default()
    }

    pub(super) fn forget(&mut self, peer: &PeerId) {
        self.peers.remove(peer);
    }

    pub(super) fn report(&self) {
        for (peer, requests) in &self.peers {
            debug!(
                peer = %peer,
                body_requests = requests.body_requests,
                bodies_asked = requests.bodies_asked,
                hedged_requests = requests.hedged_requests,
                bodies_taken = requests.bodies_taken,
                bodies_stale = requests.bodies_stale,
                relay_blocks_asked = requests.relay_blocks_asked,
                wanted_whole = requests.wanted_whole,
                "public swarm requests by peer"
            );
            debug!(
                peer = %peer,
                announced = requests.transactions_announced,
                held_back = requests.transactions_held_back,
                over_budget = requests.transactions_over_budget,
                offered = requests.transactions_offered,
                asked = requests.transactions_asked,
                received = requests.transactions_received,
                admitted = requests.transactions_admitted,
                refused = requests.transactions_refused,
                batches = requests.transaction_batches,
                admission_ms = requests.transaction_admission_ms,
                "public swarm transactions by peer"
            );
            let shares = requests.shares;
            if shares != SyncShares::default() {
                debug!(
                    peer = %peer,
                    given = shares.given,
                    not_serving = shares.not_serving,
                    deferred = shares.deferred,
                    silent = shares.silent,
                    no_room = shares.no_room,
                    remote_height = shares.remote_height,
                    from = shares.from,
                    through = shares.through,
                    "public swarm sync shares by peer"
                );
            }
        }
    }
}
