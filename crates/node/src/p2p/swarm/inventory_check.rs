use super::{
    behaviour::Behaviour,
    inventory::InventoryId,
    runner::{RunnerState, refresh_status_for},
    session::PeerSession,
};
use crate::p2p::{
    host::{HostError, NodeHost},
    metrics::MessageClass,
};
use libp2p::{PeerId, Swarm};
use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};
use tenrai_primitives::Hash384;
use tracing::warn;

const MAX_DEFERRED_IDS: usize = 8_192;
const DEFERRED_TTL: Duration = Duration::from_secs(10);

struct Batch {
    peer: PeerId,
    ids: Vec<InventoryId>,
    since: Instant,
}

/// Announcements that arrived while the chain state was locked for a write.
#[derive(Default)]
pub(super) struct DeferredInventory {
    batches: VecDeque<Batch>,
    ids: usize,
    /// Announced IDs that waited here, and those lost to a full queue or to the time limit.
    deferred_ids: u64,
    overflowed_ids: u64,
    expired_ids: u64,
}

pub(super) struct DeferredCounts {
    pub(super) waiting: usize,
    pub(super) deferred: u64,
    pub(super) overflowed: u64,
    pub(super) expired: u64,
}

impl DeferredInventory {
    fn push(&mut self, batch: Batch) {
        self.ids += batch.ids.len();
        self.batches.push_back(batch);
        while self.ids > MAX_DEFERRED_IDS {
            let Some(oldest) = self.batches.pop_front() else {
                break;
            };
            self.ids -= oldest.ids.len();
            self.overflowed_ids += oldest.ids.len() as u64;
        }
    }

    pub(super) fn counts(&self) -> DeferredCounts {
        DeferredCounts {
            waiting: self.ids,
            deferred: self.deferred_ids,
            overflowed: self.overflowed_ids,
            expired: self.expired_ids,
        }
    }

    fn take(&mut self) -> VecDeque<Batch> {
        self.ids = 0;
        std::mem::take(&mut self.batches)
    }

    pub(super) fn len(&self) -> usize {
        self.ids
    }
}

/// The caller acknowledges the announcement first: a locked chain state only delays this check,
/// while a refusal would lose the announcement for good.
pub(super) fn check(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    peer: PeerId,
    ids: Vec<InventoryId>,
) {
    let announced = ids.len() as u64;
    if !check_batch(node, swarm, state, peer, ids, Instant::now()) {
        state.deferred_inventory.deferred_ids += announced;
        state.metrics.record_deferred(MessageClass::Inventory);
    }
}

/// Runs on the relay tick; stops at the first batch that still finds the state locked.
pub(super) fn recheck(node: &NodeHost, swarm: &mut Swarm<Behaviour>, state: &mut RunnerState) {
    if state.deferred_inventory.len() == 0 {
        return;
    }
    let now = Instant::now();
    let mut batches = state.deferred_inventory.take();
    while let Some(batch) = batches.pop_front() {
        let connected = state
            .sessions
            .get(&batch.peer)
            .is_some_and(PeerSession::is_authenticated);
        if !connected || now.saturating_duration_since(batch.since) >= DEFERRED_TTL {
            state.deferred_inventory.expired_ids += batch.ids.len() as u64;
            continue;
        }
        if !check_batch(node, swarm, state, batch.peer, batch.ids, batch.since) {
            for rest in batches {
                state.deferred_inventory.push(rest);
            }
            return;
        }
    }
}

/// `false` when the chain state was locked and the batch went back into the queue.
fn check_batch(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    peer: PeerId,
    ids: Vec<InventoryId>,
    since: Instant,
) -> bool {
    let hashes = ids.iter().map(|id| id.hash()).collect::<Vec<Hash384>>();
    let known = match ids.first() {
        Some(InventoryId::Cut(_)) => node.try_has_cuts(&hashes),
        Some(InventoryId::Work(_)) => node.try_has_work(&hashes),
        Some(InventoryId::Transaction(_)) => node.try_has_transactions(&hashes),
        None => return true,
    };
    let known = match known {
        Ok(known) => known,
        Err(HostError::Busy) => {
            state.deferred_inventory.push(Batch { peer, ids, since });
            return false;
        }
        Err(error) => {
            warn!(peer = %peer, %error, "public swarm could not inspect inventory");
            return true;
        }
    };
    let now = Instant::now();
    let mut missing_cut = false;
    for (id, known) in ids.into_iter().zip(known) {
        if known {
            state.relay.mark_known(id, now);
            state.relay.mark_peer_has(peer, id, now);
        } else {
            missing_cut |= matches!(id, InventoryId::Cut(_));
            state.relay.observe_remote(peer, id, now);
        }
    }
    // A cut we lack means the peer moved on; ask now instead of waiting for anti-entropy.
    if missing_cut {
        refresh_status_for(node, swarm, state, peer);
    }
    true
}

#[cfg(test)]
#[path = "tests/work/inventory_check.rs"]
mod tests;
