use super::{
    super::wire::{
        MAX_LIVE_WORK_IDS, MAX_TRANSACTION_FETCH_IDS, MAX_TRANSACTION_INVENTORY_IDS,
        MAX_TRANSACTION_RESPONSE_BYTES, MAX_TRANSACTION_RESPONSE_ITEMS, PeerMessage,
        transaction_response_bytes,
    },
    inventory::InventoryId,
    live_work::LiveWorkLimits,
    session::WorkTicket,
    sync_rate::SyncBodyDue,
};
use crate::p2p::compact_work::PartialWork;
use libp2p::{PeerId, request_response::OutboundRequestId};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use tenrai_primitives::Hash384;
use tenrai_traidag::FinalizedHead;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

mod downloads;
mod requests;
pub(in crate::p2p::swarm) use requests::*;

const MAX_PENDING_SYNC_CONTROL_PER_PEER: usize = 1;
const MAX_PENDING_SYNC_BODIES_PER_PEER: usize = 3;
/// Blocks the local finality waits for, asked whole, keep a request of their own beside the
/// sync's bodies, so a sync that fills its slots never holds a proposal's blocks back.
const MAX_PENDING_WANTED_BODIES_PER_PEER: usize = 1;
const MAX_PENDING_WANTED_BODIES_GLOBAL: usize = 16;
// Allow several relay requests in flight to cover round-trip latency.
// Give announcements, blocks and transactions separate slots
// so each can progress under load.
const MAX_PENDING_ANNOUNCEMENTS_PER_PEER: usize = 4;
pub(super) const MAX_PENDING_WORK_FETCHES_PER_PEER: usize = 6;
pub(super) const MAX_PENDING_TRANSACTION_FETCHES_PER_PEER: usize = 4;
const MAX_PENDING_OTHER_RELAY_PER_PEER: usize = 3;
// Reserve per-peer and global block slots for local finality.
// Ordinary relay traffic can use only the remainder.
const WANTED_WORK_FETCHES_PER_PEER: usize = 2;
const WANTED_WORK_FETCHES_GLOBAL: usize = 32;
pub(super) const MAX_PENDING_SYNC_PER_PEER: usize =
    MAX_PENDING_SYNC_CONTROL_PER_PEER + MAX_PENDING_SYNC_BODIES_PER_PEER;
pub(super) const MAX_PENDING_RELAY_REQUESTS_PER_PEER: usize = MAX_PENDING_ANNOUNCEMENTS_PER_PEER
    + MAX_PENDING_WORK_FETCHES_PER_PEER
    + MAX_PENDING_TRANSACTION_FETCHES_PER_PEER
    + MAX_PENDING_OTHER_RELAY_PER_PEER;
const MAX_PENDING_SYNC_CONTROL_GLOBAL: usize = 128;
const MAX_PENDING_SYNC_BODIES_GLOBAL: usize = 24;
const MAX_PENDING_ANNOUNCEMENTS_GLOBAL: usize = 256;
const MAX_PENDING_WORK_FETCHES_GLOBAL: usize = 128;
pub(super) const MAX_PENDING_TRANSACTION_FETCHES_GLOBAL: usize = 32;
const MAX_PENDING_OTHER_RELAY_GLOBAL: usize = 128;
// A peer can send a full wire-valid response for any request, so reserve that frame.
const MAX_PENDING_TRANSACTION_RESPONSE_BYTES_PER_PEER: u64 =
    MAX_TRANSACTION_RESPONSE_BYTES as u64 * MAX_PENDING_TRANSACTION_FETCHES_PER_PEER as u64;
const MAX_PENDING_TRANSACTION_RESPONSE_BYTES_GLOBAL: u64 =
    MAX_TRANSACTION_RESPONSE_BYTES as u64 * MAX_PENDING_TRANSACTION_FETCHES_GLOBAL as u64;
// Serving is separate from admission: a few reads per peer, so no peer takes every slot.
const MAX_CONCURRENT_TRANSACTION_SERVES: usize = 16;
const MAX_TRANSACTION_SERVES_PER_PEER: usize = MAX_PENDING_TRANSACTION_FETCHES_PER_PEER;

pub(super) struct TransactionServePermit {
    _global: OwnedSemaphorePermit,
    peer: PeerId,
    active_peers: Arc<Mutex<HashMap<PeerId, usize>>>,
}

impl Drop for TransactionServePermit {
    fn drop(&mut self) {
        let mut peers = self
            .active_peers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let serving = peers.get_mut(&self.peer);
        debug_assert!(
            serving.is_some(),
            "transaction serving lease must belong to its peer"
        );
        if let Some(serving) = serving {
            *serving = serving.saturating_sub(1);
            if *serving == 0 {
                peers.remove(&self.peer);
            }
        }
    }
}

/// The slots a relay request waits in.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RelaySlot {
    Announcement,
    Work,
    /// Blocks the local finality waits for, which may also take the block slots `Work` leaves.
    WantedWork,
    Transactions,
    Other,
}

/// Request-response lanes use separate quotas and request-ID namespaces.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum ProtocolLane {
    Sync,
    Relay,
}

impl ProtocolLane {
    fn default_capacity(self) -> PendingCapacityClass {
        match self {
            Self::Sync => PendingCapacityClass::SyncControl,
            Self::Relay => PendingCapacityClass::RelayOther,
        }
    }
}

/// Sync bodies are separately bounded so control traffic remains available.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum PendingCapacityClass {
    SyncControl,
    SyncBody,
    WantedBody,
    Announcements,
    WorkFetches,
    TransactionFetches,
    RelayOther,
}

impl PendingCapacityClass {
    const fn peer_limit(self) -> usize {
        match self {
            Self::SyncControl => MAX_PENDING_SYNC_CONTROL_PER_PEER,
            Self::SyncBody => MAX_PENDING_SYNC_BODIES_PER_PEER,
            Self::WantedBody => MAX_PENDING_WANTED_BODIES_PER_PEER,
            Self::Announcements => MAX_PENDING_ANNOUNCEMENTS_PER_PEER,
            Self::WorkFetches => MAX_PENDING_WORK_FETCHES_PER_PEER,
            Self::TransactionFetches => MAX_PENDING_TRANSACTION_FETCHES_PER_PEER,
            Self::RelayOther => MAX_PENDING_OTHER_RELAY_PER_PEER,
        }
    }

    const fn global_limit(self) -> usize {
        match self {
            Self::SyncControl => MAX_PENDING_SYNC_CONTROL_GLOBAL,
            Self::SyncBody => MAX_PENDING_SYNC_BODIES_GLOBAL,
            Self::WantedBody => MAX_PENDING_WANTED_BODIES_GLOBAL,
            Self::Announcements => MAX_PENDING_ANNOUNCEMENTS_GLOBAL,
            Self::WorkFetches => MAX_PENDING_WORK_FETCHES_GLOBAL,
            Self::TransactionFetches => MAX_PENDING_TRANSACTION_FETCHES_GLOBAL,
            Self::RelayOther => MAX_PENDING_OTHER_RELAY_GLOBAL,
        }
    }

    const fn of_slot(slot: RelaySlot) -> Self {
        match slot {
            RelaySlot::Announcement => Self::Announcements,
            RelaySlot::Work | RelaySlot::WantedWork => Self::WorkFetches,
            RelaySlot::Transactions => Self::TransactionFetches,
            RelaySlot::Other => Self::RelayOther,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct TrackedRequestId {
    pub(super) lane: ProtocolLane,
    pub(super) id: OutboundRequestId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PendingKind {
    Hello,
    Cuts,
    WorkBody,
    /// A block the local finality waits for, asked whole over the sync lane because its compact
    /// form lacked transactions.
    WantedWork,
    PeerList,
    CutInventory,
    WorkInventory,
    TransactionInventory,
    LiveWorkFetch,
    WorkTransactionsFetch,
    TransactionFetch,
    SnapshotBridgeVotes,
    SnapshotBridgeFetch,
    PrivateInventory,
    PrivateFetch,
    AheadProbe,
}

impl PendingKind {
    pub(super) fn requires_reconnect(self) -> bool {
        matches!(self, Self::Cuts | Self::WorkBody)
    }

    fn capacity_class(self, lane: ProtocolLane) -> PendingCapacityClass {
        match (lane, self) {
            (ProtocolLane::Sync, Self::WorkBody) => PendingCapacityClass::SyncBody,
            (ProtocolLane::Sync, Self::WantedWork) => PendingCapacityClass::WantedBody,
            (ProtocolLane::Sync, _) => PendingCapacityClass::SyncControl,
            (
                ProtocolLane::Relay,
                Self::CutInventory
                | Self::WorkInventory
                | Self::TransactionInventory
                | Self::PrivateInventory,
            ) => PendingCapacityClass::Announcements,
            (ProtocolLane::Relay, Self::LiveWorkFetch | Self::WorkTransactionsFetch) => {
                PendingCapacityClass::WorkFetches
            }
            (ProtocolLane::Relay, Self::TransactionFetch) => {
                PendingCapacityClass::TransactionFetches
            }
            (ProtocolLane::Relay, _) => PendingCapacityClass::RelayOther,
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum ExpectedRelayResponse {
    None,
    Announcements(Vec<InventoryId>),
    Work(Vec<Hash384>),
    /// The blocks wait here for the transactions their sender was asked for.
    WorkTransactions(Vec<PartialWork>),
    Transactions(Vec<Hash384>),
    /// The bridge that continues from this head.
    SnapshotBridge(Box<FinalizedHead>),
    PrivateItems {
        asked: Vec<tenrai_traidag::tsp2::cut_items::Tsp2ItemId>,
        fetch: super::private_relay::PrivateFetchTicket,
    },
    /// The private items an announcement names, told again when it never arrived.
    PrivateInventory(Vec<tenrai_traidag::tsp2::cut_items::Tsp2ItemId>),
}

#[derive(Debug, Eq, PartialEq)]
pub(super) struct PendingRequest {
    pub(super) peer: PeerId,
    pub(super) kind: PendingKind,
    pub(super) work_tickets: Vec<WorkTicket>,
    /// The sync session the tickets belong to when another peer serves them.
    pub(super) owner: Option<PeerId>,
    pub(super) expected_relay_response: ExpectedRelayResponse,
    live_response_bytes: u64,
    transaction_response_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ResponseLookupError {
    Missing,
    WrongPeer,
}

impl PendingRequest {
    pub(super) fn sync(peer: PeerId, message: &PeerMessage) -> Option<Self> {
        let kind = match message {
            PeerMessage::Hello(_) => PendingKind::Hello,
            PeerMessage::GetCuts { .. } => PendingKind::Cuts,
            PeerMessage::GetWork { .. } => PendingKind::WorkBody,
            PeerMessage::GetPeers => PendingKind::PeerList,
            _ => return None,
        };
        Some(Self {
            peer,
            kind,
            work_tickets: Vec::new(),
            expected_relay_response: ExpectedRelayResponse::None,
            live_response_bytes: 0,
            transaction_response_bytes: 0,
            owner: None,
        })
    }

    pub(super) fn ahead_probe(peer: PeerId) -> Self {
        Self {
            peer,
            kind: PendingKind::AheadProbe,
            work_tickets: Vec::new(),
            expected_relay_response: ExpectedRelayResponse::None,
            live_response_bytes: 0,
            transaction_response_bytes: 0,
            owner: None,
        }
    }

    pub(super) fn work_sync(peer: PeerId, tickets: Vec<WorkTicket>) -> Self {
        Self {
            peer,
            kind: PendingKind::WorkBody,
            work_tickets: tickets,
            expected_relay_response: ExpectedRelayResponse::None,
            live_response_bytes: 0,
            transaction_response_bytes: 0,
            owner: None,
        }
    }

    /// Bodies of `owner`'s sync that another peer holding the same cuts serves.
    pub(super) fn shared_work_sync(peer: PeerId, owner: PeerId, tickets: Vec<WorkTicket>) -> Self {
        Self {
            owner: Some(owner),
            ..Self::work_sync(peer, tickets)
        }
    }

    /// Blocks the local finality waits for, asked whole of a peer that sent them in compact form.
    pub(super) fn wanted_work(peer: PeerId, ids: Vec<Hash384>) -> Self {
        Self {
            peer,
            kind: PendingKind::WantedWork,
            work_tickets: Vec::new(),
            expected_relay_response: ExpectedRelayResponse::Work(ids),
            live_response_bytes: 0,
            transaction_response_bytes: 0,
            owner: None,
        }
    }

    pub(super) fn cut_inventory(peer: PeerId, id: Hash384) -> Self {
        Self {
            peer,
            kind: PendingKind::CutInventory,
            work_tickets: Vec::new(),
            expected_relay_response: ExpectedRelayResponse::Announcements(vec![InventoryId::Cut(
                id,
            )]),
            live_response_bytes: 0,
            transaction_response_bytes: 0,
            owner: None,
        }
    }

    pub(super) fn work_inventory(peer: PeerId, ids: &[Hash384]) -> Option<Self> {
        valid_content_ids(ids, super::super::wire::MAX_WORK_INVENTORY_IDS).then(|| Self {
            peer,
            kind: PendingKind::WorkInventory,
            work_tickets: Vec::new(),
            expected_relay_response: ExpectedRelayResponse::Announcements(
                ids.iter().copied().map(InventoryId::Work).collect(),
            ),
            live_response_bytes: 0,
            transaction_response_bytes: 0,
            owner: None,
        })
    }

    pub(super) fn private_inventory(
        peer: PeerId,
        ids: &[tenrai_traidag::tsp2::cut_items::Tsp2ItemId],
    ) -> Option<Self> {
        Some(Self {
            peer,
            kind: PendingKind::PrivateInventory,
            work_tickets: Vec::new(),
            expected_relay_response: ExpectedRelayResponse::PrivateInventory(ids.to_vec()),
            live_response_bytes: 0,
            transaction_response_bytes: 0,
            owner: None,
        })
    }

    pub(super) fn private_fetch(
        fetch: super::private_relay::PrivateFetchTicket,
        ids: &[tenrai_traidag::tsp2::cut_items::Tsp2ItemId],
    ) -> Option<Self> {
        (!ids.is_empty() && fetch.source.session_generation.is_some()).then(|| Self {
            peer: fetch.source.peer,
            kind: PendingKind::PrivateFetch,
            work_tickets: Vec::new(),
            expected_relay_response: ExpectedRelayResponse::PrivateItems {
                asked: ids.to_vec(),
                fetch,
            },
            live_response_bytes: 0,
            transaction_response_bytes: 0,
            owner: None,
        })
    }

    pub(super) fn transaction_inventory(peer: PeerId, ids: &[Hash384]) -> Option<Self> {
        valid_content_ids(ids, MAX_TRANSACTION_INVENTORY_IDS).then(|| Self {
            peer,
            kind: PendingKind::TransactionInventory,
            work_tickets: Vec::new(),
            expected_relay_response: ExpectedRelayResponse::Announcements(
                ids.iter().copied().map(InventoryId::Transaction).collect(),
            ),
            live_response_bytes: 0,
            transaction_response_bytes: 0,
            owner: None,
        })
    }

    pub(super) fn live_work_fetch(
        peer: PeerId,
        ids: &[Hash384],
        limits: LiveWorkLimits,
    ) -> Option<Self> {
        (!ids.is_empty() && ids.len() <= MAX_LIVE_WORK_IDS).then_some(())?;
        Some(Self {
            peer,
            kind: PendingKind::LiveWorkFetch,
            work_tickets: Vec::new(),
            expected_relay_response: ExpectedRelayResponse::Work(ids.to_vec()),
            live_response_bytes: limits.reservation_for(ids.len())?,
            transaction_response_bytes: 0,
            owner: None,
        })
    }

    /// `Err` hands the blocks back when one request cannot carry them.
    pub(super) fn work_transactions_fetch(
        peer: PeerId,
        partials: Vec<PartialWork>,
        limits: LiveWorkLimits,
    ) -> Result<Self, Vec<PartialWork>> {
        let bytes = (!partials.is_empty() && partials.len() <= MAX_LIVE_WORK_IDS)
            .then(|| limits.reservation_for(partials.len()))
            .flatten();
        let Some(live_response_bytes) = bytes else {
            return Err(partials);
        };
        Ok(Self {
            peer,
            kind: PendingKind::WorkTransactionsFetch,
            work_tickets: Vec::new(),
            live_response_bytes,
            expected_relay_response: ExpectedRelayResponse::WorkTransactions(partials),
            transaction_response_bytes: 0,
            owner: None,
        })
    }

    pub(super) fn snapshot_bridge_votes(peer: PeerId) -> Self {
        Self {
            peer,
            kind: PendingKind::SnapshotBridgeVotes,
            work_tickets: Vec::new(),
            expected_relay_response: ExpectedRelayResponse::None,
            live_response_bytes: 0,
            transaction_response_bytes: 0,
            owner: None,
        }
    }

    pub(super) fn snapshot_bridge_fetch(peer: PeerId, source: FinalizedHead) -> Self {
        Self {
            peer,
            kind: PendingKind::SnapshotBridgeFetch,
            work_tickets: Vec::new(),
            expected_relay_response: ExpectedRelayResponse::SnapshotBridge(Box::new(source)),
            live_response_bytes: 0,
            transaction_response_bytes: 0,
            owner: None,
        }
    }

    pub(super) fn transaction_fetch(peer: PeerId, ids: &[Hash384]) -> Option<Self> {
        valid_transaction_ids(ids).then_some(())?;
        Some(Self {
            peer,
            kind: PendingKind::TransactionFetch,
            work_tickets: Vec::new(),
            expected_relay_response: ExpectedRelayResponse::Transactions(ids.to_vec()),
            live_response_bytes: 0,
            transaction_response_bytes: transaction_response_bytes(MAX_TRANSACTION_RESPONSE_ITEMS)?,
            owner: None,
        })
    }
}

struct PendingByteCapacity {
    global_limit: u64,
    peer_limit: u64,
    global_used: u64,
    per_peer: HashMap<PeerId, u64>,
}

#[cfg(test)]
#[path = "tests/request_tracker.rs"]
mod tests;
