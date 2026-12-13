use super::identity_gate::PublicGate;
use super::{
    PublicP2pConfig,
    admission::IpAdmission,
    behaviour::{Behaviour, BehaviourEvent},
    bootstrap_serve::BootstrapServeState,
    connected,
    discovery::PeerDiscovery,
    inventory::InventoryId,
    live_work::{LiveWorkLimits, LiveWorkOutcome, LiveWorkQueue},
    partial_work::PartialWorkQueue,
    peer_directory::DirectoryServer,
    relay::{RelayFetch, RelayState},
    relay_admission::RelayCircuitQuota,
    request_tracker::{
        MAX_PENDING_WORK_FETCHES_PER_PEER, PendingRequest, ProtocolLane, RequestTracker,
    },
    seed_recovery::{DirectoryLookup, DirectoryPeers},
    serve_budget::ByteBudget,
    session::{
        CONFLICTING_FINALIZED_HEAD, CutPlanTicket, Deferred, PeerSession, ResponseClass, SyncFault,
        WorkSyncRequest,
    },
    sync_serve::{HistoricalServeWorkers, SyncServeBudget, WaitingHistory},
    waiting_transactions::WaitingTransactions,
    wanted_timeline::Detour,
    work::{
        CutApplyMode, LiveCutOutcome, ResponseError, ResponseReservation, ResponseRoute,
        ResponseServe, Work, WorkCompletion, start_work,
    },
};
use crate::p2p::{
    bootstrap_server::BootstrapPackageResponder,
    host::{Acceptance, HistoryRecoveryNotice, HostError, NodeHost, host_error},
    node_auth::NodeIdentityId,
};
use futures_util::StreamExt;
use libp2p::{
    PeerId, Swarm,
    core::ConnectedPoint,
    swarm::{ConnectionId, SwarmEvent},
};
use std::{
    cmp::Reverse,
    collections::{HashMap, HashSet, VecDeque},
    io,
    sync::Arc,
    time::{Duration, Instant},
};
use tenrai_primitives::{Hash384, params::node::LIVE_WORK_CATCH_UP_CUTS};
use tokio::sync::{Semaphore, mpsc};
use tokio::time::{self, MissedTickBehavior};
use tracing::{debug, error, info, warn};

use super::super::{
    codec::{WireRequest, WireResponse},
    invalid_data, links,
    metrics::PressureSample,
    wire::{Hello, MAX_FRAME_BYTES, PeerMessage, WorkPositions},
};

/// How long no connected peer may hold what comes next before this node goes for a snapshot.
const HISTORY_GAP_HOLD: Duration = Duration::from_secs(60);
const HISTORY_GAP_WARNING: Duration = Duration::from_secs(600);

pub(super) mod bridges;
mod dispatch;
pub(super) mod packages;

#[cfg(test)]
#[path = "runner/completion_tests.rs"]
pub(super) mod completion_tests;

use dispatch::{
    announce_cut, announce_work, apply_ready_cut, dispatch_cut_requests, dispatch_live_work,
    dispatch_pending_sync_validations, dispatch_ready_cuts, dispatch_relay,
    dispatch_sync_cut_plans, dispatch_work_sync_requests, flush_transaction_announcements,
    flush_work_announcements,
};

// Foreign history serving is a small best-effort lane; snapshot packages share its threads.
const SNAPSHOT_SERVE_WORK: usize = 2;
const SYNC_RESPONSE_BUDGET_SLOTS: usize = 1;
const RELAY_RESPONSE_BUDGET_SLOTS: usize = 3;
pub(super) const MAX_RANGE_SERVE_PER_PEER: usize = 1;
const MAX_BLOCKING_SYNC_VALIDATION_WORK: usize = super::session::SYNC_VALIDATIONS_PER_SESSION;
/// Live blocks admitted at once: one per two cores, two to eight. A block's body, proof of work
/// and signatures are checked outside the engine lock, which each takes only for a moment, so
/// admissions run side by side; the other half of the cores is left to cut execution and to
/// transactions.
fn live_block_workers() -> usize {
    std::thread::available_parallelism().map_or(2, |cores| (cores.get() / 2).clamp(2, 8))
}
// A certified chain has one next cut, so two replays can only race each other.
const MAX_BLOCKING_CUT_APPLY_WORK: usize = 1;

/// Live relay work has a separate admission lane.
const MAX_BLOCKING_BODY_SERVE_WORK: usize = 32;
/// As many as a peer may ask for at once.
pub(super) const MAX_BODY_SERVE_PER_PEER: usize = MAX_PENDING_WORK_FETCHES_PER_PEER;
/// A catching-up peer keeps this many body requests in flight, and one for blocks its finality
/// waits for.
pub(super) const MAX_HISTORY_BODY_SERVE_PER_PEER: usize = super::session::WORK_REQUEST_WINDOW + 1;
const MAX_BLOCKING_TRANSACTION_WORK: usize = 2;
/// Private proofs keep their worker slots through disconnects, retries and completion delivery.
pub(super) const MAX_BLOCKING_PRIVATE_ITEM_WORK: usize = 4;
const MAX_BLOCKING_COMPLETIONS: usize = 128;
/// History requests held for a busy serve worker, across all identities.
const MAX_WAITING_HISTORY: usize = 24;
const MAX_RETIRED_CONNECTIONS: usize = 64;
const MAX_ADOPTABLE_DUPLICATES: usize = 64;
const PEER_EXCHANGE_REFRESH_INTERVAL: Duration = Duration::from_secs(5 * 60);
const PEERBOOK_INITIAL_FLUSH_DELAY: Duration = Duration::from_secs(30);
const PEERBOOK_FLUSH_INTERVAL: Duration = Duration::from_secs(5 * 60);
pub(crate) const SYNC_ANTI_ENTROPY_INTERVAL: Duration = Duration::from_secs(15);
const RELAY_DISPATCH_INTERVAL: Duration = Duration::from_millis(100);
/// A relay tick this late, or this long, means something held the swarm loop up; it is logged.
const SLOW_RELAY_TICK: Duration = Duration::from_secs(1);
/// Held up this long, the loop left its peers without an answer for long enough to give up on it.
const STALLED_RELAY_TICK: Duration = Duration::from_secs(5);
const MAX_RELAY_DISPATCHES_PER_TICK: usize = 8;
const SYNC_STAGE_CLEANUP_RETRY_INITIAL: Duration = Duration::from_secs(1);
/// How long a sync cut waits for its private items before the sync starts over: four mainnet cut
/// intervals, time for the relay to fetch them from more than one peer.
const PRIVATE_ITEMS_WAIT: Duration = Duration::from_secs(10);
const SYNC_STAGE_CLEANUP_RETRY_MAX: Duration = Duration::from_secs(30);

pub(super) const REJECT_INCOMPATIBLE: u8 = 1;
pub(super) const REJECT_PROTOCOL: u8 = 2;
pub(super) const REJECT_BUSY: u8 = 3;
pub(super) const REJECT_UNAVAILABLE: u8 = 4;

/// Sending a refusal is never itself misconduct; only invalid data is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Refused {
    Transient,
    Incompatible,
    Request,
}

pub(super) const fn refusal_of(code: u8) -> Refused {
    match code {
        REJECT_INCOMPATIBLE => Refused::Incompatible,
        REJECT_BUSY | REJECT_UNAVAILABLE => Refused::Transient,
        _ => Refused::Request,
    }
}

macro_rules! mark {
    ($state:expr, $peer:expr, $event:expr) => {
        #[cfg(test)]
        {
            crate::p2p::swarm::trace::record($state.local_peer, $peer, $event, String::new());
        }
    };
    ($state:expr, $peer:expr, $event:expr, $detail:expr) => {
        #[cfg(test)]
        {
            crate::p2p::swarm::trace::record($state.local_peer, $peer, $event, $detail);
        }
    };
}

mod ahead_probe;
use ahead_probe::{ahead_checked, dispatch_ahead_probe};
pub(in crate::p2p::swarm) use ahead_probe::{ahead_probe_answered, ahead_probe_failed};
mod run_loop;
pub(in crate::p2p::swarm) use run_loop::*;
mod events;
use events::*;
mod completion;
use completion::*;
mod fetching;
pub(in crate::p2p::swarm) use fetching::*;
mod ranges;
pub(in crate::p2p::swarm) use ranges::*;
mod sync_requests;
pub(in crate::p2p::swarm) use sync_requests::*;
mod stall_dump;
pub(in crate::p2p::swarm) use stall_dump::*;

pub(super) use mark;

pub(super) struct RunnerState {
    pub(super) sessions: HashMap<PeerId, PeerSession>,
    next_session_generation: u64,
    next_sync_stage_owner: u64,
    active_sync_stage: Option<CutPlanTicket>,
    retired_sync_stages: VecDeque<CutPlanTicket>,
    sync_stage_cleanup_retry: Option<SyncStageCleanupRetry>,
    pub(super) requests: RequestTracker,
    pub(super) live_work: LiveWorkQueue,
    /// When the blocks the finality waits for were wanted, queued and admitted, for the logs.
    pub(super) wanted_timeline: super::wanted_timeline::WantedTimeline,
    pub(super) partial_work: PartialWorkQueue,
    pub(super) waiting_transactions: WaitingTransactions,
    pub(super) admission: IpAdmission,
    pub(super) gate: Arc<PublicGate>,
    local_identity: NodeIdentityId,
    pub(super) discovery: PeerDiscovery,
    preferred_sync_peer: Option<PeerId>,
    seed_peers: HashSet<PeerId>,
    active_sync_peer: Option<PeerId>,
    /// Since when no connected peer holds what comes next.
    history_gap_since: Option<(tenrai_traidag::FinalizedHead, Instant)>,
    history_gap_warned: Option<Instant>,
    /// The head that stood still under a peer that is ahead, for the stall dump.
    pub(super) stall: StallWatch,
    catching_up_advertised: bool,
    pub(super) relay: RelayState,
    pub(super) private_relay: super::private_relay::PrivateRelay,
    /// The sync cut that waits for its private items, and since when.
    pub(super) private_items_wait: Option<(CutPlanTicket, std::time::Instant)>,
    pub(super) silence: super::silence::SilentPeers,
    pub(super) sync_hedges: super::sync_hedge::SyncHedges,
    pub(super) sync_rates: super::sync_rate::SyncRates,
    pub(super) request_stats: super::request_stats::RequestStats,
    pub(super) deferred_inventory: super::inventory_check::DeferredInventory,
    /// Connections closed in favour of a newer one to the same peer; their failed requests
    /// are retried instead of being held against the peer.
    retired_connections: VecDeque<ConnectionId>,
    duplicates: links::Duplicates,
    /// Held duplicates the peer opened, kept with their endpoint in case the peer starts its
    /// session on one of them.
    adoptable: HashMap<ConnectionId, (PeerId, ConnectedPoint)>,
    dial_failures: links::DialFailures,
    relay_circuits: RelayCircuitQuota,
    pub(super) sync_dispatch_cursor: usize,
    pub(super) relay_fanout: usize,
    pub(super) relay_limits: super::session::RelayLimits,
    /// The widest block any rule set admits; a compact block is rebuilt within it.
    pub(super) work_body: tenrai_traidag::WorkBodyLimits,
    #[cfg(test)]
    pub(super) local_peer: PeerId,
    pub(super) metrics: Arc<crate::p2p::metrics::SwarmMetrics>,
    response_bytes: ByteBudget,
    sync_response_bytes: ByteBudget,
    sync_serve: SyncServeBudget,
    historical_serve_workers: HistoricalServeWorkers,
    waiting_history: WaitingHistory<super::sync_lane::HeldHistoryRequest>,
    bootstrap: Option<BootstrapServeState>,
    pub(super) addresses: super::address_lane::AddressGossip,
    relay_clients: super::relay_service::RelayClients,
    relay_hints: super::relay_service::RelayHints,
    isolated: bool,
    /// The certified cut this node last failed to replay to the same state, logged once.
    divergent_cut: Option<Hash384>,
    pub(super) bridges: bridges::BridgeLane,
    pub(super) packages: packages::PackageLane,
    ahead_probe: ahead_probe::AheadProbe,
}

struct SyncStageCleanupRetry {
    ticket: CutPlanTicket,
    retry_at: std::time::Instant,
    delay: Duration,
}

fn next_sync_stage_cleanup_delay(
    retry: Option<&SyncStageCleanupRetry>,
    ticket: CutPlanTicket,
) -> Duration {
    retry
        .filter(|retry| retry.ticket == ticket)
        .map(|retry| {
            retry
                .delay
                .checked_mul(2)
                .unwrap_or(SYNC_STAGE_CLEANUP_RETRY_MAX)
                .min(SYNC_STAGE_CLEANUP_RETRY_MAX)
        })
        .unwrap_or(SYNC_STAGE_CLEANUP_RETRY_INITIAL)
}

impl RunnerState {
    pub(super) fn has_local_sync_backlog(&self) -> bool {
        self.sessions
            .values()
            .any(PeerSession::has_verified_sync_plan)
    }

    /// The active source is asked for its next range while the leading cut is still applied.
    fn request_range_ahead(&mut self, swarm: &mut Swarm<Behaviour>) {
        let Some(peer) = self.active_sync_peer else {
            return;
        };
        if !self.requests.can_insert(ProtocolLane::Sync, peer) {
            return;
        }
        let now = std::time::Instant::now();
        let Some(request) = self
            .sessions
            .get_mut(&peer)
            .filter(|session| !session.deferred(Deferred::Range))
            .and_then(|session| session.request_range_ahead_at(now))
        else {
            return;
        };
        send_or_disconnect(swarm, self, peer, request);
    }

    /// Status claims select sources; only locally verified QCs can pause ingress or exports.
    pub(super) fn advertises_catching_up_at(&self, node: &NodeHost, local_height: u64) -> bool {
        node.verified_sync_height()
            .is_some_and(|height| height > local_height)
    }
    /// A node that follows the network through its sync trails it by the cuts still on their way,
    /// so it keeps fetching live blocks while at most `LIVE_WORK_CATCH_UP_CUTS` verified cuts
    /// behind: they wait parked for the cut they build on and are checked on its state, and the
    /// sync finds them in the pool. Further behind, the cuts it syncs bring them.
    pub(super) fn too_far_behind_for_live_work(&self, node: &NodeHost, local_height: u64) -> bool {
        node.verified_sync_height()
            .is_some_and(|height| height > local_height.saturating_add(LIVE_WORK_CATCH_UP_CUTS))
    }
    pub(super) fn too_far_behind_for_transactions(
        &self,
        node: &NodeHost,
        local_height: u64,
    ) -> bool {
        self.advertises_catching_up_at(node, local_height)
    }

    fn retire_connection(&mut self, connection: ConnectionId) {
        if self.retired_connections.len() >= MAX_RETIRED_CONNECTIONS {
            self.retired_connections.pop_front();
        }
        self.retired_connections.push_back(connection);
    }

    pub(super) fn was_retired(&self, connection: ConnectionId) -> bool {
        self.retired_connections.contains(&connection)
    }

    pub(super) fn admit_historical_sync_request(&mut self, peer: PeerId) -> bool {
        let Some(identity) = self
            .sessions
            .get(&peer)
            .and_then(PeerSession::node_identity)
        else {
            return false;
        };
        self.sync_serve
            .admit_at(identity, std::time::Instant::now())
    }

    pub(super) fn reserve_historical_sync_worker(
        &mut self,
        peer: PeerId,
    ) -> Option<NodeIdentityId> {
        let identity = self
            .sessions
            .get(&peer)
            .and_then(PeerSession::node_identity)?;
        self.historical_serve_workers
            .reserve(identity)
            .then_some(identity)
    }

    pub(super) fn release_historical_sync_worker(&mut self, identity: NodeIdentityId) -> bool {
        self.historical_serve_workers.release(identity)
    }

    /// Whether a history request from `peer` would find a serve worker now; a peer without a
    /// known identity is left to the usual checks.
    pub(super) fn historical_worker_free_for(&self, peer: PeerId) -> bool {
        self.sessions
            .get(&peer)
            .and_then(PeerSession::node_identity)
            .is_none_or(|identity| self.historical_serve_workers.is_free(identity))
    }

    /// Holds a history request until its identity's worker is free, within bounds; gives the
    /// request back when it has to be refused instead.
    pub(super) fn hold_history_request(
        &mut self,
        held: super::sync_lane::HeldHistoryRequest,
    ) -> Option<super::sync_lane::HeldHistoryRequest> {
        let Some(identity) = self
            .sessions
            .get(&held.peer)
            .and_then(PeerSession::node_identity)
        else {
            return Some(held);
        };
        self.waiting_history.hold(identity, held).err()
    }

    /// The oldest held history request whose identity has a free worker again.
    pub(super) fn take_waiting_history(&mut self) -> Option<super::sync_lane::HeldHistoryRequest> {
        let workers = &self.historical_serve_workers;
        self.waiting_history
            .take_next(|identity| workers.is_free(identity))
    }

    pub(super) fn identity_is_active_elsewhere(
        &self,
        peer: PeerId,
        identity: NodeIdentityId,
    ) -> bool {
        self.sessions.iter().any(|(known_peer, session)| {
            *known_peer != peer && session.node_identity() == Some(identity)
        })
    }

    fn queue_retired_sync_stage(&mut self, ticket: CutPlanTicket) {
        if !self.retired_sync_stages.contains(&ticket) {
            self.retired_sync_stages.push_back(ticket);
        }
    }

    fn retry_sync_stage_cleanup_if_due(&mut self, now: std::time::Instant) {
        let Some(retry) = self.sync_stage_cleanup_retry.take() else {
            return;
        };
        if self.active_sync_stage != Some(retry.ticket) {
            return;
        }
        if retry.retry_at > now {
            self.sync_stage_cleanup_retry = Some(retry);
            return;
        }
        self.active_sync_stage = None;
        self.queue_retired_sync_stage(retry.ticket);
    }

    fn retry_sync_stage_cleanup(&mut self, ticket: CutPlanTicket) {
        let delay = next_sync_stage_cleanup_delay(self.sync_stage_cleanup_retry.as_ref(), ticket);
        self.sync_stage_cleanup_retry = Some(SyncStageCleanupRetry {
            ticket,
            retry_at: std::time::Instant::now() + delay,
            delay,
        });
    }

    fn finish_sync_stage_cleanup(&mut self, ticket: CutPlanTicket) {
        if self.active_sync_stage == Some(ticket) {
            self.active_sync_stage = None;
        }
        if self
            .sync_stage_cleanup_retry
            .as_ref()
            .is_some_and(|retry| retry.ticket == ticket)
        {
            self.sync_stage_cleanup_retry = None;
        }
    }

    fn collect_retired_sync_stages(&mut self) {
        let mut retired = Vec::new();
        for session in self.sessions.values_mut() {
            while let Some(ticket) = session.take_retired_stage() {
                retired.push(ticket);
            }
        }
        for ticket in retired {
            self.queue_retired_sync_stage(ticket);
        }
        if self
            .active_sync_stage
            .is_some_and(|ticket| self.retired_sync_stages.contains(&ticket))
        {
            self.active_sync_stage = None;
        }
    }
}

#[cfg(test)]
#[path = "tests/runner.rs"]
mod tests;
