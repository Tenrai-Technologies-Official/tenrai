use super::super::{
    P2P_WIRE_VERSION, invalid_data,
    node_auth::NodeIdentityId,
    wire::{Hello, MAX_CUTS, MAX_WORK_IDS, PeerMessage},
};
#[cfg(test)]
use super::runner::MAX_BODY_SERVE_PER_PEER;
use super::runner::{MAX_HISTORY_BODY_SERVE_PER_PEER, MAX_RANGE_SERVE_PER_PEER};
use super::serve_budget::ByteBudget;
use crate::chain::follow::{CutAnnouncement, RawWorkPayload};
use crate::p2p::host::{HostError, NodeHost};
use crate::{StorageCapability, StorageMode};
use libp2p::swarm::ConnectionId;
use std::{
    cmp::Reverse,
    collections::VecDeque,
    fmt, io,
    time::{Duration, Instant},
};
use tenrai_primitives::Hash384;
use tenrai_traidag::FinalizedHead;

mod exchange_budget;
mod ranges;
pub(in crate::p2p::swarm) use exchange_budget::*;

const REMOTE_REQUEST_WINDOW: Duration = Duration::from_secs(60);
const EMPTY_CUT_RANGE_COOLDOWN: Duration = Duration::from_secs(15);
const RANGE_RETRY_INITIAL: Duration = Duration::from_millis(250);
const RANGE_RETRY_MAX: Duration = Duration::from_secs(4);
const BODY_RETRY_INITIAL: Duration = Duration::from_millis(100);
const BODY_RETRY_MAX: Duration = Duration::from_secs(2);
const STATUS_RETRY_INITIAL: Duration = Duration::from_millis(100);
const STATUS_RETRY_MAX: Duration = Duration::from_secs(2);
/// After this many answers in a row the peer is offered one more body request at a time.
const BODY_WINDOW_PROBE_ANSWERS: usize = 16;

const RELAY_HEADROOM: u32 = 2;
const RELAY_TRANSACTION_ALLOWANCE: u32 = 1_024;
const SESSION_REQUEST_ALLOWANCE: u32 = 64;
const MAX_LIVE_TRANSACTION_ADMISSIONS_PER_PEER: usize = 1;

const PEER_EXCHANGE_WINDOW: Duration = Duration::from_secs(5 * 60);
const RESPONSE_HEADROOM: usize = 2;
pub(super) const CONFLICTING_FINALIZED_HEAD: &str = "peer advertised a conflicting finalized head";
/// A node only closes the gap by pulling faster than the chain produces.
const CATCH_UP_MULTIPLE: usize = 4;
pub(super) const WORK_REQUEST_WINDOW: usize = 3;
/// Bodies of the planned cut checked at once; their staging stays under the engine lock.
pub(super) const SYNC_VALIDATIONS_PER_SESSION: usize = 4;
/// How many cuts may wait for their work before a peer is cut off.
pub(super) const MAX_PENDING_CUTS: usize = 2 * MAX_CUTS as usize;

pub(crate) mod pipeline;

use pipeline::{PlannedCut, Prefetch};

pub(crate) use pipeline::{
    CutPlanOutcome, CutPlanTicket, CutRangeAcceptance, ReadyCut, WorkResponse, WorkSyncRequest,
    WorkTicket,
};

/// Keeps local faults apart from peer faults that quarantine a session.
#[derive(Debug)]
pub(super) enum SyncFault {
    Peer(io::Error),
    FinalizedHeadConflict,
    Local(HostError),
}

pub(super) type SyncResult<T> = Result<T, SyncFault>;

impl SyncFault {
    #[cfg(test)]
    pub(super) fn peer_data(error: HostError) -> Self {
        Self::Peer(io::Error::new(
            io::ErrorKind::InvalidData,
            error.to_string(),
        ))
    }

    pub(super) fn local(error: HostError) -> Self {
        Self::Local(error)
    }
}

impl From<io::Error> for SyncFault {
    fn from(error: io::Error) -> Self {
        Self::Peer(error)
    }
}

impl fmt::Display for SyncFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Peer(error) => write!(formatter, "{error}"),
            Self::FinalizedHeadConflict => write!(formatter, "{CONFLICTING_FINALIZED_HEAD}"),
            Self::Local(error) => write!(formatter, "{error}"),
        }
    }
}

/// How the connection behind a session was opened.
#[derive(Clone, Debug)]
pub(super) struct PeerLink {
    pub(super) connection: ConnectionId,
    pub(super) address: String,
    pub(super) outbound: bool,
    pub(super) since: Instant,
}

/// Per-peer state for the certified-cut sync protocol.
pub(super) struct PeerSession {
    generation: u64,
    link: Option<PeerLink>,
    node_identity: Option<NodeIdentityId>,
    remote: Option<Hello>,
    synced_height: Option<u64>,
    range_unavailable_until: Option<Instant>,
    range_retry_until: Option<Instant>,
    range_retry_delay: Duration,
    pub(super) cut_request: Option<CutRequest>,
    pub(super) pending: VecDeque<CutAnnouncement>,
    pub(super) queued_requests: VecDeque<WorkTicket>,
    pub(super) in_flight: VecDeque<WorkTicket>,
    pub(super) buffered: VecDeque<BufferedWork>,
    pub(super) pending_validation: Option<PendingWork>,
    pub(super) validating_work: Vec<WorkTicket>,
    pub(super) planning_cut: Option<CutPlanTicket>,
    pub(super) planned_cut: Option<PlannedCut>,
    pub(super) prefetch: VecDeque<Prefetch>,
    pub(super) retired_stages: VecDeque<CutPlanTicket>,
    pub(super) max_certified_work: usize,
    pub(super) sync_epoch: u64,
    /// One cut at a time goes through the replay path per peer.
    pub(super) applying_cut: Option<CutPlanTicket>,
    /// Cleared by the next dispatch tick.
    deferred_range: bool,
    deferred_bodies: bool,
    /// The two latest ping round trips. The shorter one leaves out the queueing of a busy moment
    /// and still follows a link that changed; among peers that can serve it, the sync takes the
    /// closest.
    round_trips: [Option<Duration>; 2],
    /// Body requests this peer answers at once; a busy refusal lowers it.
    body_window: usize,
    body_answers: usize,
    body_retry_until: Option<Instant>,
    body_retry_delay: Duration,
    pub(super) serving_ranges: usize,
    pub(super) serving_bodies: usize,
    pub(super) serving_history_bodies: usize,
    live_transaction_admissions: usize,
    inbound_control: RequestBudget,
    outbound_relay_response_bytes: ByteBudget,
    outbound_sync_response_bytes: ByteBudget,
    outbound_transaction_announcements: ByteBudget,
    inbound_relay: RelayBudget,
    inbound_peer_exchange: PeerExchangeBudget,
    outbound_peer_exchange: PeerExchangeBudget,
    /// A peer exchange that found no free request slot; it goes out once one is free.
    peer_exchange_due: bool,
    /// The peer heard of the pending work this node held when the session began.
    greeted: bool,
    /// A status request that could not go out, or that the peer turned down as busy; it is
    /// asked again once the session is idle, or new cuts would wait for anti-entropy.
    status_refresh_due: bool,
    status_retry_until: Option<Instant>,
    status_retry_delay: Duration,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Deferred {
    Range,
    Bodies,
}

/// Response budgets keep optional history serving separate from live relay.
#[derive(Clone, Copy)]
pub(super) enum ResponseClass {
    Relay,
    HistoricalSync,
}

pub(super) struct CutRequest {
    pub(super) from_height: u64,
    pub(super) from_cut_id: Hash384,
}

pub(super) struct BufferedWork {
    pub(super) ticket: WorkTicket,
    pub(super) raw: RawWorkPayload,
}

pub(super) struct PendingWork {
    pub(super) raw: RawWorkPayload,
    pub(super) sync_epoch: u64,
    pub(super) ticket: WorkTicket,
}

/// The certified cuts a peer's last status claims: above its history floor up to its height.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ServedCuts {
    history_floor: u64,
    height: u64,
}

impl ServedCuts {
    /// Whether the bodies of the cut at `height` can be asked of this peer.
    pub(super) const fn holds(self, height: u64) -> bool {
        self.history_floor < height && height <= self.height
    }

    /// Whether any cut from `lowest` through `highest` can be asked of this peer.
    pub(super) const fn holds_any(self, lowest: u64, highest: u64) -> bool {
        lowest <= highest
            && self.history_floor < self.height
            && self.history_floor < highest
            && lowest <= self.height
    }
}

impl PeerSession {
    pub(super) fn new(relay: RelayLimits) -> Self {
        Self {
            generation: 0,
            link: None,
            node_identity: None,
            remote: None,
            synced_height: None,
            range_unavailable_until: None,
            range_retry_until: None,
            range_retry_delay: Duration::ZERO,
            cut_request: None,
            pending: VecDeque::new(),
            queued_requests: VecDeque::new(),
            in_flight: VecDeque::new(),
            buffered: VecDeque::new(),
            pending_validation: None,
            validating_work: Vec::new(),
            planning_cut: None,
            planned_cut: None,
            prefetch: VecDeque::new(),
            retired_stages: VecDeque::new(),
            max_certified_work: relay.certified_work_limit(),
            sync_epoch: 0,
            applying_cut: None,
            deferred_range: false,
            deferred_bodies: false,
            round_trips: [None; 2],
            body_window: WORK_REQUEST_WINDOW,
            body_answers: 0,
            body_retry_until: None,
            body_retry_delay: Duration::ZERO,
            serving_ranges: 0,
            serving_bodies: 0,
            serving_history_bodies: 0,
            live_transaction_admissions: 0,
            // Reserved so body traffic cannot starve the handshake.
            inbound_control: RequestBudget::with_limit(relay.inbound_control()),
            outbound_relay_response_bytes: ByteBudget::new(relay.response_bytes()),
            outbound_sync_response_bytes: ByteBudget::new(relay.response_bytes()),
            outbound_transaction_announcements: ByteBudget::with_refill(
                relay.transaction_announcements() / 4,
                relay.transaction_announcements(),
            ),
            inbound_relay: RelayBudget::new(relay),
            inbound_peer_exchange: PeerExchangeBudget::new(),
            outbound_peer_exchange: PeerExchangeBudget::new(),
            peer_exchange_due: false,
            greeted: false,
            status_refresh_due: false,
            status_retry_until: None,
            status_retry_delay: Duration::ZERO,
        }
    }

    pub(super) fn with_generation(mut self, generation: u64) -> Self {
        self.generation = generation;
        self
    }

    pub(super) const fn generation(&self) -> u64 {
        self.generation
    }

    pub(super) const fn matches_generation(&self, generation: u64) -> bool {
        self.generation == generation
    }

    pub(super) fn with_link(
        mut self,
        connection: ConnectionId,
        address: String,
        outbound: bool,
    ) -> Self {
        self.switch_link(connection, address, outbound);
        self
    }

    fn switch_link(&mut self, connection: ConnectionId, address: String, outbound: bool) {
        self.link = Some(PeerLink {
            connection,
            address,
            outbound,
            since: Instant::now(),
        });
    }

    pub(super) fn connection(&self) -> Option<ConnectionId> {
        self.link.as_ref().map(|link| link.connection)
    }

    pub(super) fn is_outbound(&self) -> bool {
        self.link.as_ref().is_some_and(|link| link.outbound)
    }

    pub(super) fn link(&self) -> Option<&PeerLink> {
        self.link.as_ref()
    }

    pub(super) fn is_authenticated(&self) -> bool {
        self.node_identity.is_some() && self.remote.is_some()
    }

    pub(super) fn node_identity(&self) -> Option<NodeIdentityId> {
        self.node_identity
    }

    pub(super) fn node_authenticated(&self) -> bool {
        self.node_identity.is_some()
    }

    /// The authenticated link still needs its first signed status exchange.
    pub(super) fn needs_initial_status(&self) -> bool {
        self.node_authenticated() && self.remote.is_none()
    }

    /// The first status goes out again once the wait after the peer's last busy answer passed.
    pub(super) fn initial_status_due_at(&self, now: Instant) -> bool {
        self.needs_initial_status() && !self.status_retry_until.is_some_and(|until| until > now)
    }

    pub(super) fn mark_node_authenticated(&mut self, identity: NodeIdentityId) -> io::Result<()> {
        match self.node_identity {
            Some(known) if known != identity => {
                Err(invalid_data("peer changed its ML-DSA node identity"))
            }
            Some(_) => Ok(()),
            None => {
                self.node_identity = Some(identity);
                Ok(())
            }
        }
    }

    pub(super) fn take_inbound_request(&mut self) -> io::Result<()> {
        self.inbound_control.take()
    }

    pub(super) fn reserve_response_at(
        &mut self,
        now: Instant,
        bytes: usize,
        class: ResponseClass,
    ) -> bool {
        match class {
            ResponseClass::Relay => self.outbound_relay_response_bytes.reserve_at(now, bytes),
            ResponseClass::HistoricalSync => {
                self.outbound_sync_response_bytes.reserve_at(now, bytes)
            }
        }
    }

    pub(super) fn release_response_at(
        &mut self,
        generation: u64,
        now: Instant,
        bytes: usize,
        class: ResponseClass,
    ) -> Option<bool> {
        self.matches_generation(generation).then(|| match class {
            ResponseClass::Relay => self.outbound_relay_response_bytes.release_at(now, bytes),
            ResponseClass::HistoricalSync => {
                self.outbound_sync_response_bytes.release_at(now, bytes)
            }
        })
    }

    pub(super) fn settle_response_at(
        &mut self,
        generation: u64,
        now: Instant,
        reserved: usize,
        actual: usize,
        class: ResponseClass,
    ) -> Option<bool> {
        self.matches_generation(generation).then(|| match class {
            ResponseClass::Relay => self
                .outbound_relay_response_bytes
                .settle_at(now, reserved, actual),
            ResponseClass::HistoricalSync => self
                .outbound_sync_response_bytes
                .settle_at(now, reserved, actual),
        })
    }

    /// Relay inventory has its own count and byte-adjacent identifier budget.
    pub(super) fn take_relay_request(&mut self, inventory_ids: usize) -> io::Result<()> {
        self.inbound_relay.take(inventory_ids)
    }

    /// Stays under what the peer accepts; it disconnects above its inventory budget.
    pub(super) fn take_transaction_announcements(&mut self, now: Instant, ids: usize) -> bool {
        self.outbound_transaction_announcements.take_at(now, ids)
    }

    pub(super) fn take_peer_exchange_request(&mut self) -> io::Result<()> {
        self.inbound_peer_exchange.take()
    }

    pub(super) fn request_peer_exchange(&mut self) -> bool {
        self.is_authenticated() && self.outbound_peer_exchange.take().is_ok()
    }

    /// True once, after the first status exchange.
    pub(super) fn request_greeting(&mut self) -> bool {
        self.is_authenticated() && !std::mem::replace(&mut self.greeted, true)
    }

    pub(super) fn defer_peer_exchange(&mut self) {
        self.peer_exchange_due = true;
    }

    pub(super) fn take_due_peer_exchange(&mut self) -> bool {
        std::mem::take(&mut self.peer_exchange_due)
    }

    pub(super) fn defer_status_refresh(&mut self) {
        self.status_refresh_due = true;
    }

    /// The wait doubles with each busy answer, so the retries never use up the request budget
    /// the peer keeps for this node.
    pub(super) fn back_off_status_refresh_at(&mut self, now: Instant) {
        self.status_refresh_due = true;
        let delay = if self.status_retry_delay.is_zero() {
            STATUS_RETRY_INITIAL
        } else {
            self.status_retry_delay
                .saturating_mul(2)
                .min(STATUS_RETRY_MAX)
        };
        self.status_retry_delay = delay;
        self.status_retry_until = Some(now + delay);
    }

    pub(super) fn take_due_status_refresh_at(&mut self, now: Instant) -> bool {
        self.status_refresh_due
            && self.ready_for_status_refresh()
            && !self.status_retry_until.is_some_and(|until| until > now)
            && {
                self.status_refresh_due = false;
                true
            }
    }
}

#[cfg(test)]
#[path = "tests/sync/session.rs"]
mod tests;
