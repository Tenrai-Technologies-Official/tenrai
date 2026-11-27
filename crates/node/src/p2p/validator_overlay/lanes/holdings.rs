use super::{
    behaviour::Behaviour,
    runner::{REJECT_BUSY, REJECT_PROTOCOL, RunnerState},
};
use crate::chain::private_stage::{PrivateRelayTurn, item_digest};
use crate::p2p::{
    codec::{ConsensusRequest, ConsensusResponse, HoldingsReport, MAX_HOLDINGS_PER_REPORT},
    host::NodeHost,
};
use libp2p::{
    PeerId, Swarm,
    request_response::{self, OutboundRequestId},
};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    time::{Duration, Instant},
};
use tenrai_primitives::Hash384;
use tracing::debug;

/// New pool entries go out this often, in one report per member.
pub(super) const HOLDINGS_INTERVAL: Duration = Duration::from_millis(200);
/// Without new blocks a member still hears from this node this often, and at once when its
/// finalized height moves.
const HEARTBEAT: Duration = Duration::from_secs(1);
/// What waits for one member; one that cannot keep up loses the oldest entries.
const MAX_WAITING_PER_MEMBER: usize = 4_096;
/// Reports one member may send within a second; more are answered busy.
const MAX_REPORTS_PER_SECOND: u32 = 50;
/// Refresh reports for items that can outlive a peer's holdings cache.
const PRIVATE_REPORT_AGAIN: Duration = Duration::from_secs(120);

/// Tells every member which blocks and private items entered this node's pools and how far it
/// finalized, so that a proposer names what a quorum that can vote already holds. Reports go only
/// over a member's own session and are never forwarded: the session proves who holds the data.
#[derive(Default)]
pub(super) struct HoldingsLane {
    members: HashMap<PeerId, MemberLane>,
    in_flight: HashMap<OutboundRequestId, PeerId>,
    snapshot_due: HashSet<PeerId>,
    received: HashMap<PeerId, (Instant, u32)>,
    finalized_height: u64,
    /// The private items the members heard of, and when.
    private_reported: HashMap<Hash384, Instant>,
}

#[derive(Default)]
struct MemberLane {
    waiting: VecDeque<Hash384>,
    sending: bool,
    sent: Option<(Instant, u64)>,
}

impl MemberLane {
    fn due(&self, finalized_height: u64, now: Instant) -> bool {
        !self.sending
            && (!self.waiting.is_empty()
                || self.sent.is_none_or(|(at, height)| {
                    height != finalized_height || now.saturating_duration_since(at) >= HEARTBEAT
                }))
    }
}

impl HoldingsLane {
    /// A block entered the local pool.
    pub(super) fn held(&mut self, id: Hash384) {
        for member in self.members.values_mut() {
            if member.waiting.len() == MAX_WAITING_PER_MEMBER {
                member.waiting.pop_front();
            }
            member.waiting.push_back(id);
        }
    }

    /// Announces new items and refreshes reports that are old enough.
    fn private_items(&mut self, items: impl IntoIterator<Item = Hash384>, now: Instant) {
        let items: HashSet<Hash384> = items.into_iter().collect();
        self.private_reported.retain(|id, _| items.contains(id));
        for id in items {
            let due = self
                .private_reported
                .get(&id)
                .is_none_or(|at| now.saturating_duration_since(*at) >= PRIVATE_REPORT_AGAIN);
            if due {
                self.private_reported.insert(id, now);
                self.held(id);
            }
        }
    }

    /// The pool may hold more than the reports carried, after a lag or a new session.
    pub(super) fn resend_pool(&mut self) {
        self.snapshot_due.extend(self.members.keys().copied());
    }

    /// Whether a member that has no report on its way still knows an older finalized height:
    /// a lagging member may install the open height as soon as a quorum reports it installed.
    pub(super) fn height_due(&self) -> bool {
        self.members.values().any(|member| {
            !member.sending
                && member
                    .sent
                    .is_some_and(|(_, height)| height != self.finalized_height)
        })
    }

    pub(super) fn answered(&mut self, request_id: OutboundRequestId) -> bool {
        let Some(peer) = self.in_flight.remove(&request_id) else {
            return false;
        };
        if let Some(member) = self.members.get_mut(&peer) {
            member.sending = false;
        }
        true
    }

    fn admit_report(&mut self, peer: PeerId, now: Instant) -> bool {
        let (since, count) = self.received.entry(peer).or_insert((now, 0));
        if now.saturating_duration_since(*since) >= Duration::from_secs(1) {
            (*since, *count) = (now, 0);
        }
        *count += 1;
        *count <= MAX_REPORTS_PER_SECOND
    }
}

pub(super) fn authenticated(state: &mut RunnerState, peer: PeerId) {
    state.holdings.members.insert(peer, MemberLane::default());
    state.holdings.snapshot_due.insert(peer);
}

pub(super) fn disconnected(state: &mut RunnerState, peer: PeerId) {
    let lane = &mut state.holdings;
    lane.members.remove(&peer);
    lane.snapshot_due.remove(&peer);
    lane.received.remove(&peer);
    lane.in_flight.retain(|_, sent_to| *sent_to != peer);
}

/// Sends each member what waits for it, one report at a time.
pub(super) fn flush(node: &NodeHost, swarm: &mut Swarm<Behaviour>, state: &mut RunnerState) {
    let lane = &mut state.holdings;
    if let Ok(head) = node.try_head() {
        lane.finalized_height = head.height();
    }
    if !lane.snapshot_due.is_empty()
        && let Ok(pending) = node.try_pending_availability_ids()
    {
        for peer in std::mem::take(&mut lane.snapshot_due) {
            if let Some(member) = lane.members.get_mut(&peer) {
                member.waiting.clear();
                member
                    .waiting
                    .extend(pending.iter().take(MAX_WAITING_PER_MEMBER));
            }
        }
        // A snapshot holds the blocks only, and what waited went with it.
        lane.private_reported.clear();
    }
    let now = Instant::now();
    if let Ok(PrivateRelayTurn::View(view)) = node.try_private_relay_turn() {
        lane.private_items(view.inventory.into_iter().map(item_digest), now);
    }
    for (peer, member) in &mut lane.members {
        if !member.due(lane.finalized_height, now) {
            continue;
        }
        let count = member.waiting.len().min(MAX_HOLDINGS_PER_REPORT);
        let mut ids = member.waiting.drain(..count).collect::<Vec<_>>();
        ids.sort_unstable();
        ids.dedup();
        let request_id = swarm.behaviour_mut().consensus.send_request(
            peer,
            ConsensusRequest::Holdings(HoldingsReport {
                finalized_height: lane.finalized_height,
                swarm_peer: node.swarm_peer(),
                ids,
            }),
        );
        lane.in_flight.insert(request_id, *peer);
        member.sending = true;
        member.sent = Some((now, lane.finalized_height));
    }
}

/// Takes a member's report; anyone else is refused.
pub(super) fn answer(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    peer: PeerId,
    report: HoldingsReport,
    channel: request_response::ResponseChannel<ConsensusResponse>,
) {
    let member = state
        .sessions
        .contains_key(&peer)
        .then(|| {
            state
                .authority
                .as_ref()
                .and_then(|authority| authority.endpoint(&peer))
                .map(|member| member.validator_id())
        })
        .flatten();
    let response = match member {
        None => ConsensusResponse::Reject(REJECT_PROTOCOL),
        Some(_) if !state.holdings.admit_report(peer, Instant::now()) => {
            ConsensusResponse::Reject(REJECT_BUSY)
        }
        Some(member) => {
            node.note_holdings(member, &report);
            ConsensusResponse::Ack
        }
    };
    if swarm
        .behaviour_mut()
        .consensus
        .send_response(channel, response)
        .is_err()
    {
        debug!("validator overlay holdings response channel was already closed");
    }
}

#[cfg(test)]
#[path = "../tests/holdings_lane.rs"]
mod tests;
