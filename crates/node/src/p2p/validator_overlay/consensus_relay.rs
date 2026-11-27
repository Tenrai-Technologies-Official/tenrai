#[cfg(test)]
pub(super) use super::super::relay_support::INBOUND_WINDOW;
pub(super) use super::super::relay_support::{InboundBudget, SEEN_MESSAGE_TTL, SeenMessages};
use super::super::{
    forward_log::{ForwardLog, refill},
    relay_support::{
        RetainedMessages, forward_ttl, rotate_after, scaled_budget, slowest_cut_millis,
    },
    routes::Members,
};
use crate::p2p::consensus::{ConsensusIngressTicket, ConsensusMessage, ConsensusTrafficLimits};
use libp2p::{PeerId, request_response::OutboundRequestId};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::{Duration, Instant},
};
use tenrai_primitives::Hash384;
use tenrai_traidag::RuleSchedule;

#[path = "consensus_outbox.rs"]
pub(crate) mod outbox;

#[path = "own_vote_reoffer.rs"]
mod own_vote_reoffer;

pub(super) use outbox::{
    OutboundQueue, QueuedMessage, RETAINED_MESSAGE_TTL, RetryClass, RetryOutcome,
};
pub(super) type QueuedConsensus = QueuedMessage<ConsensusMessage>;

const MIN_INGRESS_RESULT_TTL: Duration = Duration::from_secs(10);
const MAX_INGRESS_RESULT_TTL: Duration = Duration::from_secs(60);

const MAX_RETAINED_MESSAGES: usize = 512;
const MAX_RETAINED_BYTES: usize = 16 * 1024 * 1024;
const MAX_FORWARDED_MESSAGES: usize = 4_096;
const MAX_FORWARDED_BYTES: usize = 32 * 1024 * 1024;

pub(crate) struct ConsensusRelay {
    pub(super) limits: ConsensusTrafficLimits,
    inbound: HashMap<PeerId, InboundBudget>,
    seen: SeenMessages,
    retained: RetainedMessages<ConsensusMessage>,
    forwarded: ForwardLog<ConsensusMessage>,
    replay_cursors: HashMap<PeerId, u64>,
    last_replay_peer: Option<PeerId>,
    last_outbound_peer: Option<PeerId>,
    last_own_vote: Option<(PeerId, usize)>,
    seen_round: Option<crate::p2p::host::OwnVoteRound>,
    handoff_replies: HashMap<PeerId, Instant>,
    outbound: OutboundQueue,
    requests: HashMap<OutboundRequestId, InFlightConsensus>,
    next_ingress_ticket: u64,
    pub(super) pending_ingress: HashMap<ConsensusIngressTicket, PendingIngress>,
    pub(super) ingress_result_ttl: Duration,
}

impl ConsensusRelay {
    pub(crate) fn new(rules: RuleSchedule) -> Self {
        let limits = ConsensusTrafficLimits::for_rules(rules);
        let cut_millis = slowest_cut_millis(rules);
        let ingress_result_ttl = Duration::from_millis(cut_millis.saturating_mul(2))
            .clamp(MIN_INGRESS_RESULT_TTL, MAX_INGRESS_RESULT_TTL);
        Self {
            limits,
            inbound: HashMap::new(),
            seen: SeenMessages::new(limits.seen_messages(), SEEN_MESSAGE_TTL),
            retained: RetainedMessages::new(
                MAX_RETAINED_MESSAGES,
                MAX_RETAINED_BYTES,
                RETAINED_MESSAGE_TTL,
            ),
            forwarded: ForwardLog::new(
                MAX_FORWARDED_MESSAGES,
                MAX_FORWARDED_BYTES,
                forward_ttl(cut_millis),
            ),
            replay_cursors: HashMap::new(),
            last_replay_peer: None,
            last_outbound_peer: None,
            last_own_vote: None,
            seen_round: None,
            handoff_replies: HashMap::new(),
            outbound: OutboundQueue::new(),
            requests: HashMap::new(),
            next_ingress_ticket: 1,
            pending_ingress: HashMap::new(),
            ingress_result_ttl,
        }
    }

    #[cfg(test)]
    pub(super) fn with_outbound_limits(
        rules: RuleSchedule,
        per_peer_messages: usize,
        global_messages: usize,
        per_peer_bytes: usize,
        global_bytes: usize,
    ) -> Self {
        let mut relay = Self::new(rules);
        relay.outbound = OutboundQueue::with_limits(
            per_peer_messages,
            global_messages,
            per_peer_bytes,
            global_bytes,
        );
        relay
    }

    #[cfg(test)]
    pub(super) fn with_outbound_and_delayed_limits(
        rules: RuleSchedule,
        per_peer_messages: usize,
        global_messages: usize,
        per_peer_bytes: usize,
        global_bytes: usize,
        per_peer_delayed_bytes: usize,
        global_delayed_bytes: usize,
    ) -> Self {
        let mut relay = Self::new(rules);
        relay.outbound = OutboundQueue::with_delayed_limits(
            per_peer_messages,
            global_messages,
            per_peer_bytes,
            global_bytes,
            per_peer_delayed_bytes,
            global_delayed_bytes,
        );
        relay
    }

    pub(super) fn admit_inbound(
        &mut self,
        peer: PeerId,
        id: Hash384,
        sources: usize,
        now: Instant,
    ) -> InboundAdmission {
        if !self.take_inbound_slot(peer, sources, now) {
            return InboundAdmission::Busy;
        }
        if self.seen.contains(id, now) {
            return InboundAdmission::Known;
        }
        InboundAdmission::New
    }

    /// `sources` counts the members whose messages this peer forwards to us, itself included.
    pub(super) fn take_inbound_slot(&mut self, peer: PeerId, sources: usize, now: Instant) -> bool {
        let maximum = scaled_budget(self.limits.inbound_messages_per_window(), sources);
        let budget = self
            .inbound
            .entry(peer)
            .or_insert_with(|| InboundBudget::new(maximum));
        budget.maximum = maximum;
        budget.take(now)
    }

    pub(super) fn remember(&mut self, id: Hash384, now: Instant) {
        self.seen.insert(id, now);
    }

    pub(super) fn remember_ingress(
        &mut self,
        ticket: ConsensusIngressTicket,
        id: Hash384,
        now: Instant,
    ) {
        if let Some(pending) = self.pending_ingress.get_mut(&ticket) {
            pending.message_id = Some(id);
            self.seen.insert(id, now);
        }
    }

    pub(super) fn forget_ingress(&mut self, pending: &PendingIngress) {
        if let Some(id) = pending.message_id {
            self.seen.forget(id);
        }
    }

    pub(super) fn retain_local(&mut self, message: ConsensusMessage, now: Instant) -> bool {
        let Ok(id) = message.id() else {
            return false;
        };
        let Ok(bytes) = message.encoded_len() else {
            return false;
        };
        if !self.retained.insert(id, Arc::new(message), bytes, now) {
            return false;
        }
        self.seen.insert(id, now);
        true
    }

    /// Queues a message for one member only, without keeping it for later sessions or other
    /// peers. `false` when that member's queue has no room.
    pub(super) fn queue_to(
        &mut self,
        peer: PeerId,
        message: ConsensusMessage,
        now: Instant,
    ) -> bool {
        let (Ok(id), Ok(bytes)) = (message.id(), message.encoded_len()) else {
            return false;
        };
        self.seen.insert(id, now);
        let expires_at = now.checked_add(RETAINED_MESSAGE_TTL).unwrap_or(now);
        self.outbound
            .push(peer, id, Arc::new(message), bytes, expires_at, now)
    }

    pub(super) fn authenticated(&mut self, peer: PeerId) {
        self.replay_cursors.entry(peer).or_insert(0);
    }

    pub(in crate::p2p::validator_overlay) fn attach_forwarding(&mut self, peer: PeerId) {
        self.forwarded.attach(peer);
    }

    pub(in crate::p2p::validator_overlay) fn catch_up(
        &mut self,
        peer: &PeerId,
        origins: Members,
        aggregates: bool,
    ) {
        self.forwarded.catch_up(peer, origins, aggregates);
    }

    /// Keeps another validator's message for neighbours that cannot reach its signer.
    pub(super) fn keep_for_forwarding(
        &mut self,
        id: Hash384,
        message: Arc<ConsensusMessage>,
        bytes: usize,
        origin: Option<usize>,
        from: Option<usize>,
        now: Instant,
    ) {
        self.forwarded.insert(id, message, bytes, origin, from, now);
    }

    /// Queues forwarded messages after this validator's own.
    pub(super) fn refill_forwarded(
        &mut self,
        peers: &[PeerId],
        now: Instant,
        wants: impl Fn(&PeerId, Option<usize>, Option<usize>) -> bool,
        signed: impl FnMut(&ConsensusMessage) -> bool,
    ) {
        refill(
            &mut self.forwarded,
            &mut self.outbound,
            peers,
            now,
            wants,
            super::super::forwarding::consensus_signature_checks,
            signed,
        );
    }

    /// A validator that is behind takes finalized cuts with their certificates from the
    /// sync, so messages below `height` help nobody. Replaying them after a reconnect would
    /// hold up the votes of the current height behind minutes of old ones.
    pub(in crate::p2p::validator_overlay) fn forget_heights_before(&mut self, height: u64) {
        let stale = |message: &ConsensusMessage| match message {
            ConsensusMessage::HandoffVote(_) | ConsensusMessage::HandoffCertificate(_) => false,
            message => message.position().1 < height,
        };
        self.retained.drop_where(stale);
        self.forwarded.drop_where(stale);
        self.outbound.drop_where(stale);
    }

    pub(crate) fn reset_for_authority_change(&mut self) {
        self.inbound.clear();
        self.seen.clear();
        self.retained.clear();
        self.forwarded.clear();
        self.replay_cursors.clear();
        self.last_replay_peer = None;
        self.last_outbound_peer = None;
        self.last_own_vote = None;
        self.seen_round = None;
        self.handoff_replies.clear();
        let peers = self.outbound.peers().copied().collect::<Vec<_>>();
        for peer in peers {
            self.outbound.remove(peer);
        }
        self.requests.clear();
        self.pending_ingress.clear();
    }

    pub(super) fn refill_replays(&mut self, peers: &[PeerId], now: Instant) {
        let mut ordered = peers.to_vec();
        ordered.sort_unstable();
        ordered.dedup();
        if ordered.is_empty() {
            return;
        }

        rotate_after(&mut ordered, self.last_replay_peer);
        loop {
            let mut progress = false;
            for peer in &ordered {
                if self.refill_one(*peer, now) {
                    self.last_replay_peer = Some(*peer);
                    progress = true;
                }
            }
            if !progress {
                return;
            }
        }
    }

    fn refill_one(&mut self, peer: PeerId, now: Instant) -> bool {
        let cursor = self.replay_cursors.get(&peer).copied().unwrap_or(0);
        let Some(retained) = self.retained.next_from(cursor, now) else {
            return false;
        };
        let expires_at = retained
            .observed
            .checked_add(RETAINED_MESSAGE_TTL)
            .unwrap_or(retained.observed);
        if self.outbound.push(
            peer,
            retained.id,
            retained.message,
            retained.bytes,
            expires_at,
            now,
        ) {
            self.replay_cursors
                .insert(peer, retained.sequence.saturating_add(1));
            return true;
        }
        false
    }

    pub(super) fn reserve_ingress(
        &mut self,
        peer: PeerId,
        session_generation: u64,
        now: Instant,
    ) -> Option<ConsensusIngressTicket> {
        if self.pending_ingress.len() >= self.limits.inbox_items() {
            return None;
        }
        let sequence = self.next_ingress_ticket;
        self.next_ingress_ticket = sequence.checked_add(1)?;
        let ticket = ConsensusIngressTicket::from_sequence(sequence);
        let replaced = self.pending_ingress.insert(
            ticket,
            PendingIngress {
                peer,
                session_generation,
                deadline: now + self.ingress_result_ttl,
                message_id: None,
            },
        );
        debug_assert!(replaced.is_none(), "consensus ingress ticket was reused");
        Some(ticket)
    }

    pub(super) fn cancel_ingress(&mut self, ticket: ConsensusIngressTicket) {
        if let Some(pending) = self.pending_ingress.remove(&ticket) {
            self.forget_ingress(&pending);
        }
    }

    pub(super) fn complete_ingress(
        &mut self,
        ticket: ConsensusIngressTicket,
    ) -> Option<PendingIngress> {
        self.pending_ingress.remove(&ticket)
    }

    pub(super) fn expire_ingress(&mut self, now: Instant) {
        let forgotten = self
            .pending_ingress
            .values()
            .filter(|pending| pending.deadline <= now)
            .filter_map(|pending| pending.message_id)
            .collect::<Vec<_>>();
        for id in forgotten {
            self.seen.forget(id);
        }
        self.pending_ingress
            .retain(|_, pending| pending.deadline > now);
        self.retained.expire(now);
        self.forwarded.expire(now);
        self.outbound.expire(now);
    }

    pub(super) fn next_outbound(&mut self, peer: PeerId, now: Instant) -> Option<QueuedConsensus> {
        let queued = self.outbound.pop(peer, now);
        if queued.is_some() {
            self.last_outbound_peer = Some(peer);
        }
        queued
    }

    pub(super) fn sent(
        &mut self,
        peer: PeerId,
        request_id: OutboundRequestId,
        queued: QueuedConsensus,
    ) {
        let replaced = self
            .requests
            .insert(request_id, InFlightConsensus { peer, queued });
        debug_assert!(
            replaced.is_none(),
            "libp2p reused a live consensus request ID"
        );
    }

    pub(super) fn complete(
        &mut self,
        peer: PeerId,
        request_id: OutboundRequestId,
    ) -> ConsensusResponseLookup {
        match self.requests.remove(&request_id) {
            Some(request) if request.peer == peer => {
                ConsensusResponseLookup::Matched(request.queued)
            }
            Some(request) => {
                self.requests.insert(request_id, request);
                ConsensusResponseLookup::WrongPeer
            }
            None => ConsensusResponseLookup::Missing,
        }
    }

    pub(super) fn acknowledge(&mut self, peer: PeerId, queued: QueuedConsensus) {
        self.outbound.acknowledge(peer, queued);
    }

    pub(super) fn retry(
        &mut self,
        peer: PeerId,
        queued: QueuedConsensus,
        class: RetryClass,
        now: Instant,
    ) -> RetryOutcome {
        self.outbound.retry(peer, queued, class, now)
    }

    pub(super) fn remove_peer(&mut self, peer: PeerId) {
        self.inbound.remove(&peer);
        self.replay_cursors.remove(&peer);
        self.forwarded.detach(&peer);
        self.outbound.remove(peer);
        let forgotten = self
            .pending_ingress
            .values()
            .filter(|pending| pending.peer == peer)
            .filter_map(|pending| pending.message_id)
            .collect::<Vec<_>>();
        for id in forgotten {
            self.seen.forget(id);
        }
        self.pending_ingress
            .retain(|_, pending| pending.peer != peer);
        let request_ids = self
            .requests
            .iter()
            .filter_map(|(request_id, request)| (request.peer == peer).then_some(*request_id))
            .collect::<Vec<_>>();
        for request_id in request_ids {
            let _ = self.requests.remove(&request_id);
        }
    }

    pub(super) fn outbound_peers(
        &self,
        authenticated: &HashSet<PeerId>,
        now: Instant,
    ) -> Vec<PeerId> {
        let mut peers = self
            .outbound
            .peers()
            .filter(|peer| authenticated.contains(*peer) && self.outbound.can_send(**peer, now))
            .copied()
            .collect::<Vec<_>>();
        peers.sort_unstable();
        rotate_after(&mut peers, self.last_outbound_peer);
        peers
    }
}

pub(super) struct PendingIngress {
    pub(super) peer: PeerId,
    pub(super) session_generation: u64,
    deadline: Instant,
    message_id: Option<Hash384>,
}

pub(super) enum InboundAdmission {
    New,
    Known,
    Busy,
}

pub(super) enum ConsensusResponseLookup {
    Matched(QueuedConsensus),
    Missing,
    WrongPeer,
}

struct InFlightConsensus {
    peer: PeerId,
    queued: QueuedConsensus,
}
