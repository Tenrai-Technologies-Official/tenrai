pub(super) use super::super::consensus_lane::relay::outbox::{RetryClass, RetryOutcome};
use super::super::{
    consensus_lane::relay::outbox::{OutboundQueue, QueuedMessage, RETAINED_MESSAGE_TTL},
    forward_log::{ForwardLog, refill},
    relay_support::{
        InboundBudget, RetainedMessages, SEEN_MESSAGE_TTL, SeenMessages, forward_ttl, rotate_after,
        scaled_budget, slowest_cut_millis,
    },
    routes::Members,
};
use crate::p2p::availability::{
    AvailabilityIngressDisposition, AvailabilityIngressResult, AvailabilityIngressTicket,
    AvailabilityMessage, AvailabilityTrafficLimits, AvailabilityWireLimits,
};
use libp2p::{PeerId, request_response::OutboundRequestId};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::{Duration, Instant},
};
use tenrai_primitives::Hash384;
use tenrai_traidag::RuleSchedule;

const MIN_INGRESS_RESULT_TTL: Duration = Duration::from_secs(10);
const MAX_INGRESS_RESULT_TTL: Duration = Duration::from_secs(60);
const MAX_RETAINED_MESSAGES: usize = 256;
const MAX_RETAINED_BYTES: usize = 16 * 1024 * 1024;
const MAX_FORWARDED_MESSAGES: usize = 4_096;
const MAX_FORWARDED_BYTES: usize = 32 * 1024 * 1024;

pub(super) type QueuedAvailability = QueuedMessage<AvailabilityMessage>;

pub(in crate::p2p::validator_overlay) struct AvailabilityRelay {
    wire: AvailabilityWireLimits,
    limits: AvailabilityTrafficLimits,
    inbound: HashMap<PeerId, InboundBudget>,
    verified: SeenMessages,
    pending_raw: HashSet<Hash384>,
    retained: RetainedMessages<AvailabilityMessage>,
    forwarded: ForwardLog<AvailabilityMessage>,
    replay_cursors: HashMap<PeerId, u64>,
    last_replay_peer: Option<PeerId>,
    last_outbound_peer: Option<PeerId>,
    outbound: OutboundQueue<AvailabilityMessage>,
    requests: HashMap<OutboundRequestId, InFlightAvailability>,
    next_ingress_ticket: u64,
    pending_ingress: HashMap<AvailabilityIngressTicket, PendingIngress>,
    pending_ingress_bytes: usize,
    ingress_result_ttl: Duration,
}

impl AvailabilityRelay {
    pub(in crate::p2p::validator_overlay) fn new(rules: RuleSchedule) -> Self {
        let wire = AvailabilityWireLimits::for_rules(rules);
        let limits = wire.traffic();
        let cut_millis = slowest_cut_millis(rules);
        let ingress_result_ttl = Duration::from_millis(cut_millis.saturating_mul(2))
            .clamp(MIN_INGRESS_RESULT_TTL, MAX_INGRESS_RESULT_TTL);
        Self {
            wire,
            limits,
            inbound: HashMap::new(),
            verified: SeenMessages::new(limits.seen_messages(), SEEN_MESSAGE_TTL),
            pending_raw: HashSet::with_capacity(limits.inbox_items()),
            retained: RetainedMessages::new(
                limits.seen_messages().min(MAX_RETAINED_MESSAGES),
                limits.outbox_bytes().min(MAX_RETAINED_BYTES),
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
            outbound: OutboundQueue::new(),
            requests: HashMap::new(),
            next_ingress_ticket: 1,
            pending_ingress: HashMap::new(),
            pending_ingress_bytes: 0,
            ingress_result_ttl,
        }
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

    pub(super) fn admit_inbound(
        &mut self,
        peer: PeerId,
        message: &AvailabilityMessage,
        sources: usize,
        now: Instant,
    ) -> InboundAdmission {
        if !self.take_inbound_slot(peer, sources, now) {
            return InboundAdmission::Busy;
        }
        let raw_id = message.id();
        let semantic_id = message.semantic_id();
        if self.pending_raw.contains(&raw_id) || self.verified.contains(semantic_id, now) {
            return InboundAdmission::Known;
        }
        InboundAdmission::New
    }

    pub(super) fn reserve_ingress(
        &mut self,
        peer: PeerId,
        session_generation: u64,
        message: &AvailabilityMessage,
        now: Instant,
    ) -> Option<AvailabilityIngressTicket> {
        if self.pending_ingress.len() >= self.limits.inbox_items() {
            return None;
        }
        let bytes = message.validated_encoded_len(self.wire).ok()?;
        let pending_bytes = self.pending_ingress_bytes.checked_add(bytes)?;
        if pending_bytes > self.limits.inbox_bytes() {
            return None;
        }
        let raw_id = message.id();
        let semantic_id = message.semantic_id();
        let sequence = self.next_ingress_ticket;
        let next_sequence = sequence.checked_add(1)?;
        if !self.pending_raw.insert(raw_id) {
            return None;
        }
        self.next_ingress_ticket = next_sequence;
        let ticket = AvailabilityIngressTicket::from_sequence(sequence);
        let replaced = self.pending_ingress.insert(
            ticket,
            PendingIngress {
                peer,
                session_generation,
                raw_id,
                semantic_id,
                bytes,
                deadline: now + self.ingress_result_ttl,
            },
        );
        debug_assert!(replaced.is_none(), "availability ingress ticket was reused");
        self.pending_ingress_bytes = pending_bytes;
        Some(ticket)
    }

    pub(super) fn cancel_ingress(&mut self, ticket: AvailabilityIngressTicket) {
        let _ = self.take_pending_ingress(ticket);
    }

    pub(super) fn handle_ingress_result(
        &mut self,
        result: AvailabilityIngressResult,
        now: Instant,
    ) -> Option<IngressCompletion> {
        let pending = self.take_pending_ingress(result.ticket())?;
        let accepted = matches!(
            result.disposition(),
            AvailabilityIngressDisposition::AcceptedForLocalProcessing
                | AvailabilityIngressDisposition::Late
        );
        if accepted {
            self.verified.insert(pending.semantic_id, now);
        }
        Some(IngressCompletion {
            peer: pending.peer,
            session_generation: pending.session_generation,
            accepted,
        })
    }

    pub(super) fn retain_local(&mut self, message: AvailabilityMessage, now: Instant) -> bool {
        let Ok(bytes) = message.validated_encoded_len(self.wire) else {
            return false;
        };
        let id = message.semantic_id();
        self.verified.insert(id, now);
        self.retained.insert(id, Arc::new(message), bytes, now)
    }

    /// Queues a message for one member only, without keeping it for later sessions or other
    /// peers. `false` when that member's queue has no room.
    pub(super) fn queue_to(
        &mut self,
        peer: PeerId,
        message: AvailabilityMessage,
        now: Instant,
    ) -> bool {
        let Ok(bytes) = message.validated_encoded_len(self.wire) else {
            return false;
        };
        let id = message.semantic_id();
        self.verified.insert(id, now);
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
        message: &AvailabilityMessage,
        origin: Option<usize>,
        from: Option<usize>,
        now: Instant,
    ) {
        let Ok(bytes) = message.validated_encoded_len(self.wire) else {
            return;
        };
        self.forwarded.insert(
            // This log has not verified the signature yet. A forged variant must not
            // occupy the genuine signature's entry or inherit its validation result.
            message.id(),
            Arc::new(message.clone()),
            bytes,
            origin,
            from,
            now,
        );
    }

    /// Queues forwarded messages after this validator's own.
    pub(super) fn refill_forwarded(
        &mut self,
        peers: &[PeerId],
        now: Instant,
        wants: impl Fn(&PeerId, Option<usize>, Option<usize>) -> bool,
        signed: impl FnMut(&AvailabilityMessage) -> bool,
    ) {
        refill(
            &mut self.forwarded,
            &mut self.outbound,
            peers,
            now,
            wants,
            super::super::forwarding::availability_signature_checks,
            signed,
        );
    }

    /// Availability rounds below `height` are decided; nobody needs their messages again.
    pub(in crate::p2p::validator_overlay) fn forget_heights_before(&mut self, height: u64) {
        let stale = |message: &AvailabilityMessage| message.target_height() < height;
        self.retained.drop_where(stale);
        self.forwarded.drop_where(stale);
        self.outbound.drop_where(stale);
    }

    pub(in crate::p2p::validator_overlay) fn reset_for_authority_change(&mut self) {
        self.inbound.clear();
        self.verified.clear();
        self.pending_raw.clear();
        self.retained.clear();
        self.forwarded.clear();
        self.replay_cursors.clear();
        self.last_replay_peer = None;
        self.last_outbound_peer = None;
        let peers = self.outbound.peers().copied().collect::<Vec<_>>();
        for peer in peers {
            self.outbound.remove(peer);
        }
        self.requests.clear();
        self.pending_ingress.clear();
        self.pending_ingress_bytes = 0;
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

    pub(super) fn expire(&mut self, now: Instant) {
        let expired = self
            .pending_ingress
            .extract_if(|_, pending| pending.deadline <= now)
            .map(|(_, pending)| pending)
            .collect::<Vec<_>>();
        for pending in expired {
            self.release_pending_ingress(&pending);
        }
        self.retained.expire(now);
        self.forwarded.expire(now);
        self.outbound.expire(now);
    }

    pub(super) fn next_outbound(
        &mut self,
        peer: PeerId,
        now: Instant,
    ) -> Option<QueuedAvailability> {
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
        queued: QueuedAvailability,
    ) {
        let replaced = self
            .requests
            .insert(request_id, InFlightAvailability { peer, queued });
        debug_assert!(
            replaced.is_none(),
            "libp2p reused a live availability request ID"
        );
    }

    pub(super) fn complete(
        &mut self,
        peer: PeerId,
        request_id: OutboundRequestId,
    ) -> AvailabilityResponseLookup {
        match self.requests.remove(&request_id) {
            Some(request) if request.peer == peer => {
                AvailabilityResponseLookup::Matched(request.queued)
            }
            Some(request) => {
                self.requests.insert(request_id, request);
                AvailabilityResponseLookup::WrongPeer
            }
            None => AvailabilityResponseLookup::Missing,
        }
    }

    pub(super) fn acknowledge(&mut self, peer: PeerId, queued: QueuedAvailability) {
        self.outbound.acknowledge(peer, queued);
    }

    pub(super) fn retry(
        &mut self,
        peer: PeerId,
        queued: QueuedAvailability,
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
        let pending = self
            .pending_ingress
            .extract_if(|_, entry| entry.peer == peer)
            .map(|(_, entry)| entry)
            .collect::<Vec<_>>();
        for pending in pending {
            self.release_pending_ingress(&pending);
        }
        self.requests.retain(|_, request| request.peer != peer);
    }

    fn take_pending_ingress(
        &mut self,
        ticket: AvailabilityIngressTicket,
    ) -> Option<PendingIngress> {
        let pending = self.pending_ingress.remove(&ticket)?;
        self.release_pending_ingress(&pending);
        Some(pending)
    }

    fn release_pending_ingress(&mut self, pending: &PendingIngress) {
        self.pending_raw.remove(&pending.raw_id);
        self.pending_ingress_bytes = self
            .pending_ingress_bytes
            .checked_sub(pending.bytes)
            .expect("availability pending-ingress byte accounting must not underflow");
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

pub(super) enum InboundAdmission {
    New,
    Known,
    Busy,
}

pub(super) enum AvailabilityResponseLookup {
    Matched(QueuedAvailability),
    Missing,
    WrongPeer,
}

pub(super) struct IngressCompletion {
    pub(super) peer: PeerId,
    pub(super) session_generation: u64,
    pub(super) accepted: bool,
}

struct PendingIngress {
    peer: PeerId,
    session_generation: u64,
    raw_id: Hash384,
    semantic_id: Hash384,
    bytes: usize,
    deadline: Instant,
}

struct InFlightAvailability {
    peer: PeerId,
    queued: QueuedAvailability,
}

#[cfg(test)]
#[path = "tests/availability_relay.rs"]
mod tests;
