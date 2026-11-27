use crate::p2p::consensus::ConsensusMessage;
use libp2p::PeerId;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::Arc,
    time::{Duration, Instant},
};
use tenrai_primitives::Hash384;

const MAX_OUTBOUND_MESSAGES_PER_PEER: usize = 16;
const MAX_OUTBOUND_MESSAGES_GLOBAL: usize = 1_024;
const MAX_OUTBOUND_BYTES_PER_PEER: usize = 4 * 1024 * 1024;
const MAX_OUTBOUND_BYTES_GLOBAL: usize = 64 * 1024 * 1024;
const MAX_OUTBOUND_REQUESTS_PER_PEER: usize = 16;
pub(crate) const RETAINED_MESSAGE_TTL: Duration = Duration::from_secs(5 * 60);
const BUSY_RETRY_DELAYS: [Duration; 4] = [
    Duration::from_millis(100),
    Duration::from_millis(250),
    Duration::from_millis(500),
    Duration::from_secs(1),
];
const BUSY_RETRY_MAX_DELAY: Duration = Duration::from_secs(2);
const UNAVAILABLE_RETRY_DELAYS: [Duration; 4] = [
    Duration::from_millis(500),
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
];
const UNAVAILABLE_RETRY_MAX_DELAY: Duration = Duration::from_secs(8);
const BUSY_RETRY_JITTER_MILLIS: u64 = 50;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RetryOutcome {
    Scheduled,
    Expired,
    Exhausted,
    ReplayRequired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RetryClass {
    Busy,
    Unavailable,
}

#[derive(Clone)]
pub(crate) struct QueuedMessage<M> {
    id: Hash384,
    pub(crate) message: Arc<M>,
    bytes: usize,
    retries: u8,
    not_before: Instant,
    expires_at: Instant,
}

impl<M> QueuedMessage<M> {
    pub(crate) fn id(&self) -> Hash384 {
        self.id
    }

    fn defer(&mut self, peer: PeerId, now: Instant, class: RetryClass) {
        let retry = usize::from(self.retries);
        let base = match class {
            RetryClass::Busy => BUSY_RETRY_DELAYS
                .get(retry)
                .copied()
                .unwrap_or(BUSY_RETRY_MAX_DELAY),
            RetryClass::Unavailable => UNAVAILABLE_RETRY_DELAYS
                .get(retry)
                .copied()
                .unwrap_or(UNAVAILABLE_RETRY_MAX_DELAY),
        };
        let peer_mix = peer
            .to_bytes()
            .into_iter()
            .fold(0_u8, |mix, byte| mix.rotate_left(1) ^ byte);
        let jitter = u64::from(self.id.0[retry % self.id.0.len()] ^ peer_mix)
            % (BUSY_RETRY_JITTER_MILLIS + 1);
        self.retries = self.retries.saturating_add(1);
        self.not_before = now
            .checked_add(base + Duration::from_millis(jitter))
            .unwrap_or(now);
    }
}

struct PeerOutbox<M> {
    ready: VecDeque<QueuedMessage<M>>,
    delayed: VecDeque<QueuedMessage<M>>,
    held: usize,
    bytes: usize,
    delayed_bytes: usize,
    in_flight: usize,
    held_ids: HashSet<Hash384>,
}

pub(crate) struct OutboundQueue<M = ConsensusMessage> {
    peers: HashMap<PeerId, PeerOutbox<M>>,
    pub(crate) held: usize,
    // Ready and in-flight payloads hold dispatch credits; retries use a separate allowance.
    pub(crate) bytes: usize,
    // Delayed payloads default to the same byte caps as active payloads.
    delayed_bytes: usize,
    per_peer_messages: usize,
    global_messages: usize,
    per_peer_bytes: usize,
    global_bytes: usize,
    per_peer_delayed_bytes: usize,
    global_delayed_bytes: usize,
}

impl<M> OutboundQueue<M> {
    pub(crate) fn contains_queued(&self, peer: PeerId, id: Hash384) -> bool {
        self.peers.get(&peer).is_some_and(|outbox| {
            outbox
                .ready
                .iter()
                .chain(&outbox.delayed)
                .any(|queued| queued.id == id)
        })
    }

    pub(crate) fn new() -> Self {
        Self::with_limits(
            MAX_OUTBOUND_MESSAGES_PER_PEER,
            MAX_OUTBOUND_MESSAGES_GLOBAL,
            MAX_OUTBOUND_BYTES_PER_PEER,
            MAX_OUTBOUND_BYTES_GLOBAL,
        )
    }

    pub(crate) fn with_limits(
        per_peer_messages: usize,
        global_messages: usize,
        per_peer_bytes: usize,
        global_bytes: usize,
    ) -> Self {
        Self {
            peers: HashMap::new(),
            held: 0,
            bytes: 0,
            delayed_bytes: 0,
            per_peer_messages,
            global_messages,
            per_peer_bytes,
            global_bytes,
            per_peer_delayed_bytes: per_peer_bytes,
            global_delayed_bytes: global_bytes,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_delayed_limits(
        per_peer_messages: usize,
        global_messages: usize,
        per_peer_bytes: usize,
        global_bytes: usize,
        per_peer_delayed_bytes: usize,
        global_delayed_bytes: usize,
    ) -> Self {
        let mut queue = Self::with_limits(
            per_peer_messages,
            global_messages,
            per_peer_bytes,
            global_bytes,
        );
        queue.per_peer_delayed_bytes = per_peer_delayed_bytes;
        queue.global_delayed_bytes = global_delayed_bytes;
        queue
    }

    pub(crate) fn push(
        &mut self,
        peer: PeerId,
        id: Hash384,
        message: Arc<M>,
        bytes: usize,
        expires_at: Instant,
        now: Instant,
    ) -> bool {
        if expires_at <= now {
            return false;
        }
        self.push_queued(
            peer,
            QueuedMessage {
                id,
                message,
                bytes,
                retries: 0,
                not_before: now,
                expires_at,
            },
        )
    }

    pub(crate) fn retry(
        &mut self,
        peer: PeerId,
        mut queued: QueuedMessage<M>,
        class: RetryClass,
        now: Instant,
    ) -> RetryOutcome {
        if queued.expires_at <= now {
            self.release_in_flight(peer, queued.id, queued.bytes);
            return RetryOutcome::Expired;
        }
        let Some(outbox) = self.peers.get_mut(&peer) else {
            return RetryOutcome::ReplayRequired;
        };
        if outbox
            .delayed_bytes
            .checked_add(queued.bytes)
            .is_none_or(|next| next > self.per_peer_delayed_bytes)
            || self
                .delayed_bytes
                .checked_add(queued.bytes)
                .is_none_or(|next| next > self.global_delayed_bytes)
        {
            self.release_in_flight(peer, queued.id, queued.bytes);
            return RetryOutcome::Exhausted;
        }
        if outbox.in_flight == 0 {
            debug_assert!(false, "outbound retry had no reserved request slot");
        } else {
            outbox.in_flight -= 1;
        }
        outbox.bytes = outbox.bytes.saturating_sub(queued.bytes);
        self.bytes = self.bytes.saturating_sub(queued.bytes);
        outbox.delayed_bytes += queued.bytes;
        self.delayed_bytes += queued.bytes;
        queued.defer(peer, now, class);
        insert_delayed(&mut outbox.delayed, queued);
        RetryOutcome::Scheduled
    }

    pub(crate) fn acknowledge(&mut self, peer: PeerId, queued: QueuedMessage<M>) {
        self.release_in_flight(peer, queued.id, queued.bytes);
    }

    fn release_in_flight(&mut self, peer: PeerId, id: Hash384, bytes: usize) {
        let Some(outbox) = self.peers.get_mut(&peer) else {
            return;
        };
        if outbox.held == 0 {
            debug_assert!(false, "outbound acknowledgement had no held request");
            return;
        }
        debug_assert!(
            outbox.in_flight > 0,
            "outbound acknowledgement had no request slot"
        );
        outbox.in_flight = outbox.in_flight.saturating_sub(1);
        outbox.held_ids.remove(&id);
        outbox.held -= 1;
        outbox.bytes = outbox.bytes.saturating_sub(bytes);
        self.held = self.held.saturating_sub(1);
        self.bytes = self.bytes.saturating_sub(bytes);
    }

    fn push_queued(&mut self, peer: PeerId, queued: QueuedMessage<M>) -> bool {
        if self
            .peers
            .get(&peer)
            .is_some_and(|outbox| outbox.held_ids.contains(&queued.id))
        {
            return true;
        }
        let bytes = queued.bytes;
        if bytes > self.per_peer_bytes
            || self.held >= self.global_messages
            || self
                .bytes
                .checked_add(bytes)
                .is_none_or(|next| next > self.global_bytes)
        {
            return false;
        }
        let outbox = self.peers.entry(peer).or_insert_with(|| PeerOutbox {
            ready: VecDeque::new(),
            delayed: VecDeque::new(),
            held: 0,
            bytes: 0,
            delayed_bytes: 0,
            in_flight: 0,
            held_ids: HashSet::new(),
        });
        if outbox.held >= self.per_peer_messages
            || outbox
                .bytes
                .checked_add(bytes)
                .is_none_or(|next| next > self.per_peer_bytes)
        {
            return false;
        }
        outbox.held_ids.insert(queued.id);
        outbox.ready.push_back(queued);
        outbox.held += 1;
        outbox.bytes += bytes;
        self.held += 1;
        self.bytes += bytes;
        true
    }

    pub(crate) fn pop(&mut self, peer: PeerId, now: Instant) -> Option<QueuedMessage<M>> {
        self.expire_peer(peer, now);
        let delayed_bytes = self.peers.get(&peer).and_then(|outbox| {
            (outbox.in_flight < MAX_OUTBOUND_REQUESTS_PER_PEER)
                .then(|| outbox.delayed.front())
                .flatten()
                .filter(|queued| queued.not_before <= now)
                .map(|queued| queued.bytes)
        });
        let reserve_delayed =
            delayed_bytes.is_some_and(|bytes| self.can_reserve_delayed_bytes(peer, bytes));
        let outbox = self.peers.get_mut(&peer)?;
        if outbox.in_flight >= MAX_OUTBOUND_REQUESTS_PER_PEER {
            return None;
        }
        if reserve_delayed {
            let queued = outbox.delayed.pop_front()?;
            outbox.delayed_bytes = outbox.delayed_bytes.saturating_sub(queued.bytes);
            self.delayed_bytes = self.delayed_bytes.saturating_sub(queued.bytes);
            outbox.bytes += queued.bytes;
            self.bytes += queued.bytes;
            outbox.in_flight += 1;
            return Some(queued);
        }
        let queued = outbox.ready.pop_front()?;
        outbox.in_flight += 1;
        Some(queued)
    }

    pub(crate) fn can_send(&self, peer: PeerId, now: Instant) -> bool {
        self.peers.get(&peer).is_some_and(|outbox| {
            outbox.in_flight < MAX_OUTBOUND_REQUESTS_PER_PEER
                && (!outbox.ready.is_empty()
                    || outbox.delayed.front().is_some_and(|queued| {
                        queued.not_before <= now
                            && self.can_reserve_delayed_bytes(peer, queued.bytes)
                    }))
        })
    }

    pub(crate) fn peers(&self) -> impl Iterator<Item = &PeerId> {
        self.peers.keys()
    }

    pub(crate) fn expire(&mut self, now: Instant) {
        self.discard(|queued| queued.expires_at <= now);
    }

    /// Drops queued messages `stale` picks; those already sent wait for their answer.
    pub(crate) fn drop_where(&mut self, stale: impl Fn(&M) -> bool) {
        self.discard(|queued| stale(queued.message.as_ref()));
    }

    fn discard(&mut self, gone: impl Fn(&QueuedMessage<M>) -> bool) {
        let mut released = (0_usize, 0_usize, 0_usize);
        for outbox in self.peers.values_mut() {
            let mut ready = (0_usize, 0_usize);
            let mut delayed = (0_usize, 0_usize);
            discard_messages(&mut outbox.ready, &gone, &mut ready, &mut outbox.held_ids);
            discard_messages(
                &mut outbox.delayed,
                &gone,
                &mut delayed,
                &mut outbox.held_ids,
            );
            let count = ready.0.saturating_add(delayed.0);
            outbox.held = outbox.held.saturating_sub(count);
            outbox.bytes = outbox.bytes.saturating_sub(ready.1);
            outbox.delayed_bytes = outbox.delayed_bytes.saturating_sub(delayed.1);
            released.0 = released.0.saturating_add(count);
            released.1 = released.1.saturating_add(ready.1);
            released.2 = released.2.saturating_add(delayed.1);
        }
        self.held = self.held.saturating_sub(released.0);
        self.bytes = self.bytes.saturating_sub(released.1);
        self.delayed_bytes = self.delayed_bytes.saturating_sub(released.2);
    }

    pub(crate) fn remove(&mut self, peer: PeerId) {
        let Some(outbox) = self.peers.remove(&peer) else {
            return;
        };
        self.held = self.held.saturating_sub(outbox.held);
        self.bytes = self.bytes.saturating_sub(outbox.bytes);
        self.delayed_bytes = self.delayed_bytes.saturating_sub(outbox.delayed_bytes);
    }

    fn expire_peer(&mut self, peer: PeerId, now: Instant) {
        let Some(outbox) = self.peers.get_mut(&peer) else {
            return;
        };
        let mut ready = (0_usize, 0_usize);
        let mut delayed = (0_usize, 0_usize);
        let expired = |queued: &QueuedMessage<M>| queued.expires_at <= now;
        discard_messages(
            &mut outbox.ready,
            &expired,
            &mut ready,
            &mut outbox.held_ids,
        );
        discard_messages(
            &mut outbox.delayed,
            &expired,
            &mut delayed,
            &mut outbox.held_ids,
        );
        let count = ready.0.saturating_add(delayed.0);
        outbox.held = outbox.held.saturating_sub(count);
        outbox.bytes = outbox.bytes.saturating_sub(ready.1);
        outbox.delayed_bytes = outbox.delayed_bytes.saturating_sub(delayed.1);
        self.held = self.held.saturating_sub(count);
        self.bytes = self.bytes.saturating_sub(ready.1);
        self.delayed_bytes = self.delayed_bytes.saturating_sub(delayed.1);
    }

    fn can_reserve_delayed_bytes(&self, peer: PeerId, bytes: usize) -> bool {
        let Some(outbox) = self.peers.get(&peer) else {
            return false;
        };
        outbox
            .bytes
            .checked_add(bytes)
            .is_some_and(|next| next <= self.per_peer_bytes)
            && self
                .bytes
                .checked_add(bytes)
                .is_some_and(|next| next <= self.global_bytes)
    }
}

fn insert_delayed<M>(delayed: &mut VecDeque<QueuedMessage<M>>, queued: QueuedMessage<M>) {
    let position = delayed
        .iter()
        .position(|candidate| candidate.not_before > queued.not_before)
        .unwrap_or(delayed.len());
    delayed.insert(position, queued);
}

fn discard_messages<M>(
    messages: &mut VecDeque<QueuedMessage<M>>,
    gone: &impl Fn(&QueuedMessage<M>) -> bool,
    discarded: &mut (usize, usize),
    held_ids: &mut HashSet<Hash384>,
) {
    messages.retain(|queued| {
        if !gone(queued) {
            return true;
        }
        discarded.0 = discarded.0.saturating_add(1);
        discarded.1 = discarded.1.saturating_add(queued.bytes);
        held_ids.remove(&queued.id);
        false
    });
}

#[cfg(test)]
#[path = "tests/outbox_held_ids.rs"]
mod held_ids_tests;
