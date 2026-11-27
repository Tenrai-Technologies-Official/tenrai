use libp2p::PeerId;
use std::{
    collections::{BTreeSet, HashMap, HashSet, VecDeque},
    sync::Arc,
    time::{Duration, Instant},
};
use tenrai_primitives::Hash384;
use tenrai_traidag::RuleSchedule;

pub(super) const INBOUND_WINDOW: Duration = Duration::from_secs(60);
pub(super) const SEEN_MESSAGE_TTL: Duration = Duration::from_secs(5 * 60);
const FORWARDED_CUTS: u64 = 4;
const MIN_FORWARD_TTL: Duration = Duration::from_secs(5);
const MAX_FORWARD_TTL: Duration = Duration::from_secs(15);

/// The longest cut interval of any rule set, so a message outlives a cut under each of them.
pub(super) fn slowest_cut_millis(rules: RuleSchedule) -> u64 {
    rules.largest(|profile| u64::from(profile.operating_work().rate().target_cut_interval_millis()))
}

pub(super) fn forward_ttl(cut_millis: u64) -> Duration {
    Duration::from_millis(cut_millis.saturating_mul(FORWARDED_CUTS))
        .clamp(MIN_FORWARD_TTL, MAX_FORWARD_TTL)
}

/// A peer that forwards other members' messages gets one allowance per member.
pub(super) fn scaled_budget(per_member: u16, sources: usize) -> u16 {
    let sources = u16::try_from(sources.max(1)).unwrap_or(u16::MAX);
    per_member.saturating_mul(sources)
}

pub(super) struct InboundBudget {
    pub(super) started: Instant,
    pub(super) used: u16,
    pub(super) maximum: u16,
}

impl InboundBudget {
    pub(super) fn new(maximum: u16) -> Self {
        Self {
            started: Instant::now(),
            used: 0,
            maximum,
        }
    }

    pub(super) fn take(&mut self, now: Instant) -> bool {
        if now.saturating_duration_since(self.started) >= INBOUND_WINDOW {
            self.started = now;
            self.used = 0;
        }
        if self.used >= self.maximum {
            return false;
        }
        self.used += 1;
        true
    }
}

pub(super) struct SeenMessages {
    ids: HashMap<Hash384, Instant>,
    order: BTreeSet<(Instant, Hash384)>,
    capacity: usize,
    ttl: Duration,
}

impl SeenMessages {
    pub(super) fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            ids: HashMap::with_capacity(capacity),
            order: BTreeSet::new(),
            capacity,
            ttl,
        }
    }

    pub(super) fn contains(&mut self, id: Hash384, now: Instant) -> bool {
        self.expire(now);
        self.ids.contains_key(&id)
    }

    pub(super) fn insert(&mut self, id: Hash384, now: Instant) {
        self.expire(now);
        if self.capacity == 0 || self.ids.contains_key(&id) {
            return;
        }
        self.ids.insert(id, now);
        self.order.insert((now, id));
        while self.order.len() > self.capacity {
            if let Some((_, expired)) = self.order.pop_first() {
                self.ids.remove(&expired);
            }
        }
    }

    pub(super) fn forget(&mut self, id: Hash384) {
        if let Some(observed) = self.ids.remove(&id) {
            self.order.remove(&(observed, id));
        }
    }

    pub(super) fn clear(&mut self) {
        self.ids.clear();
        self.order.clear();
    }

    fn expire(&mut self, now: Instant) {
        while self
            .order
            .first()
            .is_some_and(|(observed, _)| now.saturating_duration_since(*observed) >= self.ttl)
        {
            if let Some((_, expired)) = self.order.pop_first() {
                self.ids.remove(&expired);
            }
        }
    }
}

pub(super) struct RetainedMessage<M> {
    pub(super) sequence: u64,
    pub(super) id: Hash384,
    pub(super) message: Arc<M>,
    pub(super) bytes: usize,
    pub(super) observed: Instant,
}

impl<M> Clone for RetainedMessage<M> {
    fn clone(&self) -> Self {
        Self {
            sequence: self.sequence,
            id: self.id,
            message: self.message.clone(),
            bytes: self.bytes,
            observed: self.observed,
        }
    }
}

pub(super) struct RetainedMessages<M> {
    ids: HashSet<Hash384>,
    messages: VecDeque<RetainedMessage<M>>,
    bytes: usize,
    next_sequence: u64,
    capacity: usize,
    maximum_bytes: usize,
    ttl: Duration,
}

impl<M> RetainedMessages<M> {
    pub(super) fn new(capacity: usize, maximum_bytes: usize, ttl: Duration) -> Self {
        Self {
            ids: HashSet::with_capacity(capacity),
            messages: VecDeque::with_capacity(capacity),
            bytes: 0,
            next_sequence: 1,
            capacity,
            maximum_bytes,
            ttl,
        }
    }

    pub(super) fn insert(
        &mut self,
        id: Hash384,
        message: Arc<M>,
        bytes: usize,
        now: Instant,
    ) -> bool {
        self.expire(now);
        if self.ids.contains(&id) {
            return true;
        }
        if self.capacity == 0 || bytes > self.maximum_bytes {
            return false;
        }
        while self.messages.len() >= self.capacity
            || self
                .bytes
                .checked_add(bytes)
                .is_none_or(|total| total > self.maximum_bytes)
        {
            self.remove_oldest();
        }
        let sequence = self.next_sequence;
        let Some(next_sequence) = sequence.checked_add(1) else {
            return false;
        };
        self.next_sequence = next_sequence;
        self.ids.insert(id);
        self.messages.push_back(RetainedMessage {
            sequence,
            id,
            message,
            bytes,
            observed: now,
        });
        self.bytes += bytes;
        true
    }

    pub(super) fn next_from(&mut self, sequence: u64, now: Instant) -> Option<RetainedMessage<M>> {
        self.expire(now);
        self.messages
            .iter()
            .find(|message| message.sequence >= sequence)
            .cloned()
    }

    pub(super) fn clear(&mut self) {
        self.ids.clear();
        self.messages.clear();
        self.bytes = 0;
        self.next_sequence = 1;
    }

    /// Drops the messages `stale` picks; replay cursors stay valid.
    pub(super) fn drop_where(&mut self, stale: impl Fn(&M) -> bool) {
        let (ids, mut dropped) = (&mut self.ids, 0_usize);
        self.messages.retain(|retained| {
            if !stale(retained.message.as_ref()) {
                return true;
            }
            ids.remove(&retained.id);
            dropped = dropped.saturating_add(retained.bytes);
            false
        });
        self.bytes = self.bytes.saturating_sub(dropped);
    }

    pub(super) fn expire(&mut self, now: Instant) {
        while self
            .messages
            .front()
            .is_some_and(|message| now.saturating_duration_since(message.observed) >= self.ttl)
        {
            self.remove_oldest();
        }
    }

    fn remove_oldest(&mut self) {
        if let Some(message) = self.messages.pop_front() {
            self.ids.remove(&message.id);
            self.bytes = self.bytes.saturating_sub(message.bytes);
        }
    }
}

pub(super) fn rotate_after(peers: &mut [PeerId], last: Option<PeerId>) {
    if peers.is_empty() {
        return;
    };
    let start = match last {
        Some(last) => match peers.binary_search(&last) {
            Ok(index) => (index + 1) % peers.len(),
            Err(index) => index % peers.len(),
        },
        None => 0,
    };
    peers.rotate_left(start);
}

#[cfg(test)]
mod seen_lifecycle_tests {
    use super::*;

    #[test]
    fn repeated_retryable_forget_keeps_both_seen_indexes_bounded_without_tombstones() {
        let now = Instant::now();
        let id = Hash384([1; 48]);
        let other = Hash384([2; 48]);
        let mut seen = SeenMessages::new(2, SEEN_MESSAGE_TTL);
        for _ in 0..10_000 {
            seen.insert(id, now);
            seen.insert(other, now);
            assert_eq!(seen.ids.len(), 2);
            assert_eq!(seen.order.len(), 2);
            seen.forget(id);
            assert_eq!(seen.ids.len(), 1);
            assert_eq!(seen.order.len(), 1);
        }
        seen.insert(id, now);
        assert!(!seen.contains(id, now + SEEN_MESSAGE_TTL));
        assert!(seen.ids.is_empty() && seen.order.is_empty());
    }
}
