use super::{consensus_lane::relay::outbox::OutboundQueue, routes::Members};
use libp2p::PeerId;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::Arc,
    time::{Duration, Instant},
};
use tenrai_primitives::Hash384;

// A receipt may carry the entire largest structurally supported certificate and its
// proposer's signature. Share this allowance across all neighbours in one dispatch.
pub(super) const MAX_FORWARD_SIGNATURE_CHECKS_PER_REFILL: usize =
    1 + tenrai_primitives::params::staking::MAX_VALIDATOR_RECORDS as usize;

/// Messages of other validators, kept a few cuts long for neighbours that asked for them.
pub(super) struct ForwardLog<M> {
    entries: VecDeque<Entry<M>>,
    ids: HashSet<Hash384>,
    bytes: usize,
    next_sequence: u64,
    capacity: usize,
    maximum_bytes: usize,
    ttl: Duration,
    cursors: HashMap<PeerId, Cursor>,
}

struct Entry<M> {
    sequence: u64,
    id: Hash384,
    message: Arc<M>,
    bytes: usize,
    observed: Instant,
    origin: Option<usize>,
    from: Option<usize>,
    valid: Option<bool>,
}

struct Cursor {
    next: u64,
    catch_up: Option<CatchUp>,
}

/// Older messages of members a neighbour only just asked for.
struct CatchUp {
    next: u64,
    end: u64,
    origins: Members,
    aggregates: bool,
}

pub(super) struct Forwarded<M> {
    pub(super) id: Hash384,
    pub(super) message: Arc<M>,
    pub(super) bytes: usize,
    pub(super) expires_at: Instant,
    sequence: u64,
    catch_up: bool,
}

impl<M> ForwardLog<M> {
    pub(super) fn new(capacity: usize, maximum_bytes: usize, ttl: Duration) -> Self {
        Self {
            entries: VecDeque::new(),
            ids: HashSet::new(),
            bytes: 0,
            next_sequence: 1,
            capacity,
            maximum_bytes,
            ttl,
            cursors: HashMap::new(),
        }
    }

    pub(super) fn insert(
        &mut self,
        id: Hash384,
        message: Arc<M>,
        bytes: usize,
        origin: Option<usize>,
        from: Option<usize>,
        now: Instant,
    ) -> bool {
        self.expire(now);
        if self.ids.contains(&id) || self.capacity == 0 || bytes > self.maximum_bytes {
            return false;
        }
        while self.entries.len() >= self.capacity
            || self
                .bytes
                .checked_add(bytes)
                .is_none_or(|total| total > self.maximum_bytes)
        {
            self.remove_oldest();
        }
        let sequence = self.next_sequence;
        self.next_sequence = sequence.saturating_add(1);
        self.ids.insert(id);
        self.bytes += bytes;
        self.entries.push_back(Entry {
            sequence,
            id,
            message,
            bytes,
            observed: now,
            origin,
            from,
            valid: None,
        });
        true
    }

    /// Refreshes only a retained, signature-checked exact packet, preserving its first bytes.
    /// Moving the existing entry keeps every queue/index bounded and gives ordinary fair
    /// forwarding cursors another chance even when a downstream transport already ACKed it.
    pub(super) fn reoffer(
        &mut self,
        id: Hash384,
        now: Instant,
        interval: Duration,
        from: Option<usize>,
        mut valid: impl FnMut(&M) -> bool,
    ) -> bool {
        self.expire(now);
        let Some(index) = self.entries.iter().position(|entry| entry.id == id) else {
            return false;
        };
        let entry = &mut self.entries[index];
        if !check(entry, &mut |message| Some(valid(message))).unwrap_or(false) {
            return false;
        }
        if now.saturating_duration_since(entry.observed) < interval {
            return true;
        }
        let sequence = self.next_sequence;
        let Some(next) = sequence.checked_add(1) else {
            return true;
        };
        let mut entry = self
            .entries
            .remove(index)
            .expect("retained forwarding entry exists");
        entry.sequence = sequence;
        entry.from = from;
        entry.observed = now;
        self.next_sequence = next;
        self.entries.push_back(entry);
        true
    }

    /// A new neighbour starts with messages that arrive from now on.
    pub(super) fn attach(&mut self, peer: PeerId) {
        let next = self.next_sequence;
        self.cursors.entry(peer).or_insert(Cursor {
            next,
            catch_up: None,
        });
    }

    pub(super) fn detach(&mut self, peer: &PeerId) {
        self.cursors.remove(peer);
    }

    pub(super) fn catch_up(&mut self, peer: &PeerId, origins: Members, aggregates: bool) {
        let first = self
            .entries
            .front()
            .map_or(self.next_sequence, |entry| entry.sequence);
        let Some(cursor) = self.cursors.get_mut(peer) else {
            return;
        };
        let (next, origins, aggregates) = match cursor.catch_up.take() {
            Some(earlier) => (
                first,
                Members::from_bits(earlier.origins.bits() | origins.bits()),
                earlier.aggregates || aggregates,
            ),
            None => (first, origins, aggregates),
        };
        cursor.catch_up = Some(CatchUp {
            next,
            end: cursor.next,
            origins,
            aggregates,
        });
    }

    /// `valid` runs once per message; a forged one is skipped for every neighbour.
    pub(super) fn next_for(
        &mut self,
        peer: &PeerId,
        now: Instant,
        wants: impl Fn(Option<usize>, Option<usize>) -> bool,
        mut valid: impl FnMut(&M) -> Option<bool>,
    ) -> Option<Forwarded<M>> {
        self.expire(now);
        let ttl = self.ttl;
        let cursor = self.cursors.get_mut(peer)?;
        if let Some(catch_up) = &mut cursor.catch_up {
            let start = self
                .entries
                .partition_point(|entry| entry.sequence < catch_up.next);
            for entry in self.entries.range_mut(start..) {
                if entry.sequence >= catch_up.end {
                    break;
                }
                let asked = match entry.origin {
                    Some(origin) => catch_up.origins.contains(origin),
                    None => catch_up.aggregates,
                };
                if asked && wants(entry.origin, entry.from) && check(entry, &mut valid)? {
                    return Some(forwarded(entry, ttl, true));
                }
                catch_up.next = entry.sequence.saturating_add(1);
            }
            cursor.catch_up = None;
        }
        let start = self
            .entries
            .partition_point(|entry| entry.sequence < cursor.next);
        for entry in self.entries.range_mut(start..) {
            if wants(entry.origin, entry.from) && check(entry, &mut valid)? {
                return Some(forwarded(entry, ttl, false));
            }
            cursor.next = entry.sequence.saturating_add(1);
        }
        cursor.next = self.next_sequence;
        None
    }

    pub(super) fn consume(&mut self, peer: &PeerId, forwarded: &Forwarded<M>) {
        let Some(cursor) = self.cursors.get_mut(peer) else {
            return;
        };
        let next = forwarded.sequence.saturating_add(1);
        match (&mut cursor.catch_up, forwarded.catch_up) {
            (Some(catch_up), true) => catch_up.next = catch_up.next.max(next),
            _ => cursor.next = cursor.next.max(next),
        }
    }

    pub(super) fn expire(&mut self, now: Instant) {
        while self
            .entries
            .front()
            .is_some_and(|entry| now.saturating_duration_since(entry.observed) >= self.ttl)
        {
            self.remove_oldest();
        }
    }

    pub(super) fn clear(&mut self) {
        self.entries.clear();
        self.ids.clear();
        self.bytes = 0;
        self.cursors.clear();
    }

    /// Drops the entries `stale` picks; the cursors of neighbours stay valid.
    pub(super) fn drop_where(&mut self, stale: impl Fn(&M) -> bool) {
        let (ids, mut dropped) = (&mut self.ids, 0_usize);
        self.entries.retain(|entry| {
            if !stale(entry.message.as_ref()) {
                return true;
            }
            ids.remove(&entry.id);
            dropped = dropped.saturating_add(entry.bytes);
            false
        });
        self.bytes = self.bytes.saturating_sub(dropped);
    }

    fn remove_oldest(&mut self) {
        if let Some(entry) = self.entries.pop_front() {
            self.ids.remove(&entry.id);
            self.bytes = self.bytes.saturating_sub(entry.bytes);
        }
    }
}

/// Queues forwarded messages, one per peer and round, as long as the outbound queue has room.
pub(super) fn refill<M>(
    log: &mut ForwardLog<M>,
    outbound: &mut OutboundQueue<M>,
    peers: &[PeerId],
    now: Instant,
    wants: impl Fn(&PeerId, Option<usize>, Option<usize>) -> bool,
    mut signature_checks: impl FnMut(&M) -> Option<usize>,
    mut signed: impl FnMut(&M) -> bool,
) {
    let mut ordered = peers.to_vec();
    ordered.sort_unstable();
    ordered.dedup();
    let mut remaining = MAX_FORWARD_SIGNATURE_CHECKS_PER_REFILL;
    let mut bounded_check = |message: &M| {
        let Some(checks) = signature_checks(message) else {
            return Some(false);
        };
        if checks == 0 || checks > MAX_FORWARD_SIGNATURE_CHECKS_PER_REFILL {
            return Some(false);
        }
        if checks > remaining {
            // Keep this entry unchecked and keep the neighbour's cursor at it.
            return None;
        }
        remaining -= checks;
        Some(signed(message))
    };
    loop {
        let mut progress = false;
        for peer in &ordered {
            let Some(next) = log.next_for(
                peer,
                now,
                |origin, from| wants(peer, origin, from),
                &mut bounded_check,
            ) else {
                continue;
            };
            if outbound.push(
                *peer,
                next.id,
                next.message.clone(),
                next.bytes,
                next.expires_at,
                now,
            ) {
                log.consume(peer, &next);
                progress = true;
            }
        }
        if !progress {
            return;
        }
    }
}

fn check<M>(entry: &mut Entry<M>, valid: &mut impl FnMut(&M) -> Option<bool>) -> Option<bool> {
    if let Some(valid) = entry.valid {
        return Some(valid);
    }
    let checked = valid(&entry.message)?;
    entry.valid = Some(checked);
    Some(checked)
}

fn forwarded<M>(entry: &Entry<M>, ttl: Duration, catch_up: bool) -> Forwarded<M> {
    Forwarded {
        id: entry.id,
        message: entry.message.clone(),
        bytes: entry.bytes,
        expires_at: entry.observed.checked_add(ttl).unwrap_or(entry.observed),
        sequence: entry.sequence,
        catch_up,
    }
}

#[cfg(test)]
#[path = "tests/forward_log.rs"]
mod tests;
