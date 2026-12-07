use super::live_work::LiveWorkLimits;
use crate::p2p::{compact_work::PartialWork, wire::MAX_LIVE_WORK_IDS};
use libp2p::PeerId;
use std::{
    collections::{HashMap, VecDeque},
    time::{Duration, Instant},
};
use tenrai_primitives::Hash384;
use tenrai_traidag::RuleSchedule;

/// A busy sender is asked again after this, twice as late each time it stays busy. Serving a
/// block's transactions takes milliseconds, so the five tries span about three seconds.
const BUSY_RETRY: Duration = Duration::from_millis(100);
const MAX_BUSY_ANSWERS: u32 = 5;
/// Cut intervals a block may wait for a free request slot to its sender; a lane that stays
/// taken that long is clogged, and another provider is asked.
const WAIT_CUTS: u32 = 2;

/// Compact blocks that passed their TenQ check and wait for the transactions this node lacks,
/// by the peer that sent them, so that one request asks for several blocks.
pub(super) struct PartialWorkQueue {
    peers: HashMap<PeerId, Waiting>,
    held: usize,
    max_waiting: usize,
    max_per_peer: usize,
    max_wait: Duration,
}

#[derive(Default)]
struct Waiting {
    partials: VecDeque<(PartialWork, Instant)>,
    not_before: Option<Instant>,
    busy: u32,
}

impl Waiting {
    fn is_idle(&self) -> bool {
        self.partials.is_empty() && self.busy == 0
    }

    fn is_due(&self, now: Instant) -> bool {
        self.not_before.is_none_or(|at| at <= now)
    }
}

impl PartialWorkQueue {
    /// Waits are counted in the slowest cut interval of the chain's rules.
    pub(super) fn for_rules(rules: RuleSchedule, limits: LiveWorkLimits) -> Self {
        let slowest = rules.largest(|profile| {
            u64::from(profile.operating_work().rate().target_cut_interval_millis())
        });
        Self::new(limits, Duration::from_millis(slowest))
    }

    /// Room for as many blocks as the live work queue holds, each peer its share of it, so a
    /// cut's worth of blocks can wait at the highest block rate of any profile.
    pub(super) fn new(limits: LiveWorkLimits, slowest_cut: Duration) -> Self {
        let blocks = |bytes: u64| {
            usize::try_from(bytes / limits.work_bytes.max(1))
                .unwrap_or(usize::MAX)
                .max(MAX_LIVE_WORK_IDS)
        };
        Self {
            peers: HashMap::new(),
            held: 0,
            max_waiting: blocks(limits.global_bytes),
            max_per_peer: blocks(limits.peer_bytes),
            max_wait: slowest_cut * WAIT_CUTS,
        }
    }

    #[cfg(test)]
    pub(super) const fn len(&self) -> usize {
        self.held
    }

    /// Blocks that wait for their transactions from `peer`, and from all peers.
    pub(super) fn waiting(&self, peer: PeerId) -> (usize, usize) {
        (
            self.peers
                .get(&peer)
                .map_or(0, |waiting| waiting.partials.len()),
            self.held,
        )
    }

    /// `Err` hands the block back when there is no room; it is fetched again later.
    pub(super) fn push(
        &mut self,
        peer: PeerId,
        partial: Box<PartialWork>,
        now: Instant,
    ) -> Result<(), Box<PartialWork>> {
        let full = self.held >= self.max_waiting
            || self
                .peers
                .get(&peer)
                .is_some_and(|waiting| waiting.partials.len() >= self.max_per_peer);
        if full {
            return Err(partial);
        }
        self.peers
            .entry(peer)
            .or_default()
            .partials
            .push_back((*partial, now));
        self.held += 1;
        Ok(())
    }

    /// Peers eligible for a block request.
    pub(super) fn ready(&self, now: Instant) -> Vec<PeerId> {
        self.peers
            .iter()
            .filter(|(_, waiting)| !waiting.partials.is_empty() && waiting.is_due(now))
            .map(|(peer, _)| *peer)
            .collect()
    }

    /// How many blocks one request to `peer` carries now.
    pub(super) fn batch_for(&self, peer: PeerId, now: Instant) -> usize {
        self.peers
            .get(&peer)
            .filter(|waiting| waiting.is_due(now))
            .map_or(0, |waiting| waiting.partials.len().min(MAX_LIVE_WORK_IDS))
    }

    /// `count` blocks of `peer`: those the local finality waits for, as `wanted` tells, then
    /// the oldest.
    pub(super) fn take(
        &mut self,
        peer: PeerId,
        count: usize,
        wanted: impl Fn(&Hash384) -> bool,
    ) -> Vec<PartialWork> {
        let Some(waiting) = self.peers.get_mut(&peer) else {
            return Vec::new();
        };
        let count = count.min(waiting.partials.len());
        let (mut ordered, rest): (VecDeque<_>, VecDeque<_>) = waiting
            .partials
            .drain(..)
            .partition(|(partial, _)| wanted(&partial.block_id()));
        ordered.extend(rest);
        waiting.partials = ordered;
        let taken = waiting
            .partials
            .drain(..count)
            .map(|(partial, _)| partial)
            .collect::<Vec<_>>();
        self.held -= taken.len();
        if waiting.is_idle() {
            self.peers.remove(&peer);
        }
        taken
    }

    /// The sender was busy. Its blocks are asked for again a little later, and handed back
    /// once it stayed busy too often; they are then fetched from another provider.
    pub(super) fn busy(
        &mut self,
        peer: PeerId,
        mut partials: Vec<PartialWork>,
        now: Instant,
    ) -> Vec<PartialWork> {
        let waiting = self.peers.entry(peer).or_default();
        waiting.busy += 1;
        if waiting.busy > MAX_BUSY_ANSWERS {
            waiting.busy = 0;
            waiting.not_before = None;
            if waiting.is_idle() {
                self.peers.remove(&peer);
            }
            return partials;
        }
        waiting.not_before = Some(now + BUSY_RETRY * (1 << (waiting.busy - 1)));
        // The queue may have filled while the request was in flight.
        // Apply the same queue and peer limits when retrying.
        // Use provider failover for entries that no longer fit.
        let room = self
            .max_waiting
            .saturating_sub(self.held)
            .min(self.max_per_peer.saturating_sub(waiting.partials.len()));
        let given_up = partials.split_off(partials.len().min(room));
        self.held += partials.len();
        for partial in partials.into_iter().rev() {
            waiting.partials.push_front((partial, now));
        }
        given_up
    }

    /// The sender answered, so it is no longer held back.
    pub(super) fn answered(&mut self, peer: PeerId) {
        let Some(waiting) = self.peers.get_mut(&peer) else {
            return;
        };
        waiting.busy = 0;
        waiting.not_before = None;
        if waiting.is_idle() {
            self.peers.remove(&peer);
        }
    }

    /// Blocks that waited too long, by their sender; they are fetched anew.
    pub(super) fn expire(&mut self, now: Instant) -> Vec<(PeerId, Hash384)> {
        let mut expired = Vec::new();
        let max_wait = self.max_wait;
        for (peer, waiting) in &mut self.peers {
            waiting.partials.retain(|(partial, since)| {
                let keep = now.saturating_duration_since(*since) <= max_wait;
                if !keep {
                    expired.push((*peer, partial.block_id()));
                }
                keep
            });
        }
        self.held -= expired.len();
        self.peers.retain(|_, waiting| !waiting.is_idle());
        expired
    }

    /// The blocks waiting for a sender that went silent, so other holders are asked for them.
    pub(super) fn release_peer(&mut self, peer: PeerId) -> Vec<Hash384> {
        let Some(waiting) = self.peers.remove(&peer) else {
            return Vec::new();
        };
        self.held -= waiting.partials.len();
        waiting
            .partials
            .iter()
            .map(|(partial, _)| partial.block_id())
            .collect()
    }

    /// The relay releases the blocks of a sender that left and fetches them elsewhere.
    pub(super) fn remove_peer(&mut self, peer: PeerId) {
        if let Some(waiting) = self.peers.remove(&peer) {
            self.held -= waiting.partials.len();
        }
    }
}

#[cfg(test)]
#[path = "../tests/work/partial_work.rs"]
mod tests;
