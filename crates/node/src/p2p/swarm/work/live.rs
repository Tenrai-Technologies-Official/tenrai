use super::serve_budget::ByteBudget;
use crate::p2p::compact_work::LiveWork;
use libp2p::PeerId;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    time::{Duration, Instant},
};
use tenrai_primitives::Hash384;
use tenrai_traidag::{ConsensusProfile, RuleSchedule, WORK_HEADER_BYTES};

const QUEUE_PEER_SHARE: u64 = 4;
const LIVE_RETRY_DELAY: Duration = Duration::from_millis(50);
const ANCHOR_WAIT: Duration = Duration::from_secs(30);
const RATE_BURST_SECONDS: u64 = 2;
/// Blocks the local finality waits for go ahead of older ready work, at most this many in a row,
/// so that the rest keeps moving.
const MAX_WANTED_IN_A_ROW: u32 = 4;
/// Other work leaves this share of the rate burst to the blocks the finality waits for, so that
/// relay taken just before a proposal does not make them wait for the rate to refill.
const WANTED_RATE_RESERVE_SHARE: u64 = 8;

/// Host-local limits for unfinalized work relay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct LiveWorkLimits {
    pub(super) global_bytes: u64,
    pub(super) peer_bytes: u64,
    pub(super) work_bytes: u64,
    rate_burst_bytes: u64,
    rate_window_bytes: u64,
    unproven_burst_bytes: u64,
    unproven_window_bytes: u64,
    /// Whole blocks of the rate burst only wanted blocks may take.
    wanted_reserve_bytes: u64,
}

impl LiveWorkLimits {
    /// Allowances that hold under every rule set of the chain.
    pub(super) fn for_rules(rules: RuleSchedule) -> Self {
        rules
            .profiles()
            .map(Self::for_profile)
            .reduce(|first, second| Self {
                global_bytes: first.global_bytes.max(second.global_bytes),
                peer_bytes: first.peer_bytes.max(second.peer_bytes),
                work_bytes: first.work_bytes.max(second.work_bytes),
                rate_burst_bytes: first.rate_burst_bytes.max(second.rate_burst_bytes),
                rate_window_bytes: first.rate_window_bytes.max(second.rate_window_bytes),
                unproven_burst_bytes: first.unproven_burst_bytes.max(second.unproven_burst_bytes),
                unproven_window_bytes: first
                    .unproven_window_bytes
                    .max(second.unproven_window_bytes),
                wanted_reserve_bytes: first.wanted_reserve_bytes.max(second.wanted_reserve_bytes),
            })
            .expect("a schedule has its genesis rules")
    }

    fn for_profile(profile: ConsensusProfile) -> Self {
        let admission = profile.admission();
        let work_bytes = admission
            .maximum_block()
            .encoded_bytes
            .saturating_add(WORK_HEADER_BYTES as u64);
        let global_bytes = admission
            .registration_limits()
            .encoded_bytes
            .saturating_add(
                u64::from(admission.registration_limits().blocks)
                    .saturating_mul(WORK_HEADER_BYTES as u64),
            );
        // Honest relay reaches what a cut may register, twice the target rate at peaks. Work
        // of peers that have not proven themselves stays at the target rate.
        let rate = profile.operating_work().rate();
        let target = u64::from(rate.work_blocks_per_second()).saturating_mul(work_bytes);
        let cut_millis = u64::from(rate.target_cut_interval_millis()).max(1);
        let peak = u64::from(admission.registration_limits().blocks)
            .saturating_mul(1_000)
            .div_ceil(cut_millis)
            .saturating_mul(work_bytes)
            .max(target);
        let burst = |per_second: u64| {
            per_second
                .saturating_mul(RATE_BURST_SECONDS)
                .min(global_bytes)
        };

        Self {
            global_bytes,
            peer_bytes: global_bytes / QUEUE_PEER_SHARE,
            work_bytes,
            rate_burst_bytes: burst(peak),
            rate_window_bytes: peak.saturating_mul(60),
            unproven_burst_bytes: burst(target),
            unproven_window_bytes: target.saturating_mul(60),
            wanted_reserve_bytes: wanted_reserve(burst(peak), work_bytes),
        }
    }

    #[cfg(test)]
    pub(super) const fn for_test(
        global_bytes: u64,
        peer_bytes: u64,
        work_bytes: u64,
        rate_burst_bytes: u64,
        rate_window_bytes: u64,
    ) -> Self {
        Self {
            global_bytes,
            peer_bytes,
            work_bytes,
            rate_burst_bytes,
            rate_window_bytes,
            unproven_burst_bytes: rate_burst_bytes,
            unproven_window_bytes: rate_window_bytes,
            wanted_reserve_bytes: wanted_reserve(rate_burst_bytes, work_bytes),
        }
    }

    pub(super) fn reservation_for(self, ids: usize) -> Option<u64> {
        let bytes = u64::try_from(ids).ok()?.checked_mul(self.work_bytes)?;
        (bytes <= self.global_bytes && bytes <= self.peer_bytes).then_some(bytes)
    }
}

pub(super) struct QueuedLiveWork {
    pub(super) peer: PeerId,
    pub(super) expected_id: Hash384,
    pub(super) work: Box<LiveWork>,
    retry_at: Instant,
    waits_for_cut: bool,
    /// A retry can wait until the current cut install ends.
    came_back_busy: bool,
}

/// What became of offered work; a displaced block can be asked for again.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum Enqueued {
    Queued,
    Displaced { peer: PeerId, expected_id: Hash384 },
    Refused,
}

/// How the node took a block it had dequeued.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum LiveWorkOutcome {
    Accepted,
    /// Known already, or it waits for a cut.
    Neutral,
    /// Requeue checked work and return the rate reservation.
    Busy,
    /// The block comes back once its missing transactions arrive and is charged then.
    Incomplete,
    Rejected,
}

/// Bound the live-work backlog, including admission jobs in flight.
pub(super) struct LiveWorkQueue {
    limits: LiveWorkLimits,
    pending: VecDeque<QueuedLiveWork>,
    queued_bytes: u64,
    peer_bytes: HashMap<PeerId, u64>,
    rate: ByteBudget,
    unproven: ByteBudget,
    /// Accepted work a peer has not used up with rejected work, at most its queue share.
    credit: HashMap<PeerId, u64>,
    /// Work handed out and not settled yet, and whether credit carried it.
    taken: HashMap<(PeerId, Hash384), bool>,
    /// Work that builds on a cut not installed here yet, and since when it waits.
    early: HashMap<(PeerId, Hash384), Instant>,
    /// Wanted blocks taken in a row ahead of older ready work.
    wanted_in_a_row: u32,
}

pub(super) enum LiveWorkTake {
    Ready(QueuedLiveWork),
    Deferred,
    Empty,
}

impl LiveWorkQueue {
    pub(super) fn new(limits: LiveWorkLimits) -> Self {
        Self {
            limits,
            pending: VecDeque::new(),
            queued_bytes: 0,
            peer_bytes: HashMap::new(),
            rate: ByteBudget::with_refill(
                bounded_usize(limits.rate_burst_bytes),
                bounded_usize(limits.rate_window_bytes),
            ),
            unproven: ByteBudget::with_refill(
                bounded_usize(limits.unproven_burst_bytes),
                bounded_usize(limits.unproven_window_bytes),
            ),
            credit: HashMap::new(),
            taken: HashMap::new(),
            early: HashMap::new(),
            wanted_in_a_row: 0,
        }
    }

    /// Every block counts as one of the largest size, so small blocks buy no extra places. A block
    /// the local finality waits for, as `wanted` tells, takes the place of one it does not wait for
    /// when the share of its peer or the whole queue is full.
    pub(super) fn enqueue(
        &mut self,
        peer: PeerId,
        expected_id: Hash384,
        work: impl Into<LiveWork>,
        wanted: impl Fn(&Hash384) -> bool,
    ) -> Enqueued {
        self.prune_early();
        let bytes = self.limits.work_bytes;
        let needed = wanted(&expected_id);
        let peer_used = self.peer_bytes.get(&peer).copied().unwrap_or_default();
        let Some(next_peer) = peer_used.checked_add(bytes) else {
            return Enqueued::Refused;
        };
        let displaced = if next_peer > self.limits.peer_bytes {
            if !needed {
                return Enqueued::Refused;
            }
            let Some(displaced) = self.give_way(Some(peer), &wanted) else {
                return Enqueued::Refused;
            };
            Some(displaced)
        } else if self.queued_bytes.saturating_add(bytes) > self.limits.global_bytes {
            let found = self
                .displace(peer, next_peer, &wanted)
                .or_else(|| needed.then(|| self.give_way(None, &wanted)).flatten());
            let Some(displaced) = found else {
                return Enqueued::Refused;
            };
            Some(displaced)
        } else {
            None
        };

        self.queued_bytes += bytes;
        *self.peer_bytes.entry(peer).or_default() += bytes;
        self.pending.push_back(QueuedLiveWork {
            peer,
            expected_id,
            work: Box::new(work.into()),
            retry_at: Instant::now(),
            waits_for_cut: false,
            came_back_busy: false,
        });
        match displaced {
            Some((peer, expected_id)) => Enqueued::Displaced { peer, expected_id },
            None => Enqueued::Queued,
        }
    }

    /// Work without credit gives way first and never pushes out work with credit; a block the
    /// local finality waits for never gives way.
    fn displace(
        &mut self,
        sender: PeerId,
        sender_next: u64,
        wanted: &impl Fn(&Hash384) -> bool,
    ) -> Option<(PeerId, Hash384)> {
        let largest = |covered: bool| {
            self.peer_bytes
                .iter()
                .filter(|(peer, _)| **peer != sender && self.credit.contains_key(*peer) == covered)
                .max_by_key(|(_, bytes)| **bytes)
                .map(|(peer, bytes)| (*peer, *bytes))
        };
        let fair = |found: &(PeerId, u64)| found.1 > sender_next;
        let (holder, _) = if self.credit.contains_key(&sender) {
            largest(false).or_else(|| largest(true).filter(fair))?
        } else {
            largest(false).filter(fair)?
        };
        self.remove_newest(holder, wanted)
    }

    /// Room for a block the local finality waits for: the newest block nobody waits for gives
    /// way, of `sender` when its share is full, else of the peer holding the most.
    fn give_way(
        &mut self,
        sender: Option<PeerId>,
        wanted: &impl Fn(&Hash384) -> bool,
    ) -> Option<(PeerId, Hash384)> {
        let holder = match sender {
            Some(sender) => sender,
            None => self
                .peer_bytes
                .iter()
                .filter(|(peer, _)| {
                    self.pending
                        .iter()
                        .any(|work| work.peer == **peer && !wanted(&work.expected_id))
                })
                .max_by_key(|(_, bytes)| **bytes)
                .map(|(peer, _)| *peer)?,
        };
        self.remove_newest(holder, wanted)
    }

    fn remove_newest(
        &mut self,
        holder: PeerId,
        wanted: &impl Fn(&Hash384) -> bool,
    ) -> Option<(PeerId, Hash384)> {
        let newest = self
            .pending
            .iter()
            .rposition(|work| work.peer == holder && !wanted(&work.expected_id))?;
        let work = self.pending.remove(newest)?;
        self.release(holder);
        self.prune_early();
        Some((holder, work.expected_id))
    }

    /// Settle the rate charge and free the admission slot.
    pub(super) fn settle(
        &mut self,
        peer: PeerId,
        expected_id: Hash384,
        outcome: LiveWorkOutcome,
        now: Instant,
    ) {
        let Some(covered) = self.taken.remove(&(peer, expected_id)) else {
            return;
        };
        self.release(peer);
        if !matches!(outcome, LiveWorkOutcome::Neutral | LiveWorkOutcome::Busy) {
            self.early.remove(&(peer, expected_id));
        }
        let work = self.limits.work_bytes;
        if !covered && outcome != LiveWorkOutcome::Rejected {
            self.unproven.give_back_at(now, bounded_usize(work));
        }
        let credit = self.credit.get(&peer).copied().unwrap_or_default();
        let credit = match outcome {
            LiveWorkOutcome::Accepted => credit.saturating_add(work).min(self.limits.peer_bytes),
            LiveWorkOutcome::Neutral => return,
            LiveWorkOutcome::Incomplete | LiveWorkOutcome::Busy => {
                self.rate.give_back_at(now, bounded_usize(work));
                return;
            }
            LiveWorkOutcome::Rejected => {
                self.rate.give_back_at(now, bounded_usize(work));
                credit.saturating_sub(work)
            }
        };
        if credit == 0 {
            self.credit.remove(&peer);
        } else {
            self.credit.insert(peer, credit);
        }
    }

    #[cfg(test)]
    pub(super) fn take_ready(
        &mut self,
        now: Instant,
        wanted: impl Fn(&Hash384) -> bool,
    ) -> LiveWorkTake {
        self.take_ready_while(now, wanted, false)
    }

    /// The oldest ready block, unless the local finality waits for a younger one, as `wanted`
    /// tells: such blocks go first, at most `MAX_WANTED_IN_A_ROW` in a row ahead of older ready
    /// work, and other work leaves them the reserve of the rate. Work that waits for a retry, a
    /// cut or its peer's budget keeps its place, so it holds none of the rest back; so does work
    /// that came back busy while a cut is `installing`, so that the new work is checked meanwhile.
    pub(super) fn take_ready_while(
        &mut self,
        now: Instant,
        wanted: impl Fn(&Hash384) -> bool,
        installing: bool,
    ) -> LiveWorkTake {
        self.prune_early();
        if self.pending.is_empty() {
            return LiveWorkTake::Empty;
        }
        let work = bounded_usize(self.limits.work_bytes);
        if !self.rate.can_take_at(now, work) {
            return LiveWorkTake::Deferred;
        }
        let others_may = self.rate.can_take_at(
            now,
            work.saturating_add(bounded_usize(self.limits.wanted_reserve_bytes)),
        );
        let unproven_ready = self.unproven.can_take_at(now, work);
        let ready = |queued: &QueuedLiveWork| {
            !queued.waits_for_cut
                && !(installing && queued.came_back_busy)
                && queued.retry_at <= now
                && (unproven_ready || self.credit.contains_key(&queued.peer))
        };
        let first_wanted = self
            .pending
            .iter()
            .position(|queued| ready(queued) && wanted(&queued.expected_id));
        let first_other = if others_may {
            self.pending
                .iter()
                .position(|queued| ready(queued) && !wanted(&queued.expected_id))
        } else {
            None
        };
        let position = match (first_wanted, first_other) {
            (Some(wanted), Some(other)) if wanted < other => {
                self.wanted_in_a_row = 0;
                wanted
            }
            (Some(wanted), Some(_)) if self.wanted_in_a_row < MAX_WANTED_IN_A_ROW => {
                self.wanted_in_a_row += 1;
                wanted
            }
            (Some(wanted), None) => {
                self.wanted_in_a_row = 0;
                wanted
            }
            (_, Some(other)) => {
                self.wanted_in_a_row = 0;
                other
            }
            (None, None) => return LiveWorkTake::Deferred,
        };
        let queued = self
            .pending
            .remove(position)
            .expect("the position was found in the queue");
        let covered = self.credit.contains_key(&queued.peer);
        let charged = self.rate.take_at(now, work) && (covered || self.unproven.take_at(now, work));
        debug_assert!(charged, "live-work rate was preflighted");
        self.taken
            .insert((queued.peer, queued.expected_id), covered);
        LiveWorkTake::Ready(queued)
    }

    fn defer_back(&mut self, mut work: QueuedLiveWork, now: Instant) {
        work.retry_at = now + LIVE_RETRY_DELAY;
        let bytes = self.limits.work_bytes;
        let peer_used = self.peer_bytes.get(&work.peer).copied().unwrap_or_default();
        self.queued_bytes = self
            .queued_bytes
            .checked_add(bytes)
            .expect("popped live work restores its queue accounting");
        self.peer_bytes.insert(
            work.peer,
            peer_used
                .checked_add(bytes)
                .expect("popped live work restores its peer accounting"),
        );
        self.pending.push_back(work);
    }

    /// Takes back work that found the engine busy, into the place it held while taken.
    pub(super) fn requeue(
        &mut self,
        peer: PeerId,
        expected_id: Hash384,
        work: impl Into<LiveWork>,
    ) -> bool {
        self.readmit(peer, expected_id, work.into(), false, true)
    }

    /// Keeps work that builds on a cut this node has not installed yet until the next cut,
    /// instead of fetching it again. `false` once it waited too long or nothing fits.
    pub(super) fn park(
        &mut self,
        peer: PeerId,
        expected_id: Hash384,
        work: impl Into<LiveWork>,
    ) -> bool {
        let now = Instant::now();
        let since = *self.early.entry((peer, expected_id)).or_insert(now);
        if now.saturating_duration_since(since) <= ANCHOR_WAIT
            && self.readmit(peer, expected_id, work.into(), true, false)
        {
            return true;
        }
        self.early.remove(&(peer, expected_id));
        false
    }

    pub(super) fn cut_installed(&mut self) {
        self.prune_early();
        for work in &mut self.pending {
            work.waits_for_cut = false;
        }
    }

    /// Expires only queued anchor waits. Taken work remains owned until its physical worker
    /// settles. The reactor releases each expired relay fetch before scheduling other work.
    pub(super) fn expire_parked(&mut self, now: Instant) -> Vec<(PeerId, Hash384)> {
        let mut retained = VecDeque::with_capacity(self.pending.len());
        let mut expired = Vec::new();
        while let Some(work) = self.pending.pop_front() {
            let key = (work.peer, work.expected_id);
            let overdue = work.waits_for_cut
                && self
                    .early
                    .get(&key)
                    .is_none_or(|since| now.saturating_duration_since(*since) > ANCHOR_WAIT);
            if overdue {
                self.release(work.peer);
                expired.push(key);
            } else {
                retained.push_back(work);
            }
        }
        self.pending = retained;
        self.prune_early();
        expired
    }

    /// Neutral results may be Known (finished), Busy (requeued) or Early (parked again).
    /// Keep their original age only when queued or physically taken ownership still exists.
    fn prune_early(&mut self) {
        let owned = self
            .pending
            .iter()
            .map(|work| (work.peer, work.expected_id))
            .chain(self.taken.keys().copied())
            .collect::<HashSet<_>>();
        self.early.retain(|key, _| owned.contains(key));
    }

    fn readmit(
        &mut self,
        peer: PeerId,
        expected_id: Hash384,
        work: LiveWork,
        waits_for_cut: bool,
        came_back_busy: bool,
    ) -> bool {
        let bytes = self.limits.work_bytes;
        let peer_used = self.peer_bytes.get(&peer).copied().unwrap_or_default();
        let Some(next_global) = self.queued_bytes.checked_add(bytes) else {
            return false;
        };
        let Some(next_peer) = peer_used.checked_add(bytes) else {
            return false;
        };
        if next_global > self.limits.global_bytes || next_peer > self.limits.peer_bytes {
            return false;
        }
        let now = Instant::now();
        self.defer_back(
            QueuedLiveWork {
                peer,
                expected_id,
                work: Box::new(work),
                retry_at: now,
                waits_for_cut,
                came_back_busy,
            },
            now,
        );
        true
    }

    pub(super) fn remove_peer(&mut self, peer: PeerId) {
        self.credit.remove(&peer);
        let taken = self.taken.len();
        self.taken.retain(|(owner, _), _| *owner != peer);
        for _ in self.taken.len()..taken {
            self.release(peer);
        }
        self.early.retain(|(owner, _), _| *owner != peer);
        let mut retained = VecDeque::with_capacity(self.pending.len());
        while let Some(work) = self.pending.pop_front() {
            if work.peer == peer {
                self.release(peer);
            } else {
                retained.push_back(work);
            }
        }
        self.pending = retained;
    }

    #[cfg(test)]
    pub(super) fn has_taken(&self, peer: PeerId, id: Hash384) -> bool {
        self.taken.contains_key(&(peer, id))
    }

    pub(super) fn len(&self) -> usize {
        self.pending.len()
    }

    /// Compute request slots after reserving capacity for pending and partial work.
    pub(super) fn room_for(&self, peer: PeerId, owed: (u64, u64)) -> usize {
        let peer_held = self
            .peer_bytes
            .get(&peer)
            .copied()
            .unwrap_or_default()
            .saturating_add(owed.0);
        let held = self.queued_bytes.saturating_add(owed.1);
        let free = self
            .limits
            .peer_bytes
            .saturating_sub(peer_held)
            .min(self.limits.global_bytes.saturating_sub(held));
        usize::try_from(free / self.limits.work_bytes.max(1)).unwrap_or(usize::MAX)
    }

    pub(super) const fn work_bytes(&self) -> u64 {
        self.limits.work_bytes
    }

    fn release(&mut self, peer: PeerId) {
        let bytes = self.limits.work_bytes;
        self.queued_bytes = self
            .queued_bytes
            .checked_sub(bytes)
            .expect("queued live work is released once");
        let used = self
            .peer_bytes
            .get_mut(&peer)
            .expect("queued live work belongs to its peer");
        *used = used
            .checked_sub(bytes)
            .expect("queued live work is released once");
        if *used == 0 {
            self.peer_bytes.remove(&peer);
        }
    }
}

fn bounded_usize(value: u64) -> usize {
    value.min(usize::MAX as u64) as usize
}

const fn wanted_reserve(rate_burst_bytes: u64, work_bytes: u64) -> u64 {
    match (rate_burst_bytes / WANTED_RATE_RESERVE_SHARE).checked_div(work_bytes) {
        Some(blocks) => blocks * work_bytes,
        None => 0,
    }
}

#[cfg(test)]
#[path = "../tests/work/live_work.rs"]
mod tests;

#[cfg(test)]
#[path = "../tests/work/live_work_flood.rs"]
mod flood_tests;

#[cfg(test)]
#[path = "../tests/work/live_work_credit.rs"]
mod credit_tests;

#[cfg(test)]
#[path = "../tests/work/live_work_park.rs"]
mod park_tests;

#[cfg(test)]
#[path = "../tests/work/live_work_wanted.rs"]
mod wanted_tests;

#[cfg(test)]
#[path = "../tests/work/live_work_retention.rs"]
mod retention_tests;

#[cfg(test)]
#[path = "../tests/work/live_work_places.rs"]
mod places_tests;
