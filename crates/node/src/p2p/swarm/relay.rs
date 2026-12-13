use super::inventory::{InventoryId, InventoryState, ObjectInventory};
use super::request_tracker::RelaySlot;
use libp2p::PeerId;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    time::{Duration, Instant},
};
use tenrai_primitives::Hash384;

use super::super::wire::{MAX_LIVE_WORK_IDS, MAX_TRANSACTION_FETCH_IDS};

mod fetch;
use fetch::*;
mod order;
mod reminders;

const MAX_QUEUED_WORK: usize = 1_024;
const MAX_QUEUED_TRANSACTIONS: usize = 8_192;
const MAX_TRANSACTION_BATCH_SCAN: usize = 64;

const MAX_WORK_FETCH_IDS: usize = MAX_LIVE_WORK_IDS;
const MAX_WORK_BATCH_SCAN: usize = 128;
/// Queued blocks one dispatch looks at. The queue turns, so later dispatches reach the rest; a
/// node that takes no live block now (far behind, or a full live queue) would otherwise walk the
/// whole queue on every runner event and leave its sync waiting.
const MAX_WORK_FETCH_SCAN: usize = 64;
const MAX_LOCAL_WORK_ANNOUNCEMENTS: usize = 1_024;
const MAX_LOCAL_TRANSACTION_ANNOUNCEMENTS: usize = 8_192;
/// Ignore late admission notices for recently evicted transactions.
const DISPLACED_GRACE: Duration = Duration::from_secs(30);
const MAX_DISPLACED_TRANSACTIONS: usize = 16_384;
/// Pending blocks a peer that connected hears of, at most.
const MAX_GREETING_WORK: usize = 4_096;
/// How often peers hear again of the blocks this node still holds unregistered.
const WORK_REMINDER_EVERY: Duration = Duration::from_secs(5);
const MAX_IN_FLIGHT_DIRECT_CUTS: usize = 1;
/// One cut names at most this many blocks a validator may lack.
const MAX_WANTED_WORK: usize = 512;
/// A block a waiting proposal names is asked of a second provider once its request waited this
/// long and its provider answered nothing in that time; the validator asks again every second
/// while it lacks the block. A provider that keeps answering is only busy: a hundred blocks take
/// it seconds over one link, and asking another for them would carry each one twice.
const WANTED_WORK_HEDGE: Duration = Duration::from_millis(500);
/// A request that waited this long goes to another provider even when its own keeps answering.
const WANTED_WORK_STUCK: Duration = Duration::from_secs(3);
/// A wanted block nobody asks for again is no longer wanted.
const WANTED_WORK_LIFETIME: Duration = Duration::from_secs(10);
/// Live blocks one node keeps aside while it is too far behind to take them.
const MAX_SET_ASIDE_WORK: usize = 4 * MAX_QUEUED_WORK;
/// A block set aside longer than this is left to the sync: unregistered work leaves the pools
/// after a few cuts, and registered work comes with its cut.
const SET_ASIDE_WORK_LIFETIME: Duration = Duration::from_secs(60);

/// An authenticated peer offering an object.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum RelayFetch {
    Work { peer: PeerId, ids: Vec<Hash384> },
    Transactions { peer: PeerId, ids: Vec<Hash384> },
}

impl RelayFetch {
    pub(super) fn peer(&self) -> PeerId {
        match self {
            Self::Work { peer, .. } | Self::Transactions { peer, .. } => *peer,
        }
    }
}

/// Whether a provider may receive relay work in this dispatch pass.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum FetchReadiness {
    Ready,
    Deferred,
    Unavailable,
}

/// Admission result for a directly relayed certified cut.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DirectCutAdmission {
    Start,
    KnownOrInFlight,
    Busy,
}

#[derive(Clone, Copy)]
enum FetchClass {
    Work,
    Transactions,
}

impl FetchClass {
    const fn other(self) -> Self {
        match self {
            Self::Work => Self::Transactions,
            Self::Transactions => Self::Work,
        }
    }
}

/// Live-relay state, kept separate from header sync.
pub(super) struct RelayState {
    ranking: std::collections::hash_map::RandomState,
    inventory: ObjectInventory,
    direct_cuts: HashSet<Hash384>,
    queued: HashSet<InventoryId>,
    work_queue: VecDeque<Hash384>,
    /// Blocks a waiting proposal names, fetched before any other, and when they were asked for.
    wanted_work: VecDeque<(Hash384, Instant)>,
    /// The blocks of `wanted_work`, so that admission can tell one from the others at once.
    wanted_ids: HashSet<Hash384>,
    /// Announced live blocks this node was too far behind to take, who offered each and since
    /// when, oldest first; they go back into the fetch queue once it is near the head again, so a
    /// catch-up never forgets a block its finality may need there. The provider is kept here
    /// because the provider records turn over within seconds under a full transaction load.
    set_aside_work: VecDeque<(Hash384, PeerId, Instant)>,
    set_aside_ids: HashSet<Hash384>,
    transactions: VecDeque<Hash384>,
    next_fetch_class: FetchClass,
    local_work_announcements: VecDeque<Hash384>,
    local_work_set: HashSet<Hash384>,
    local_transaction_announcements: VecDeque<Hash384>,
    local_transaction_set: HashSet<Hash384>,
    /// Peers that connected and still have to hear of the pending work, and what is left to tell.
    to_greet: HashSet<PeerId>,
    greetings: HashMap<PeerId, VecDeque<Hash384>>,
    /// When peers last heard again of what stays unregistered, and how many times they did.
    last_reminder: Instant,
    reminder_round: usize,
    /// When each peer last answered a relay request.
    last_answer: HashMap<PeerId, Instant>,
    /// Whether the work pool can hold a block nobody asked for; while it cannot, only wanted
    /// blocks are fetched, as a fetched body the pool turns away is thrown away and fetched again.
    pool_room: bool,
    /// Local transactions a full announcement queue pushed out unannounced, and announced
    /// ones a full fetch queue pushed out unfetched.
    local_transactions_evicted: u64,
    transaction_fetches_evicted: u64,
    scan: TransactionScan,
    /// When peers last heard again of the transactions that stay pooled here.
    last_transaction_reminder: Instant,
    transaction_reminder_round: usize,
    /// Relayed transactions are not fetched before this, after the local pool turned one away.
    transaction_room_at: Option<Instant>,
    /// Transactions the local pool displaced lately, and when.
    displaced_transactions: HashMap<Hash384, Instant>,
}

/// The transaction relay backlog, for the logs.
pub(super) struct TransactionBacklog {
    pub(super) to_announce: usize,
    pub(super) announce_evicted: u64,
    pub(super) to_fetch: usize,
    pub(super) fetch_evicted: u64,
    pub(super) scan: TransactionScan,
}

/// What looking for the next transaction fetch found at the head of the queue, for the logs:
/// a fetch, or why a queued transaction could not be asked for yet.
#[derive(Clone, Copy, Default)]
pub(super) struct TransactionScan {
    pub(super) scans: u64,
    pub(super) found: u64,
    pub(super) no_provider: u64,
    pub(super) deferred: u64,
    pub(super) unavailable: u64,
}

impl RelayState {
    pub(super) fn new() -> Self {
        Self {
            ranking: Default::default(),
            inventory: ObjectInventory::default(),
            direct_cuts: HashSet::new(),
            queued: HashSet::new(),
            work_queue: VecDeque::new(),
            wanted_work: VecDeque::new(),
            wanted_ids: HashSet::new(),
            set_aside_work: VecDeque::new(),
            set_aside_ids: HashSet::new(),
            transactions: VecDeque::new(),
            next_fetch_class: FetchClass::Work,
            local_work_announcements: VecDeque::new(),
            local_work_set: HashSet::new(),
            local_transaction_announcements: VecDeque::new(),
            local_transaction_set: HashSet::new(),
            to_greet: HashSet::new(),
            greetings: HashMap::new(),
            last_reminder: Instant::now(),
            reminder_round: 0,
            last_answer: HashMap::new(),
            pool_room: true,
            local_transactions_evicted: 0,
            transaction_fetches_evicted: 0,
            scan: TransactionScan::default(),
            last_transaction_reminder: Instant::now(),
            transaction_reminder_round: 0,
            transaction_room_at: None,
            displaced_transactions: HashMap::new(),
        }
    }

    pub(super) fn transaction_backlog(&self) -> TransactionBacklog {
        TransactionBacklog {
            to_announce: self.local_transaction_announcements.len(),
            announce_evicted: self.local_transactions_evicted,
            to_fetch: self.transactions.len(),
            fetch_evicted: self.transaction_fetches_evicted,
            scan: self.scan,
        }
    }

    pub(super) fn note_answer(&mut self, peer: PeerId, now: Instant) {
        self.last_answer.insert(peer, now);
    }

    pub(super) fn set_pool_room(&mut self, room: bool) {
        self.pool_room = room;
    }

    /// Adds an authenticated inventory source without reserving a fetch slot.
    pub(super) fn observe_remote(&mut self, peer: PeerId, id: InventoryId, now: Instant) {
        self.inventory.mark_peer_has(peer, id, now);
        if self.inventory.state(id, now) == InventoryState::Unknown {
            self.enqueue(id);
        }
    }

    /// Work the local validator needs although nobody announced it here, or the announcement
    /// was lost: every given peer counts as a possible source, and `holders`, members that signed
    /// for holding it, as sources that hold it.
    pub(super) fn want_work(
        &mut self,
        peers: &[PeerId],
        holders: &[PeerId],
        id: Hash384,
        now: Instant,
    ) {
        let object = InventoryId::Work(id);
        self.inventory.mark_missing(object, now);
        let last_answer = &self.last_answer;
        self.inventory
            .release_slow_request(object, now, |provider, waited| {
                waited >= WANTED_WORK_STUCK
                    || (waited >= WANTED_WORK_HEDGE
                        && last_answer.get(&provider).is_none_or(|answered| {
                            now.saturating_duration_since(*answered) >= WANTED_WORK_HEDGE
                        }))
            });
        for peer in peers {
            self.inventory.mark_possible_provider(*peer, object, now);
        }
        for holder in holders {
            self.inventory.mark_peer_has(*holder, object, now);
        }
        if self.inventory.state(object, now) == InventoryState::Unknown {
            self.enqueue(object);
        }
        if self.wanted_ids.insert(id) {
            if self.wanted_work.len() == MAX_WANTED_WORK
                && let Some((oldest, _)) = self.wanted_work.pop_front()
            {
                self.wanted_ids.remove(&oldest);
            }
        } else {
            self.wanted_work.retain(|(wanted, _)| *wanted != id);
        }
        self.wanted_work.push_back((id, now));
    }

    /// Whether a waiting proposal of the local finality names this block.
    pub(super) fn wants(&self, id: &Hash384) -> bool {
        self.wanted_ids.contains(id)
    }

    /// Takes the blocks of a fetch this node is too far behind to use out of the queue without
    /// marking them known, and keeps them with the peer that offered them for
    /// `restore_set_aside_work`. A full list gives up its oldest block, which the sync brings
    /// with its cut.
    pub(super) fn set_aside_work(&mut self, peer: PeerId, ids: &[Hash384], now: Instant) {
        for id in ids {
            self.remove_queued(InventoryId::Work(*id));
            if !self.set_aside_ids.insert(*id) {
                continue;
            }
            if self.set_aside_work.len() == MAX_SET_ASIDE_WORK
                && let Some((oldest, _, _)) = self.set_aside_work.pop_front()
            {
                self.set_aside_ids.remove(&oldest);
            }
            self.set_aside_work.push_back((*id, peer, now));
        }
    }

    pub(super) fn holds_set_aside_work(&self) -> bool {
        !self.set_aside_work.is_empty()
    }

    /// Takes these transactions out of the fetch queue unasked while this node catches up,
    /// without marking them known.
    pub(super) fn skip_transactions(&mut self, ids: &[Hash384]) {
        self.drop_queued_transactions(ids);
    }

    /// Near the head again: every block set aside that is still unknown here and not too old
    /// goes back into the fetch queue with the peer that offered it; the rest came meanwhile,
    /// through the sync or a later announcement, or expired. Returns how many went back.
    pub(super) fn restore_set_aside_work(&mut self, now: Instant) -> usize {
        let mut restored = 0;
        while let Some((id, peer, since)) = self.set_aside_work.pop_front() {
            self.set_aside_ids.remove(&id);
            let object = InventoryId::Work(id);
            if now.saturating_duration_since(since) >= SET_ASIDE_WORK_LIFETIME
                || self.inventory.state(object, now) != InventoryState::Unknown
            {
                continue;
            }
            self.observe_remote(peer, object, now);
            restored += 1;
        }
        restored
    }

    /// Clear relay state for a transaction evicted from the local pool.
    pub(super) fn transaction_displaced(&mut self, id: Hash384, now: Instant) {
        self.inventory
            .mark_missing(InventoryId::Transaction(id), now);
        if self.displaced_transactions.len() >= MAX_DISPLACED_TRANSACTIONS {
            self.displaced_transactions
                .retain(|_, at| now.saturating_duration_since(*at) < DISPLACED_GRACE);
        }
        if self.displaced_transactions.len() < MAX_DISPLACED_TRANSACTIONS {
            self.displaced_transactions.insert(id, now);
        }
    }

    /// Announce admitted transactions unless a recent eviction supersedes the notice.
    pub(super) fn transaction_pooled(&mut self, id: Hash384, now: Instant) {
        let displaced = self
            .displaced_transactions
            .get(&id)
            .is_some_and(|at| now.saturating_duration_since(*at) < DISPLACED_GRACE);
        if displaced {
            return;
        }
        self.mark_known(InventoryId::Transaction(id), now);
        self.queue_local_transaction(id);
    }

    /// Records a locally accepted object and stops any outstanding retry work.
    pub(super) fn mark_known(&mut self, id: InventoryId, now: Instant) {
        self.inventory.mark_known(id, now);
        if let InventoryId::Cut(cut_id) = id {
            self.direct_cuts.remove(&cut_id);
        }
        self.remove_queued(id);
    }

    /// Reserves the sole direct-cut worker before any peer-local state changes.
    pub(super) fn begin_direct_cut(&mut self, cut_id: Hash384, now: Instant) -> DirectCutAdmission {
        if self.inventory.state(InventoryId::Cut(cut_id), now) == InventoryState::Known
            || self.direct_cuts.contains(&cut_id)
        {
            return DirectCutAdmission::KnownOrInFlight;
        }
        if self.direct_cuts.len() >= MAX_IN_FLIGHT_DIRECT_CUTS {
            return DirectCutAdmission::Busy;
        }
        let inserted = self.direct_cuts.insert(cut_id);
        debug_assert!(
            inserted,
            "direct cut admission must not duplicate an identifier"
        );
        DirectCutAdmission::Start
    }

    pub(super) fn cancel_direct_cut(&mut self, cut_id: Hash384) {
        self.direct_cuts.remove(&cut_id);
    }

    pub(super) fn finish_direct_cut(&mut self, cut_id: Hash384) {
        self.cancel_direct_cut(cut_id);
    }

    /// Marks the source as already supplied so relay never immediately echoes it back.
    pub(super) fn mark_peer_has(&mut self, peer: PeerId, id: InventoryId, now: Instant) {
        self.inventory.mark_peer_has(peer, id, now);
    }

    /// An exact bounded inventory hint may select a sync source even before it executes the cut.
    pub(super) fn work_announced_by(&mut self, peer: PeerId, id: Hash384, now: Instant) -> bool {
        self.inventory.work_announced_by(id, peer, now)
    }

    /// A failed request is retried from another announced provider when one is available.
    pub(super) fn fetch_failed(&mut self, fetch: &RelayFetch, now: Instant) {
        match fetch {
            RelayFetch::Work { peer, ids } => {
                for id in ids {
                    let object = InventoryId::Work(*id);
                    self.inventory.provider_failed(object, *peer, now);
                    self.enqueue(object);
                }
            }
            RelayFetch::Transactions { peer, ids } => {
                for id in ids {
                    let object = InventoryId::Transaction(*id);
                    self.inventory.provider_failed(object, *peer, now);
                    self.enqueue(object);
                }
            }
        }
    }

    /// Requeues work when this node is locally saturated.
    pub(super) fn fetch_deferred(&mut self, fetch: &RelayFetch, now: Instant) {
        match fetch {
            RelayFetch::Work { peer, ids } => {
                for id in ids {
                    let object = InventoryId::Work(*id);
                    self.inventory.defer_request_from(object, *peer, now);
                    self.enqueue(object);
                }
            }
            RelayFetch::Transactions { peer, ids } => {
                for id in ids {
                    let object = InventoryId::Transaction(*id);
                    self.inventory.defer_request_from(object, *peer, now);
                    self.enqueue(object);
                }
            }
        }
    }

    pub(super) fn note_round_trip(&mut self, peer: PeerId, round_trip: Duration) {
        self.inventory.note_round_trip(peer, round_trip);
    }

    /// A disconnected source releases only its active fetches for a later retry.
    pub(super) fn forget_peer(&mut self, peer: PeerId) {
        self.last_answer.remove(&peer);
        self.to_greet.remove(&peer);
        self.greetings.remove(&peer);
        let now = Instant::now();
        for object in self.inventory.forget_peer(peer) {
            // An alternate source may still be on backoff.
            if self.inventory.has_provider(object, now) {
                self.enqueue(object);
            }
        }
    }

    /// Returns whether the given peer still needs an inventory announcement.
    pub(super) fn should_announce(&mut self, peer: PeerId, id: InventoryId, now: Instant) -> bool {
        self.inventory.should_announce(peer, id, now)
    }

    pub(super) fn cancel_announcement(&mut self, peer: PeerId, id: InventoryId, now: Instant) {
        self.inventory.cancel_announcement(peer, id, now);
    }

    /// A peer that connected hears of the pending work once the pool can be read.
    pub(super) fn greet_later(&mut self, peer: PeerId) {
        self.to_greet.insert(peer);
    }

    pub(super) fn peers_to_greet(&self) -> Vec<PeerId> {
        self.to_greet.iter().copied().collect()
    }

    pub(super) fn greet(&mut self, peer: PeerId, work: Vec<Hash384>) {
        self.to_greet.remove(&peer);
        if !work.is_empty() {
            self.greetings
                .insert(peer, work.into_iter().take(MAX_GREETING_WORK).collect());
        }
    }

    pub(super) fn greeted_peers(&self) -> Vec<PeerId> {
        self.greetings.keys().copied().collect()
    }

    pub(super) fn take_greeting(&mut self, peer: PeerId, maximum: usize) -> Vec<Hash384> {
        let Some(left) = self.greetings.get_mut(&peer) else {
            return Vec::new();
        };
        let taken = left.drain(..maximum.min(left.len())).collect();
        if left.is_empty() {
            self.greetings.remove(&peer);
        }
        taken
    }

    /// Puts back what could not go out, to be sent first next time.
    pub(super) fn return_greeting(&mut self, peer: PeerId, work: Vec<Hash384>) {
        let left = self.greetings.entry(peer).or_default();
        for id in work.into_iter().rev() {
            left.push_front(id);
        }
    }

    /// The round of a reminder that is due now.
    pub(super) fn reminder_due(&mut self, now: Instant) -> Option<usize> {
        if now.saturating_duration_since(self.last_reminder) < WORK_REMINDER_EVERY {
            return None;
        }
        self.last_reminder = now;
        self.reminder_round = self.reminder_round.wrapping_add(1);
        Some(self.reminder_round)
    }

    /// `peer` hears of `work` once more, unless the last reminder or greeting is still on its way.
    /// A peer can lose a block it heard of once: a full fetch queue gives up its oldest entry, and
    /// the record of who offered a block expires. Nobody would offer it again, and with too few
    /// holders no proposer could ever name it.
    pub(super) fn remind(&mut self, peer: PeerId, work: &[Hash384], now: Instant) {
        if self.greetings.contains_key(&peer) {
            return;
        }
        for id in work {
            self.inventory
                .cancel_announcement(peer, InventoryId::Work(*id), now);
        }
        self.greetings.insert(peer, work.iter().copied().collect());
    }

    /// Batches locally mined work before it enters the relay lane.
    pub(super) fn queue_local_work(&mut self, id: Hash384) {
        queue_local(
            &mut self.local_work_announcements,
            &mut self.local_work_set,
            id,
            MAX_LOCAL_WORK_ANNOUNCEMENTS,
        );
    }

    pub(super) fn local_work_len(&self) -> usize {
        self.local_work_announcements.len()
    }

    pub(super) fn take_local_work(&mut self, maximum: usize) -> Vec<Hash384> {
        take_local(
            &mut self.local_work_announcements,
            &mut self.local_work_set,
            maximum,
        )
    }

    /// Batches locally accepted transactions before they enter the relay lane.
    pub(super) fn queue_local_transaction(&mut self, id: Hash384) {
        if queue_local(
            &mut self.local_transaction_announcements,
            &mut self.local_transaction_set,
            id,
            MAX_LOCAL_TRANSACTION_ANNOUNCEMENTS,
        ) {
            self.local_transactions_evicted += 1;
        }
    }

    pub(super) fn local_transaction_len(&self) -> usize {
        self.local_transaction_announcements.len()
    }

    pub(super) fn take_local_transactions(&mut self, maximum: usize) -> Vec<Hash384> {
        take_local(
            &mut self.local_transaction_announcements,
            &mut self.local_transaction_set,
            maximum,
        )
    }
}

#[cfg(test)]
#[path = "tests/relay/relay.rs"]
mod tests;
