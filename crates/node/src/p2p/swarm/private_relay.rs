//! Fetches and stages private items for cut replay.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::{Duration, Instant};

use libp2p::{PeerId, Swarm};
use tenrai_traidag::tsp2::cut_items::Tsp2ItemId;
use tracing::debug;

use super::{
    behaviour::Behaviour,
    request_tracker::{PendingRequest, ProtocolLane},
    runner::{RunnerState, WorkQueues, protocol_violation, send_relay_request},
    session::PeerSession,
    work::{Work, start_work},
};
use crate::chain::private_stage::PrivateRelayTurn;
use crate::p2p::{
    host::NodeHost,
    invalid_data,
    wire::{MAX_PRIVATE_FETCH_IDS, MAX_PRIVATE_INVENTORY_IDS, PeerMessage, PrivateItem},
};

mod offers;

use offers::Offers;

/// Bounds concurrent fetches and the corresponding verification work.
const MAX_FETCHES: usize = 4;
/// An unanswered fetch releases its slot after this delay. A late answer can still be accepted.
const FETCH_PATIENCE: Duration = Duration::from_secs(3);
/// Includes fetches that released their slot and may still answer.
const MAX_OPEN_FETCHES: usize = 4 * MAX_FETCHES;
/// Back off relay offers after consecutive empty fetches. Items needed by a cut bypass backoff.
const FRUITLESS_FETCHES: u32 = 3;
const FIRST_WAIT: Duration = Duration::from_secs(1);
const LONGEST_WAIT: Duration = Duration::from_secs(30);
/// Retain failure counts briefly after the backoff expires.
const FRUITLESS_MEMORY: Duration = Duration::from_secs(60);
/// Network retry bookkeeping expires independently of a worker's actual lifetime.
const FETCH_DEADLINE: Duration = Duration::from_secs(30);
/// Applies per peer so the relay can retry the item elsewhere.
const ASK_AGAIN_AFTER: Duration = Duration::from_secs(1);
/// Repeat announcements so peers that missed the first one can still fetch the item.
const ANNOUNCE_AGAIN_AFTER: Duration = Duration::from_secs(30);
/// Budget for future cuts. Items outside it are fetched again as needed.
const MAX_AHEAD_BYTES: usize = 40 << 20;
const SWEEP_INTERVAL: Duration = Duration::from_secs(1);
/// Rate-limit scans of the peer table and private pool.
const TURN_INTERVAL: Duration = Duration::from_millis(10);

/// Who supplied these exact bytes, retained when cached items outlive that connection.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct PrivateItemSource {
    pub(super) peer: PeerId,
    pub(super) session_generation: Option<u64>,
}

impl PrivateItemSource {
    pub(super) fn is_current(self, sessions: &HashMap<PeerId, PeerSession>) -> bool {
        self.session_generation.is_some_and(|generation| {
            sessions.get(&self.peer).is_some_and(|session| {
                session.is_authenticated() && session.matches_generation(generation)
            })
        })
    }
}

/// A local, never-reused fetch identity; neither clocks nor item IDs identify a request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct PrivateFetchTicket {
    pub(super) source: PrivateItemSource,
    id: u64,
}

struct PrivateFetch {
    ticket: PrivateFetchTicket,
    started: Instant,
    ids: Vec<Tsp2ItemId>,
    answered: bool,
}

impl PrivateFetch {
    fn keeps_slot(&self, now: Instant) -> bool {
        self.answered || now.saturating_duration_since(self.started) < FETCH_PATIENCE
    }
}

struct Fruitless {
    fetches: u32,
    until: Instant,
}

#[derive(Default)]
pub(super) struct PrivateRelay {
    offers: Offers,
    /// Keep backoff state across reconnects.
    fruitless: HashMap<PeerId, Fruitless>,
    /// Items already announced to each peer.
    announced: HashMap<PeerId, BTreeSet<Tsp2ItemId>>,
    told_since: Option<Instant>,
    asked: BTreeMap<Tsp2ItemId, HashMap<PeerId, Instant>>,
    /// One fetch per peer, retained through verification.
    fetching: HashMap<PeerId, PrivateFetch>,
    next_fetch: u64,
    /// Items staged for future cuts, with their source.
    ahead: BTreeMap<Tsp2ItemId, (PrivateItemSource, Vec<u8>)>,
    checking: BTreeMap<Tsp2ItemId, (PrivateItemSource, Option<PrivateFetchTicket>, Instant)>,
    /// Earliest retry for peers with no offers currently due.
    quiet: HashMap<PeerId, Instant>,
    /// Rotate peers when a required item has no recorded offer.
    next_peer: usize,
    turned: Option<Instant>,
    swept: Option<Instant>,
}

impl PrivateRelay {
    pub(super) fn offer(&mut self, peer: PeerId, ids: Vec<Tsp2ItemId>, now: Instant) {
        self.quiet.remove(&peer);
        self.offers.add(peer, ids, now);
    }

    /// Lower the peer's priority and back off its offers after repeated empty fetches.
    fn brought_nothing(&mut self, peer: PeerId, now: Instant, longest: Duration) {
        let fruitless = self.fruitless.entry(peer).or_insert(Fruitless {
            fetches: 0,
            until: now,
        });
        fruitless.fetches = fruitless.fetches.saturating_add(1);
        fruitless.until = match fruitless.fetches.checked_sub(FRUITLESS_FETCHES) {
            None => now,
            Some(further) => now + longest.min(FIRST_WAIT * 2_u32.pow(further.min(5))),
        };
    }

    fn fruitless_fetches(&self, peer: PeerId) -> u32 {
        self.fruitless
            .get(&peer)
            .map_or(0, |fruitless| fruitless.fetches)
    }

    fn offers_wait(&self, peer: PeerId, now: Instant) -> bool {
        self.fruitless
            .get(&peer)
            .is_some_and(|fruitless| now < fruitless.until)
    }

    /// Withdraw offers the peer omitted from its response.
    fn settle(
        &mut self,
        peer: PeerId,
        sent_nothing: bool,
        missing: &BTreeSet<Tsp2ItemId>,
        now: Instant,
    ) {
        let mut offered = false;
        for id in missing {
            offered |= self.offers.withdraw(peer, *id);
        }
        if !sent_nothing {
            self.fruitless.remove(&peer);
        } else if offered {
            self.brought_nothing(peer, now, LONGEST_WAIT);
        }
    }

    /// A busy peer keeps its offers and is asked again soon.
    pub(super) fn fetch_refused(&mut self, fetch: PrivateFetchTicket, now: Instant) {
        if self.owns_fetch(fetch) {
            self.fetch_ended(fetch);
            self.brought_nothing(fetch.source.peer, now, FIRST_WAIT);
        }
    }

    pub(super) fn fetch_timed_out(
        &mut self,
        fetch: PrivateFetchTicket,
        asked: &[Tsp2ItemId],
        now: Instant,
    ) {
        if self.owns_fetch(fetch) {
            self.fetch_ended(fetch);
            for id in asked {
                self.offers.withdraw(fetch.source.peer, *id);
            }
            self.brought_nothing(fetch.source.peer, now, LONGEST_WAIT);
        }
    }

    /// Let the next turn retry an undelivered announcement.
    pub(super) fn announcement_lost(&mut self, peer: PeerId, ids: &[Tsp2ItemId]) {
        if let Some(told) = self.announced.get_mut(&peer) {
            for id in ids {
                told.remove(id);
            }
        }
    }

    pub(super) fn forget_peer(&mut self, peer: PeerId) {
        self.announced.remove(&peer);
        self.fetching.remove(&peer);
        self.quiet.remove(&peer);
        self.offers.forget_peer(peer);
    }

    fn next_fetch_ticket(&mut self, source: PrivateItemSource) -> Option<PrivateFetchTicket> {
        let id = self.next_fetch.checked_add(1)?;
        self.next_fetch = id;
        Some(PrivateFetchTicket { source, id })
    }

    pub(super) fn owns_fetch(&self, fetch: PrivateFetchTicket) -> bool {
        self.fetching
            .get(&fetch.source.peer)
            .is_some_and(|current| current.ticket == fetch)
    }

    /// Only the exact originating fetch may release this peer's current lease.
    pub(super) fn fetch_ended(&mut self, fetch: PrivateFetchTicket) {
        if self.owns_fetch(fetch) {
            self.fetching.remove(&fetch.source.peer);
        }
    }

    /// Finish verification and retain items for future cuts.
    pub(super) fn checked(
        &mut self,
        source: PrivateItemSource,
        fetch: Option<PrivateFetchTicket>,
        check_started: Instant,
        checked: &[Tsp2ItemId],
        early: Vec<PrivateItem>,
    ) {
        if let Some(fetch) = fetch.filter(|fetch| fetch.source == source) {
            self.fetch_ended(fetch);
        }
        let owns_check: BTreeSet<_> = checked
            .iter()
            .copied()
            .filter(|id| self.checking.get(id) == Some(&(source, fetch, check_started)))
            .collect();
        for id in checked {
            if owns_check.contains(id) {
                self.checking.remove(id);
            }
        }
        self.keep_ahead(
            source,
            early
                .into_iter()
                .filter(|item| owns_check.contains(&item.id))
                .collect(),
        );
    }

    /// Keeps received bytes with their authenticated origin, as far as the limit goes.
    fn keep_ahead(&mut self, source: PrivateItemSource, items: Vec<PrivateItem>) {
        let mut kept: usize = self.ahead.values().map(|(_, bytes)| bytes.len()).sum();
        for item in items {
            if kept + item.bytes.len() <= MAX_AHEAD_BYTES {
                kept += item.bytes.len();
                self.ahead.insert(item.id, (source, item.bytes));
            }
        }
    }

    /// Take staged items for verification and suppress duplicate fetches.
    fn take_due(
        &mut self,
        due: &[Tsp2ItemId],
        now: Instant,
        maximum_peers: usize,
    ) -> Vec<(PrivateItemSource, Vec<PrivateItem>)> {
        let mut by_peer: HashMap<PrivateItemSource, Vec<PrivateItem>> = HashMap::new();
        for id in due {
            let Some((source, _)) = self.ahead.get(id) else {
                continue;
            };
            if by_peer.len() >= maximum_peers && !by_peer.contains_key(source) {
                continue;
            }
            if let Some((source, bytes)) = self.ahead.remove(id) {
                self.checking.insert(*id, (source, None, now));
                by_peer
                    .entry(source)
                    .or_default()
                    .push(PrivateItem { id: *id, bytes });
            }
        }
        by_peer.into_iter().collect()
    }

    /// Drop stale requests and discard items no longer needed.
    fn tidy(&mut self, held: &BTreeSet<Tsp2ItemId>, wanted: &[Tsp2ItemId], now: Instant) {
        for id in held {
            self.offers.drop_item(*id);
        }
        self.ahead.retain(|id, _| wanted.contains(id));
        self.fetching
            .retain(|_, fetch| now.saturating_duration_since(fetch.started) < FETCH_DEADLINE);
        self.checking
            .retain(|_, (_, _, started)| now.saturating_duration_since(*started) < FETCH_DEADLINE);
        if self
            .swept
            .is_some_and(|last| now.saturating_duration_since(last) < SWEEP_INTERVAL)
        {
            return;
        }
        self.swept = Some(now);
        self.offers.expire(now);
        self.asked.retain(|_, peers| {
            peers.retain(|_, asked| now.saturating_duration_since(*asked) < 2 * FETCH_DEADLINE);
            !peers.is_empty()
        });
        self.fruitless.retain(|_, fruitless| {
            now.saturating_duration_since(fruitless.until) < FRUITLESS_MEMORY
        });
    }

    fn is_quiet(&self, peer: PeerId, now: Instant) -> bool {
        self.quiet.get(&peer).is_some_and(|until| now < *until)
    }

    /// Prefer peers with fresh offers and remember when retries are due.
    fn offers_unasked(&mut self, peer: PeerId, now: Instant) -> bool {
        if self.offers_wait(peer, now) || self.is_quiet(peer, now) {
            return false;
        }
        let mut until: Option<Instant> = None;
        let mut all_waiting = true;
        for id in self.offers.of(peer) {
            let Some(asked) = self.asked.get(&id).and_then(|peers| peers.get(&peer)) else {
                return true;
            };
            let due = *asked + ASK_AGAIN_AFTER;
            all_waiting &= now < due;
            until = Some(until.map_or(due, |until| until.min(due)));
        }
        if let Some(until) = until.filter(|_| all_waiting) {
            self.quiet.insert(peer, until);
        }
        false
    }

    /// Plan requests for distinct items, preferring responsive peers with new offers.
    fn plan(
        &mut self,
        peers: &[PeerId],
        turn: usize,
        wanted: &[Tsp2ItemId],
        held: &BTreeSet<Tsp2ItemId>,
        now: Instant,
    ) -> Vec<(PeerId, Vec<Tsp2ItemId>)> {
        let under_way: Vec<&PrivateFetch> = self
            .fetching
            .values()
            .filter(|fetch| fetch.keeps_slot(now))
            .collect();
        let free = MAX_FETCHES
            .saturating_sub(under_way.len())
            .min(MAX_OPEN_FETCHES.saturating_sub(self.fetching.len()));
        if free == 0 {
            return Vec::new();
        }
        let mut taken: BTreeSet<Tsp2ItemId> = under_way
            .iter()
            .flat_map(|fetch| fetch.ids.iter().copied())
            .chain(self.ahead.keys().copied())
            .chain(self.checking.keys().copied())
            .collect();
        self.quiet.retain(|_, until| now < *until);
        let mut order: Vec<((u32, bool), PeerId)> = Vec::with_capacity(peers.len());
        for step in 0..peers.len() {
            let peer = peers[(turn + step) % peers.len()];
            if !self.fetching.contains_key(&peer) {
                let key = (
                    self.fruitless_fetches(peer),
                    !self.offers_unasked(peer, now),
                );
                order.push((key, peer));
            }
        }
        order.sort_by_key(|(key, _)| *key);
        let mut plan = Vec::new();
        for (_, peer) in order {
            if plan.len() >= free {
                break;
            }
            let ids = self.items_for(peer, wanted, held, &taken, now);
            if !ids.is_empty() {
                taken.extend(ids.iter().copied());
                plan.push((peer, ids));
            }
        }
        plan
    }

    /// Prioritize items needed by a cut and fit them into one bounded response.
    fn items_for(
        &self,
        peer: PeerId,
        wanted: &[Tsp2ItemId],
        held: &BTreeSet<Tsp2ItemId>,
        taken: &BTreeSet<Tsp2ItemId>,
        now: Instant,
    ) -> Vec<Tsp2ItemId> {
        let due = |id: &Tsp2ItemId| {
            !held.contains(id)
                && !taken.contains(id)
                && self
                    .asked
                    .get(id)
                    .and_then(|peers| peers.get(&peer))
                    .is_none_or(|asked| now.saturating_duration_since(*asked) >= ASK_AGAIN_AFTER)
        };
        let offered = (!self.offers_wait(peer, now) && !self.is_quiet(peer, now))
            .then(|| self.offers.of(peer));
        let mut statement = false;
        wanted
            .iter()
            .filter(|id| due(id))
            .copied()
            .chain(
                offered
                    .into_iter()
                    .flatten()
                    .filter(|id| due(id) && !wanted.contains(id)),
            )
            .filter(|id| match id {
                Tsp2ItemId::Statement(_) => !std::mem::replace(&mut statement, true),
                Tsp2ItemId::Registration(_) => true,
            })
            .take(MAX_PRIVATE_FETCH_IDS)
            .collect()
    }
}

pub(super) fn dispatch(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    work: &WorkQueues,
) {
    #[cfg(test)]
    {
        node.record_private_offers_for_test(state.private_relay.offers.len());
        if let Some(lies) = node.private_lies_for_test() {
            lies::flood(swarm, state, &lies);
            return;
        }
    }
    let now = Instant::now();
    if state
        .private_relay
        .turned
        .is_some_and(|last| now.saturating_duration_since(last) < TURN_INTERVAL)
    {
        return;
    }
    state.private_relay.turned = Some(now);
    let view = match node.try_private_relay_turn() {
        Ok(PrivateRelayTurn::View(view)) => view,
        Ok(PrivateRelayTurn::Inactive) => {
            state.private_relay.offers.clear();
            state.private_relay.quiet.clear();
            return;
        }
        // The engine, the pool or the store is busy; the next turn asks again.
        Ok(PrivateRelayTurn::PoolBusy) | Err(_) => return,
    };
    let held: BTreeSet<Tsp2ItemId> = view.inventory.iter().copied().collect();
    let peers: Vec<PeerId> = state
        .sessions
        .iter()
        .filter(|(_, session)| session.is_authenticated())
        .map(|(peer, _)| *peer)
        .collect();
    announce(swarm, state, &peers, &held);
    let local = node.try_head().ok().map(|head| head.height());
    if local.is_some_and(|local| state.too_far_behind_for_transactions(node, local)) {
        state.private_relay.offers.clear();
        state.private_relay.quiet.clear();
    }
    let check_started = Instant::now();
    // Only the reactor takes permits. Workers can release them concurrently,
    // so the available count can only increase before these batches start.
    let maximum_peers = work.private_items.available_permits();
    for (source, items) in state
        .private_relay
        .take_due(&view.due, check_started, maximum_peers)
    {
        let checked: Vec<_> = items.iter().map(|item| item.id).collect();
        if let Err(items) = try_start_admission(node, work, source, items, None, check_started) {
            state
                .private_relay
                .checked(source, None, check_started, &checked, items);
        }
    }
    fetch(swarm, state, &peers, &view.wanted, &held);
}

fn announce(
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    peers: &[PeerId],
    held: &BTreeSet<Tsp2ItemId>,
) {
    let now = Instant::now();
    let relay = &mut state.private_relay;
    match relay.told_since {
        None => relay.told_since = Some(now),
        Some(since) if now.saturating_duration_since(since) >= ANNOUNCE_AGAIN_AFTER => {
            relay.announced.clear();
            relay.told_since = Some(now);
        }
        Some(_) => {}
    }
    for peer in peers {
        let told = state.private_relay.announced.entry(*peer).or_default();
        // Allow a returning pool item to be announced again.
        told.retain(|id| held.contains(id));
        let new: Vec<Tsp2ItemId> = held
            .iter()
            .filter(|id| !told.contains(id))
            .take(MAX_PRIVATE_INVENTORY_IDS)
            .copied()
            .collect();
        if new.is_empty() {
            continue;
        }
        let Some(pending) = PendingRequest::private_inventory(*peer, &new) else {
            continue;
        };
        if !state
            .requests
            .can_insert_request(ProtocolLane::Relay, &pending)
        {
            continue;
        }
        let message = PeerMessage::PrivateInventory(new.clone());
        if send_relay_request(swarm, state, *peer, message, pending).is_ok() {
            state
                .private_relay
                .announced
                .entry(*peer)
                .or_default()
                .extend(new);
        }
    }
}

fn fetch(
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    peers: &[PeerId],
    wanted: &[Tsp2ItemId],
    held: &BTreeSet<Tsp2ItemId>,
) {
    let now = Instant::now();
    let relay = &mut state.private_relay;
    relay.tidy(held, wanted, now);
    if peers.is_empty() {
        return;
    }
    relay.next_peer = relay.next_peer.wrapping_add(1);
    for (peer, ids) in relay.plan(peers, relay.next_peer, wanted, held, now) {
        let Some(session_generation) = state
            .sessions
            .get(&peer)
            .filter(|session| session.is_authenticated())
            .map(PeerSession::generation)
        else {
            continue;
        };
        let source = PrivateItemSource {
            peer,
            session_generation: Some(session_generation),
        };
        let Some(ticket) = state.private_relay.next_fetch_ticket(source) else {
            break;
        };
        let Some(pending) = PendingRequest::private_fetch(ticket, &ids) else {
            continue;
        };
        if !state
            .requests
            .can_insert_request(ProtocolLane::Relay, &pending)
        {
            continue;
        }
        // Items asked for before were not answered then: their peer refused or lacked them.
        let again = ids
            .iter()
            .filter(|id| state.private_relay.asked.contains_key(id))
            .count();
        let for_cut = ids.iter().filter(|id| wanted.contains(id)).count();
        let message = PeerMessage::GetPrivateItems { ids: ids.clone() };
        if send_relay_request(swarm, state, peer, message, pending).is_ok() {
            debug!(peer = %peer, ids = ids.len(), again, for_cut, "public swarm asks for private items");
            let relay = &mut state.private_relay;
            for id in &ids {
                relay.asked.entry(*id).or_default().insert(peer, now);
            }
            relay.fetching.insert(
                peer,
                PrivateFetch {
                    ticket,
                    started: now,
                    ids,
                    answered: false,
                },
            );
        }
    }
}

/// Checks an answer against what was asked and verifies its items on a worker.
pub(super) fn answered(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    work: &WorkQueues,
    fetch: PrivateFetchTicket,
    asked: Vec<Tsp2ItemId>,
    items: Vec<PrivateItem>,
) {
    let source = fetch.source;
    let peer = source.peer;
    if !state.private_relay.owns_fetch(fetch) || !source.is_current(&state.sessions) {
        // A retired request cannot borrow a newer fetch or a replacement connection.
        return;
    }
    let asked_for = asked.len();
    let waited = state
        .private_relay
        .fetching
        .get(&peer)
        .map_or(0, |fetch| fetch.started.elapsed().as_millis());
    debug!(peer = %peer, asked = asked_for, items = items.len(), millis = waited, "public swarm received private items");
    let mut open: BTreeSet<Tsp2ItemId> = asked.iter().copied().collect();
    if items.iter().any(|item| !open.remove(&item.id)) {
        state.private_relay.fetch_ended(fetch);
        protocol_violation(
            swarm,
            state,
            peer,
            invalid_data("peer sent a private item nobody asked for"),
        );
        return;
    }
    let check_started = Instant::now();
    state
        .private_relay
        .settle(peer, items.is_empty(), &open, check_started);
    if items.is_empty() {
        state.private_relay.fetch_ended(fetch);
        return;
    }
    let checked: Vec<_> = items.iter().map(|item| item.id).collect();
    if try_start_admission(node, work, source, items, Some(fetch), check_started).is_err() {
        state.private_relay.fetch_ended(fetch);
        return;
    }
    let relay = &mut state.private_relay;
    if let Some(current) = relay.fetching.get_mut(&peer) {
        current.answered = true;
    }
    for id in checked {
        relay.offers.drop_item(id);
        relay
            .checking
            .insert(id, (source, Some(fetch), check_started));
    }
}

/// A network request can expire or disconnect while its blocking worker still waits for a lock
/// or checks a proof. Only the real worker's end frees this global admission budget.
fn try_start_admission(
    node: &NodeHost,
    work: &WorkQueues,
    source: PrivateItemSource,
    items: Vec<PrivateItem>,
    fetch: Option<PrivateFetchTicket>,
    check_started: Instant,
) -> Result<(), Vec<PrivateItem>> {
    let Ok(permit) = std::sync::Arc::clone(&work.private_items).try_acquire_owned() else {
        return Err(items);
    };
    start_work(
        node.clone(),
        Work::AdmitPrivateItems {
            source,
            items,
            fetch,
            check_started,
        },
        permit,
        work.completions.clone(),
    );
    Ok(())
}

/// What one peer may offer.
#[cfg(test)]
pub(crate) const PRIVATE_OFFERS_FOR_TEST: usize = offers::MAX_OFFERS_PER_PEER;

#[cfg(test)]
#[path = "tests/relay/private_relay_lies.rs"]
mod lies;

#[cfg(test)]
#[path = "tests/relay/private_relay.rs"]
mod tests;
