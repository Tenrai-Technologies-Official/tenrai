use libp2p::PeerId;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    hash::Hash,
    time::{Duration, Instant},
};
use tenrai_primitives::Hash384;

use super::behaviour::RELAY_REQUEST_TIMEOUT;

mod entries;
use entries::*;

const DEFAULT_OBJECT_CAPACITY: usize = 32_768;
const DEFAULT_ANNOUNCEMENT_CAPACITY: usize = 131_072;
const MAX_OBJECT_CAPACITY: usize = 262_144;
const MAX_ANNOUNCEMENT_CAPACITY: usize = 524_288;
const MAX_PROVIDER_CAPACITY: usize = 262_144;
const MAX_PROVIDERS_PER_OBJECT: usize = 8;
const MAX_CACHE_ENTRIES_PER_PEER: usize = 4_096;
const DEFAULT_REQUEST_TTL: Duration = Duration::from_secs(15);
const DEFAULT_KNOWN_TTL: Duration = Duration::from_secs(30 * 60);
// Keep an inventory reservation alive until the relay lane has conclusively timed out.
const BLOCK_REQUEST_TTL: Duration = Duration::from_secs(RELAY_REQUEST_TIMEOUT.as_secs() + 1);
const BLOCK_PROVIDER_RETRY: Duration = Duration::from_secs(2);
const TRANSACTION_PROVIDER_RETRY: Duration = Duration::from_secs(5);
const LOCAL_RELAY_RETRY: Duration = Duration::from_millis(100);
const BLOCK_PROVIDER_TTL: Duration = Duration::from_secs(90);
const TRANSACTION_PROVIDER_TTL: Duration = Duration::from_secs(5 * 60);

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(super) enum InventoryId {
    Cut(Hash384),
    Work(Hash384),
    Transaction(Hash384),
}

impl InventoryId {
    pub(super) const fn hash(self) -> Hash384 {
        match self {
            Self::Cut(id) | Self::Work(id) | Self::Transaction(id) => id,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum InventoryState {
    Unknown,
    Requested,
    Known,
}

/// Bounded relay, provider and fetch state for public swarm objects.
pub(super) struct ObjectInventory {
    cuts: InventoryLane,
    work: InventoryLane,
    transactions: InventoryLane,
    request_ttl: Duration,
    known_ttl: Duration,
    round_trips: HashMap<PeerId, Duration>,
}

impl Default for ObjectInventory {
    fn default() -> Self {
        Self::new(
            DEFAULT_OBJECT_CAPACITY,
            DEFAULT_ANNOUNCEMENT_CAPACITY,
            DEFAULT_REQUEST_TTL,
            DEFAULT_KNOWN_TTL,
        )
    }
}

impl ObjectInventory {
    pub(super) fn new(
        object_capacity: usize,
        announcement_capacity: usize,
        request_ttl: Duration,
        known_ttl: Duration,
    ) -> Self {
        let object_capacity = object_capacity.min(MAX_OBJECT_CAPACITY);
        let (block_objects, transaction_objects) = split_capacity(object_capacity);
        let (block_announcements, transaction_announcements) =
            split_capacity(announcement_capacity.min(MAX_ANNOUNCEMENT_CAPACITY));
        let (block_providers, transaction_providers) =
            split_capacity(object_capacity.saturating_mul(4).min(MAX_PROVIDER_CAPACITY));
        Self {
            cuts: InventoryLane::new(block_objects, block_announcements, block_providers),
            work: InventoryLane::new(block_objects, block_announcements, block_providers),
            transactions: InventoryLane::new(
                transaction_objects,
                transaction_announcements,
                transaction_providers,
            ),
            request_ttl: nonzero_duration(request_ttl),
            known_ttl: nonzero_duration(known_ttl),
            round_trips: HashMap::new(),
        }
    }

    pub(super) fn state(&mut self, id: InventoryId, now: Instant) -> InventoryState {
        let (lane, hash) = self.lane_mut(id);
        lane.state(hash, now)
    }

    /// Reserves a single generic fetch for an announced object.
    #[cfg(test)]
    pub(super) fn begin_request(&mut self, id: InventoryId, now: Instant) -> bool {
        let request_ttl = self.request_ttl;
        let (lane, hash) = self.lane_mut(id);
        lane.begin_request(hash, request_ttl, now)
    }

    pub(super) fn mark_known(&mut self, id: InventoryId, now: Instant) {
        let known_ttl = self.known_ttl;
        let (lane, hash) = self.lane_mut(id);
        lane.mark_known(hash, known_ttl, now);
    }

    /// The node gave an object up again, as when a full pool pushed work out, and needs it.
    pub(super) fn mark_missing(&mut self, id: InventoryId, now: Instant) {
        let (lane, hash) = self.lane_mut(id);
        if lane.objects.get(hash, now) == Some(InventoryState::Known) {
            lane.objects.remove(hash);
        }
    }

    /// Lets another provider be asked for an object whose request `stalled` judges stuck, from
    /// its provider and how long it has waited. The slow peer is not blamed; its answer still
    /// counts if it comes first.
    pub(super) fn release_slow_request(
        &mut self,
        id: InventoryId,
        now: Instant,
        stalled: impl FnOnce(PeerId, Duration) -> bool,
    ) -> bool {
        let request_ttl = self.provider_request_ttl(id);
        let (lane, hash) = self.lane_mut(id);
        let Some((peer, expires_at)) = lane.reservations.get_with_expiry(hash, now) else {
            return false;
        };
        let since = expires_at.checked_sub(request_ttl).unwrap_or(now);
        if !stalled(peer, now.saturating_duration_since(since)) {
            return false;
        }
        lane.provider_failed(hash, peer, BLOCK_PROVIDER_RETRY, now);
        true
    }

    /// Keeps a failed generic request quiet before another fetch is attempted.
    #[cfg(test)]
    pub(super) fn request_failed(&mut self, id: InventoryId, now: Instant) {
        let request_ttl = self.request_ttl;
        let (lane, hash) = self.lane_mut(id);
        lane.request_failed(hash, request_ttl, now);
    }

    /// Records an authenticated peer that announced an object.
    #[cfg(test)]
    pub(super) fn observe_provider(&mut self, peer: PeerId, id: InventoryId, now: Instant) {
        let provider_ttl = self.provider_ttl(id);
        let (lane, hash) = self.lane_mut(id);
        lane.observe_provider(hash, peer, provider_ttl, now);
    }

    /// Selects an available provider without reserving a request slot.
    pub(super) fn next_provider(&mut self, id: InventoryId, now: Instant) -> Option<PeerId> {
        self.providers(id, now).into_iter().next()
    }

    /// Whether any peer is still on record as a source, available now or once its back-off ends.
    pub(super) fn has_provider(&mut self, id: InventoryId, now: Instant) -> bool {
        let (lane, hash) = self.lane_mut(id);
        lane.providers.has_any(hash, now)
    }

    /// Every available provider, the one to ask first at the front.
    pub(super) fn providers(&mut self, id: InventoryId, now: Instant) -> Vec<PeerId> {
        let (lane, hash) = match id {
            InventoryId::Cut(hash) => (&mut self.cuts, hash),
            InventoryId::Work(hash) => (&mut self.work, hash),
            InventoryId::Transaction(hash) => (&mut self.transactions, hash),
        };
        lane.providers(hash, now, &self.round_trips)
    }

    /// Only the current owner can hand off an outstanding request.
    pub(super) fn alternatives(
        &mut self,
        id: InventoryId,
        owner: PeerId,
        sent: Instant,
        now: Instant,
    ) -> Vec<PeerId> {
        let ttl = self.provider_request_ttl(id);
        let (lane, hash) = match id {
            InventoryId::Cut(_) => return Vec::new(),
            InventoryId::Work(hash) => (&mut self.work, hash),
            InventoryId::Transaction(hash) => (&mut self.transactions, hash),
        };
        let Some((peer, until)) = lane.reservations.get_with_expiry(hash, now) else {
            return Vec::new();
        };
        if peer != owner
            || until.checked_sub(ttl).is_some_and(|start| start > sent)
            || lane.objects.get(hash, now) != Some(InventoryState::Requested)
        {
            return Vec::new();
        }
        lane.providers
            .ordered(hash, now, &self.round_trips)
            .into_iter()
            .filter(|p| *p != peer && lane.providers.announced_by(hash, *p, now))
            .collect()
    }

    /// Selection hint only; it does not authenticate the object or a finalized height.
    pub(super) fn work_announced_by(&mut self, id: Hash384, peer: PeerId, now: Instant) -> bool {
        self.work.providers.announced_by(id, peer, now)
    }

    pub(super) fn transaction_announced_by(
        &mut self,
        id: Hash384,
        peer: PeerId,
        now: Instant,
    ) -> bool {
        self.transactions.providers.announced_by(id, peer, now)
    }

    /// How fast this node reaches `peer`, so that the closest of several providers is asked.
    pub(super) fn note_round_trip(&mut self, peer: PeerId, round_trip: Duration) {
        self.round_trips.insert(peer, round_trip);
    }

    /// Reserves a fetch after the caller has a concrete outbound request slot.
    pub(super) fn reserve_request_from(
        &mut self,
        id: InventoryId,
        peer: PeerId,
        now: Instant,
    ) -> bool {
        let request_ttl = self.provider_request_ttl(id);
        let (lane, hash) = self.lane_mut(id);
        lane.reserve_request_from(hash, peer, request_ttl, now)
    }

    /// Backs off only the source that failed and releases its reservation.
    pub(super) fn provider_failed(&mut self, id: InventoryId, peer: PeerId, now: Instant) {
        let retry_ttl = provider_retry_ttl(id);
        let (lane, hash) = self.lane_mut(id);
        lane.provider_failed(hash, peer, retry_ttl, now);
    }

    /// Defers a locally saturated fetch without blaming its source.
    pub(super) fn defer_request_from(&mut self, id: InventoryId, peer: PeerId, now: Instant) {
        let (lane, hash) = self.lane_mut(id);
        lane.defer_request_from(hash, peer, LOCAL_RELAY_RETRY, now);
    }

    /// Returns true once per peer and object until the relay entry expires.
    pub(super) fn should_announce(&mut self, peer: PeerId, id: InventoryId, now: Instant) -> bool {
        let known_ttl = self.known_ttl;
        let (lane, hash) = self.lane_mut(id);
        lane.should_announce(peer, hash, known_ttl, now)
    }

    /// Releases a local announcement reservation when its outbound request was not queued.
    pub(super) fn cancel_announcement(&mut self, peer: PeerId, id: InventoryId, now: Instant) {
        let (lane, hash) = self.lane_mut(id);
        lane.cancel_announcement(peer, hash, now);
    }

    /// Notes that a peer already supplied an object, avoiding an immediate echo.
    pub(super) fn mark_peer_has(&mut self, peer: PeerId, id: InventoryId, now: Instant) {
        let known_ttl = self.known_ttl;
        let provider_ttl = self.provider_ttl(id);
        let (lane, hash) = self.lane_mut(id);
        lane.mark_peer_has(peer, hash, known_ttl, provider_ttl, now);
    }

    /// A peer that might hold the object though it never said so; peers that did go first.
    pub(super) fn mark_possible_provider(&mut self, peer: PeerId, id: InventoryId, now: Instant) {
        let provider_ttl = self.provider_ttl(id);
        let (lane, hash) = self.lane_mut(id);
        lane.providers.observe(hash, peer, provider_ttl, false, now);
    }

    /// Releases only active requests owned by this peer so their existing sources can retry.
    pub(super) fn forget_peer(&mut self, peer: PeerId) -> Vec<InventoryId> {
        let now = Instant::now();
        self.round_trips.remove(&peer);
        let cuts = self.cuts.forget_peer(peer, now);
        let work = self.work.forget_peer(peer, now);
        let transactions = self.transactions.forget_peer(peer, now);
        let mut released = Vec::with_capacity(cuts.len() + work.len() + transactions.len());
        released.extend(cuts.into_iter().map(InventoryId::Cut));
        released.extend(work.into_iter().map(InventoryId::Work));
        released.extend(transactions.into_iter().map(InventoryId::Transaction));
        released
    }

    fn lane_mut(&mut self, id: InventoryId) -> (&mut InventoryLane, Hash384) {
        match id {
            InventoryId::Cut(hash) => (&mut self.cuts, hash),
            InventoryId::Work(hash) => (&mut self.work, hash),
            InventoryId::Transaction(hash) => (&mut self.transactions, hash),
        }
    }

    fn provider_ttl(&self, id: InventoryId) -> Duration {
        match id {
            InventoryId::Cut(_) | InventoryId::Work(_) => self.known_ttl.min(BLOCK_PROVIDER_TTL),
            InventoryId::Transaction(_) => self.known_ttl.min(TRANSACTION_PROVIDER_TTL),
        }
    }

    fn provider_request_ttl(&self, id: InventoryId) -> Duration {
        match id {
            InventoryId::Cut(_) | InventoryId::Work(_) => self.request_ttl.min(BLOCK_REQUEST_TTL),
            InventoryId::Transaction(_) => self.request_ttl,
        }
    }
}

fn provider_retry_ttl(id: InventoryId) -> Duration {
    match id {
        InventoryId::Cut(_) | InventoryId::Work(_) => BLOCK_PROVIDER_RETRY,
        InventoryId::Transaction(_) => TRANSACTION_PROVIDER_RETRY,
    }
}

struct InventoryLane {
    objects: ExpiringCache<Hash384, InventoryState>,
    reservations: ExpiringCache<Hash384, PeerId>,
    reservations_by_peer: BTreeMap<PeerId, BTreeSet<Hash384>>,
    announcements: AnnouncementCache,
    providers: ProviderCache,
}

impl InventoryLane {
    fn new(object_capacity: usize, announcement_capacity: usize, provider_capacity: usize) -> Self {
        Self {
            objects: ExpiringCache::new(object_capacity),
            reservations: ExpiringCache::new(object_capacity),
            reservations_by_peer: BTreeMap::new(),
            announcements: AnnouncementCache::new(announcement_capacity),
            providers: ProviderCache::new(provider_capacity),
        }
    }

    fn state(&mut self, id: Hash384, now: Instant) -> InventoryState {
        self.expire_reservations(now);
        self.objects.get(id, now).unwrap_or(InventoryState::Unknown)
    }

    #[cfg(test)]
    fn begin_request(&mut self, id: Hash384, request_ttl: Duration, now: Instant) -> bool {
        self.expire_reservations(now);
        if self.objects.get(id, now).is_some() {
            return false;
        }
        self.objects.insert(
            id,
            InventoryState::Requested,
            expires_at(now, request_ttl),
            now,
        );
        true
    }

    fn mark_known(&mut self, id: Hash384, known_ttl: Duration, now: Instant) {
        self.expire_reservations(now);
        self.remove_reservation(id);
        self.objects
            .insert(id, InventoryState::Known, expires_at(now, known_ttl), now);
    }

    #[cfg(test)]
    fn request_failed(&mut self, id: Hash384, request_ttl: Duration, now: Instant) {
        self.expire_reservations(now);
        if self.objects.get(id, now) == Some(InventoryState::Requested) {
            self.objects.insert(
                id,
                InventoryState::Requested,
                expires_at(now, request_ttl),
                now,
            );
        }
    }

    #[cfg(test)]
    fn observe_provider(&mut self, id: Hash384, peer: PeerId, ttl: Duration, now: Instant) {
        self.providers.observe(id, peer, ttl, true, now);
    }

    fn providers(
        &mut self,
        id: Hash384,
        now: Instant,
        round_trips: &HashMap<PeerId, Duration>,
    ) -> Vec<PeerId> {
        self.expire_reservations(now);
        if self.objects.get(id, now).is_some() {
            return Vec::new();
        }
        self.providers.ordered(id, now, round_trips)
    }

    fn reserve_request_from(
        &mut self,
        id: Hash384,
        peer: PeerId,
        request_ttl: Duration,
        now: Instant,
    ) -> bool {
        self.expire_reservations(now);
        if self.objects.get(id, now).is_some() || !self.providers.is_available(id, peer, now) {
            return false;
        }
        let expires_at = expires_at(now, request_ttl);
        self.objects
            .insert(id, InventoryState::Requested, expires_at, now);
        self.insert_reservation(id, peer, expires_at, now);
        true
    }

    fn provider_failed(&mut self, id: Hash384, peer: PeerId, retry_ttl: Duration, now: Instant) {
        self.expire_reservations(now);
        self.providers.mark_failed(id, peer, retry_ttl, now);
        if self.reservations.get(id, now) == Some(peer) {
            self.remove_reservation(id);
            if self.objects.get(id, now) == Some(InventoryState::Requested) {
                self.objects.remove(id);
            }
        }
    }

    fn defer_request_from(&mut self, id: Hash384, peer: PeerId, retry_ttl: Duration, now: Instant) {
        self.expire_reservations(now);
        if self.reservations.get(id, now) != Some(peer) {
            return;
        }
        self.remove_reservation(id);
        if self.objects.get(id, now) == Some(InventoryState::Requested) {
            self.objects.insert(
                id,
                InventoryState::Requested,
                expires_at(now, retry_ttl),
                now,
            );
        }
    }

    fn should_announce(&mut self, peer: PeerId, id: Hash384, ttl: Duration, now: Instant) -> bool {
        self.announcements.should_announce(peer, id, ttl, now)
    }

    fn cancel_announcement(&mut self, peer: PeerId, id: Hash384, now: Instant) {
        self.announcements.cancel(peer, id, now);
    }

    fn mark_peer_has(
        &mut self,
        peer: PeerId,
        id: Hash384,
        announcement_ttl: Duration,
        provider_ttl: Duration,
        now: Instant,
    ) {
        self.announcements.mark(peer, id, announcement_ttl, now);
        self.providers.observe(id, peer, provider_ttl, true, now);
    }

    fn forget_peer(&mut self, peer: PeerId, now: Instant) -> Vec<Hash384> {
        self.announcements.forget_peer(peer, now);
        self.providers.forget_peer(peer, now);
        self.expire_reservations(now);
        let ids = self
            .reservations_by_peer
            .get(&peer)
            .map(|ids| ids.iter().copied().collect::<Vec<_>>())
            .unwrap_or_default();
        let mut released = Vec::with_capacity(ids.len());
        for id in ids {
            if self.remove_reservation(id) == Some(peer)
                && self.objects.get(id, now) == Some(InventoryState::Requested)
            {
                self.objects.remove(id);
                released.push(id);
            }
        }
        released
    }

    fn insert_reservation(&mut self, id: Hash384, peer: PeerId, expires_at: Instant, now: Instant) {
        self.expire_reservations(now);
        self.remove_reservation(id);
        let evicted = self.reservations.insert_collect(id, peer, expires_at, now);
        for (id, peer) in evicted {
            self.remove_reservation_index(id, peer);
        }
        self.reservations_by_peer
            .entry(peer)
            .or_default()
            .insert(id);
    }

    fn remove_reservation(&mut self, id: Hash384) -> Option<PeerId> {
        let peer = self.reservations.remove(id)?;
        self.remove_reservation_index(id, peer);
        Some(peer)
    }

    fn expire_reservations(&mut self, now: Instant) {
        for (id, peer) in self.reservations.expire_collect(now) {
            self.remove_reservation_index(id, peer);
        }
    }

    fn remove_reservation_index(&mut self, id: Hash384, peer: PeerId) {
        let remove_peer = self.reservations_by_peer.get_mut(&peer).is_some_and(|ids| {
            ids.remove(&id);
            ids.is_empty()
        });
        if remove_peer {
            self.reservations_by_peer.remove(&peer);
        }
    }
}

/// The objects each peer holds in a cache, oldest first, so that a full peer gives up its
/// oldest entry without a scan over all of them.
#[derive(Default)]
struct PeerIndex {
    peers: HashMap<PeerId, PeerEntries>,
    next_rank: u64,
}

#[derive(Default)]
struct PeerEntries {
    ranks: HashMap<Hash384, u64>,
    by_rank: BTreeSet<(u64, Hash384)>,
}

#[cfg(test)]
#[path = "tests/work/inventory.rs"]
mod tests;
