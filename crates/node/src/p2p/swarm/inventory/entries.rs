use super::*;

impl PeerIndex {
    pub(super) fn len(&self, peer: PeerId) -> usize {
        self.peers
            .get(&peer)
            .map_or(0, |entries| entries.ranks.len())
    }

    pub(super) fn oldest(&self, peer: PeerId) -> Option<Hash384> {
        self.peers.get(&peer)?.by_rank.first().map(|(_, id)| *id)
    }

    pub(super) fn ids(&self, peer: PeerId) -> Vec<Hash384> {
        self.peers
            .get(&peer)
            .map(|entries| entries.ranks.keys().copied().collect())
            .unwrap_or_default()
    }

    /// A refreshed entry counts as the newest again.
    pub(super) fn insert(&mut self, peer: PeerId, id: Hash384) {
        self.next_rank += 1;
        let entries = self.peers.entry(peer).or_default();
        if let Some(old) = entries.ranks.insert(id, self.next_rank) {
            entries.by_rank.remove(&(old, id));
        }
        entries.by_rank.insert((self.next_rank, id));
    }

    pub(super) fn remove(&mut self, peer: PeerId, id: Hash384) {
        let Some(entries) = self.peers.get_mut(&peer) else {
            return;
        };
        if let Some(rank) = entries.ranks.remove(&id) {
            entries.by_rank.remove(&(rank, id));
        }
        if entries.ranks.is_empty() {
            self.peers.remove(&peer);
        }
    }
}

pub(super) struct AnnouncementCache {
    pub(super) entries: ExpiringCache<AnnouncementKey, ()>,
    pub(super) by_peer: PeerIndex,
}

impl AnnouncementCache {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            entries: ExpiringCache::new(capacity),
            by_peer: PeerIndex::default(),
        }
    }

    pub(super) fn should_announce(
        &mut self,
        peer: PeerId,
        id: Hash384,
        ttl: Duration,
        now: Instant,
    ) -> bool {
        self.expire(now);
        let key = AnnouncementKey { peer, id };
        if self.entries.entries.contains_key(&key) {
            return false;
        }
        self.insert(key, ttl, now);
        true
    }

    pub(super) fn mark(&mut self, peer: PeerId, id: Hash384, ttl: Duration, now: Instant) {
        self.expire(now);
        self.insert(AnnouncementKey { peer, id }, ttl, now);
    }

    pub(super) fn cancel(&mut self, peer: PeerId, id: Hash384, now: Instant) {
        self.expire(now);
        self.remove(AnnouncementKey { peer, id });
    }

    pub(super) fn forget_peer(&mut self, peer: PeerId, now: Instant) {
        self.expire(now);
        for id in self.by_peer.ids(peer) {
            self.remove(AnnouncementKey { peer, id });
        }
    }

    pub(super) fn insert(&mut self, key: AnnouncementKey, ttl: Duration, now: Instant) {
        if !self.entries.entries.contains_key(&key) {
            self.limit_peer(key.peer);
        }
        let evicted = self
            .entries
            .insert_collect(key, (), expires_at(now, ttl), now);
        for (key, _) in evicted {
            self.remove_index(key);
        }
        self.by_peer.insert(key.peer, key.id);
    }

    fn limit_peer(&mut self, peer: PeerId) {
        if self.by_peer.len(peer) < MAX_CACHE_ENTRIES_PER_PEER {
            return;
        }
        if let Some(id) = self.by_peer.oldest(peer) {
            self.remove(AnnouncementKey { peer, id });
        }
    }

    pub(super) fn remove(&mut self, key: AnnouncementKey) {
        self.entries.remove(key);
        self.remove_index(key);
    }

    pub(super) fn expire(&mut self, now: Instant) {
        for (key, _) in self.entries.expire_collect(now) {
            self.remove_index(key);
        }
    }

    fn remove_index(&mut self, key: AnnouncementKey) {
        self.by_peer.remove(key.peer, key.id);
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(super) struct AnnouncementKey {
    pub(super) peer: PeerId,
    pub(super) id: Hash384,
}

pub(super) struct ProviderCache {
    pub(super) entries: ExpiringCache<ProviderKey, ProviderRecord>,
    pub(super) by_object: BTreeMap<Hash384, BTreeSet<PeerId>>,
    pub(super) by_peer: PeerIndex,
}

impl ProviderCache {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            entries: ExpiringCache::new(capacity),
            by_object: BTreeMap::new(),
            by_peer: PeerIndex::default(),
        }
    }

    /// `holds` when the peer said it holds the object, by announcing or sending it.
    pub(super) fn observe(
        &mut self,
        id: Hash384,
        peer: PeerId,
        ttl: Duration,
        holds: bool,
        now: Instant,
    ) {
        self.expire(now);
        let key = ProviderKey { id, peer };
        if !self.entries.entries.contains_key(&key) {
            self.limit_object(id);
            self.limit_peer(peer);
        }
        let (unavailable_until, held) = self
            .entries
            .entries
            .get(&key)
            .map_or((now, false), |entry| {
                (entry.value.unavailable_until, entry.value.holds)
            });
        let evicted = self.entries.insert_collect(
            key,
            ProviderRecord {
                unavailable_until,
                holds: held || holds,
            },
            expires_at(now, ttl),
            now,
        );
        for (key, _) in evicted {
            self.remove_index(key);
        }
        self.by_object.entry(id).or_default().insert(peer);
        self.by_peer.insert(peer, id);
    }

    /// The peers that said they hold the object go first, then those that only might hold it;
    /// within each, the one this node reaches fastest, then the one named first. The origin of a
    /// block announces it first, but its own link may be the slowest way to get it.
    pub(super) fn ordered(
        &mut self,
        id: Hash384,
        now: Instant,
        round_trips: &HashMap<PeerId, Duration>,
    ) -> Vec<PeerId> {
        self.expire(now);
        let Some(peers) = self
            .by_object
            .get(&id)
            .map(|peers| peers.iter().copied().collect::<Vec<_>>())
        else {
            return Vec::new();
        };
        let mut available = peers
            .into_iter()
            .filter(|peer| self.is_available(id, *peer, now))
            .collect::<Vec<_>>();
        available.sort_by_cached_key(|peer| {
            self.entries
                .entries
                .get(&ProviderKey { id, peer: *peer })
                .map(|entry| {
                    (
                        !entry.value.holds,
                        round_trips.get(peer).copied().unwrap_or(Duration::MAX),
                        entry.sequence,
                    )
                })
        });
        available
    }

    pub(super) fn has_any(&mut self, id: Hash384, now: Instant) -> bool {
        self.expire(now);
        self.by_object
            .get(&id)
            .is_some_and(|peers| !peers.is_empty())
    }

    pub(super) fn is_available(&mut self, id: Hash384, peer: PeerId, now: Instant) -> bool {
        self.expire(now);
        self.entries
            .entries
            .get(&ProviderKey { id, peer })
            .is_some_and(|entry| entry.value.unavailable_until <= now)
    }

    /// A current, available claim for this exact object, independent of a relay reservation.
    pub(super) fn announced_by(&mut self, id: Hash384, peer: PeerId, now: Instant) -> bool {
        self.expire(now);
        self.entries
            .entries
            .get(&ProviderKey { id, peer })
            .is_some_and(|entry| entry.value.holds && entry.value.unavailable_until <= now)
    }

    pub(super) fn mark_failed(
        &mut self,
        id: Hash384,
        peer: PeerId,
        retry_ttl: Duration,
        now: Instant,
    ) {
        self.expire(now);
        let Some(entry) = self.entries.entries.get_mut(&ProviderKey { id, peer }) else {
            return;
        };
        entry.value.unavailable_until = expires_at(now, retry_ttl).min(entry.expires_at);
    }

    pub(super) fn forget_peer(&mut self, peer: PeerId, now: Instant) {
        self.expire(now);
        for id in self.by_peer.ids(peer) {
            self.remove(ProviderKey { id, peer });
        }
    }

    fn limit_object(&mut self, id: Hash384) {
        let peers = self
            .by_object
            .get(&id)
            .map(|peers| peers.iter().copied().collect::<Vec<_>>())
            .unwrap_or_default();
        if peers.len() < MAX_PROVIDERS_PER_OBJECT {
            return;
        }
        let oldest = peers.into_iter().min_by_key(|peer| {
            self.entries
                .entries
                .get(&ProviderKey { id, peer: *peer })
                .map(|entry| (entry.sequence, *peer))
                .unwrap_or((u64::MAX, *peer))
        });
        if let Some(peer) = oldest {
            self.remove(ProviderKey { id, peer });
        }
    }

    fn limit_peer(&mut self, peer: PeerId) {
        if self.by_peer.len(peer) < MAX_CACHE_ENTRIES_PER_PEER {
            return;
        }
        if let Some(id) = self.by_peer.oldest(peer) {
            self.remove(ProviderKey { id, peer });
        }
    }

    pub(super) fn remove(&mut self, key: ProviderKey) {
        self.entries.remove(key);
        self.remove_index(key);
    }

    pub(super) fn expire(&mut self, now: Instant) {
        for (key, _) in self.entries.expire_collect(now) {
            self.remove_index(key);
        }
    }

    fn remove_index(&mut self, key: ProviderKey) {
        let remove_object = self.by_object.get_mut(&key.id).is_some_and(|peers| {
            peers.remove(&key.peer);
            peers.is_empty()
        });
        if remove_object {
            self.by_object.remove(&key.id);
        }
        self.by_peer.remove(key.peer, key.id);
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(super) struct ProviderKey {
    pub(super) id: Hash384,
    pub(super) peer: PeerId,
}

#[derive(Clone, Copy)]
pub(super) struct ProviderRecord {
    pub(super) unavailable_until: Instant,
    /// The peer said it holds the object, by announcing or sending it.
    pub(super) holds: bool,
}

pub(super) struct ExpiringCache<K, V> {
    pub(super) capacity: usize,
    pub(super) entries: HashMap<K, TimedEntry<V>>,
    pub(super) by_age: BTreeSet<AgeKey<K>>,
    pub(super) by_expiry: BTreeSet<ExpiryKey<K>>,
    pub(super) sequence: u64,
}

#[derive(Clone, Copy)]
pub(super) struct TimedEntry<V> {
    pub(super) value: V,
    pub(super) expires_at: Instant,
    pub(super) sequence: u64,
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct AgeKey<K> {
    pub(super) sequence: u64,
    pub(super) key: K,
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct ExpiryKey<K> {
    pub(super) expires_at: Instant,
    pub(super) sequence: u64,
    pub(super) key: K,
}

impl<K, V> ExpiringCache<K, V>
where
    K: Copy + Eq + Hash + Ord,
    V: Copy,
{
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: HashMap::new(),
            by_age: BTreeSet::new(),
            by_expiry: BTreeSet::new(),
            sequence: 0,
        }
    }

    pub(super) fn get(&mut self, key: K, now: Instant) -> Option<V> {
        self.expire(now);
        self.entries.get(&key).map(|entry| entry.value)
    }

    pub(super) fn get_with_expiry(&mut self, key: K, now: Instant) -> Option<(V, Instant)> {
        self.expire(now);
        self.entries
            .get(&key)
            .map(|entry| (entry.value, entry.expires_at))
    }

    pub(super) fn insert(&mut self, key: K, value: V, expires_at: Instant, now: Instant) {
        let _ = self.insert_collect(key, value, expires_at, now);
    }

    pub(super) fn insert_collect(
        &mut self,
        key: K,
        value: V,
        expires_at: Instant,
        now: Instant,
    ) -> Vec<(K, V)> {
        let mut removed = self.expire_collect(now);
        self.remove(key);
        while self.entries.len() >= self.capacity {
            if let Some(entry) = self.evict_oldest() {
                removed.push(entry);
            } else {
                break;
            }
        }
        let sequence = self.next_sequence();
        self.entries.insert(
            key,
            TimedEntry {
                value,
                expires_at,
                sequence,
            },
        );
        self.by_age.insert(AgeKey { sequence, key });
        self.by_expiry.insert(ExpiryKey {
            expires_at,
            sequence,
            key,
        });
        removed
    }

    pub(super) fn remove(&mut self, key: K) -> Option<V> {
        let entry = self.entries.remove(&key)?;
        self.by_age.remove(&AgeKey {
            sequence: entry.sequence,
            key,
        });
        self.by_expiry.remove(&ExpiryKey {
            expires_at: entry.expires_at,
            sequence: entry.sequence,
            key,
        });
        Some(entry.value)
    }

    pub(super) fn expire(&mut self, now: Instant) {
        let _ = self.expire_collect(now);
    }

    pub(super) fn expire_collect(&mut self, now: Instant) -> Vec<(K, V)> {
        let mut removed = Vec::new();
        while let Some(expiry) = self.by_expiry.first().copied() {
            if expiry.expires_at > now {
                break;
            }
            self.by_expiry.remove(&expiry);
            let Some(entry) = self.entries.get(&expiry.key).copied() else {
                continue;
            };
            if entry.sequence != expiry.sequence || entry.expires_at != expiry.expires_at {
                continue;
            }
            self.entries.remove(&expiry.key);
            self.by_age.remove(&AgeKey {
                sequence: entry.sequence,
                key: expiry.key,
            });
            removed.push((expiry.key, entry.value));
        }
        removed
    }

    pub(super) fn evict_oldest(&mut self) -> Option<(K, V)> {
        let age = self.by_age.first().copied()?;
        self.remove(age.key).map(|value| (age.key, value))
    }

    pub(super) fn next_sequence(&mut self) -> u64 {
        if self.sequence == u64::MAX {
            self.resequence();
        }
        self.sequence += 1;
        self.sequence
    }

    fn resequence(&mut self) {
        let keys = self
            .by_age
            .iter()
            .map(|entry| entry.key)
            .collect::<Vec<_>>();
        self.by_age.clear();
        self.by_expiry.clear();
        self.sequence = 0;
        for key in keys {
            let Some(entry) = self.entries.get_mut(&key) else {
                continue;
            };
            self.sequence += 1;
            entry.sequence = self.sequence;
            self.by_age.insert(AgeKey {
                sequence: entry.sequence,
                key,
            });
            self.by_expiry.insert(ExpiryKey {
                expires_at: entry.expires_at,
                sequence: entry.sequence,
                key,
            });
        }
    }
}

pub(super) fn split_capacity(capacity: usize) -> (usize, usize) {
    let capacity = capacity.max(2);
    let block_capacity = (capacity / 4).max(1);
    (
        block_capacity,
        capacity.saturating_sub(block_capacity).max(1),
    )
}

pub(super) fn nonzero_duration(duration: Duration) -> Duration {
    if duration.is_zero() {
        Duration::from_millis(1)
    } else {
        duration
    }
}

pub(super) fn expires_at(now: Instant, ttl: Duration) -> Instant {
    now.checked_add(ttl).unwrap_or(now)
}
