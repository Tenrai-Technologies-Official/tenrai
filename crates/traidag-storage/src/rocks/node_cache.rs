use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};
use tenrai_primitives::Hash384;
use tenrai_traidag::patricia::node_depth;

/// Retain upper trie levels in a separate cache. Sequential cut reads would
/// otherwise evict these frequently visited nodes between cuts.
pub(crate) const SHALLOW_NODE_DEPTH: u16 = 18;

/// Nodes added per hold of the cache lock when a cut's nodes go in.
const PUT_TURN: usize = 1024;

/// Content-addressed cache with a shallow trie tier and two aging generations, split into shards
/// by node ID so threads reading different nodes do not wait for one lock.
pub(crate) struct NodeCache {
    shards: Box<[Shard]>,
    reads: NodeReads,
    seen: Option<SeenNodes>,
}

/// One part of the cache, with its own lock, generations and share of the limits.
struct Shard {
    generations: Mutex<Generations>,
    entry_limit: usize,
    byte_limit: usize,
}

/// Shards at most. Node IDs are hashes, so nodes spread evenly over them.
const MAX_SHARDS: usize = 32;
/// Fewest entries a shard holds before the cache splits further; small caches keep one shard.
const SHARD_ENTRIES: usize = 1 << 16;

/// Bits of a filter of every node the cache took in, so a measurement build tells whether the nodes
/// read from the store had been cached before. 32 MiB; false positives stay near 2 % up to twenty
/// million nodes.
const SEEN_BITS: usize = 1 << 28;

struct SeenNodes(Box<[AtomicU64]>);

impl SeenNodes {
    fn new() -> Self {
        Self((0..SEEN_BITS / 64).map(|_| AtomicU64::new(0)).collect())
    }

    fn bits(id: &Hash384) -> [usize; 2] {
        let bytes = id.as_bytes();
        let word = |at: usize| {
            let mut slice = [0; 8];
            slice.copy_from_slice(&bytes[at..at + 8]);
            usize::try_from(u64::from_le_bytes(slice) % SEEN_BITS as u64).unwrap_or(0)
        };
        [word(0), word(8)]
    }

    fn mark(&self, id: &Hash384) {
        for bit in Self::bits(id) {
            self.0[bit / 64].fetch_or(1 << (bit % 64), Ordering::Relaxed);
        }
    }

    fn holds(&self, id: &Hash384) -> bool {
        Self::bits(id)
            .iter()
            .all(|bit| self.0[bit / 64].load(Ordering::Relaxed) & (1 << (bit % 64)) != 0)
    }
}

#[derive(Default)]
struct NodeReads {
    hits: AtomicU64,
    misses: AtomicU64,
    stored: AtomicU64,
    stored_nanos: AtomicU64,
}

/// Usage, limits and resets for the decoded state cache.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DecodedStateCache {
    pub shallow_entries: usize,
    pub shallow_bytes: usize,
    pub shallow_limit_bytes: usize,
    pub shallow_depth: u16,
    pub shallow_resets: u64,
    pub general_entries: usize,
    pub general_bytes: usize,
    pub general_limit_bytes: usize,
}

/// State node reads since the store opened: answered by the node cache, missed by it, and of the
/// misses those read from RocksDB with the time they took.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StateNodeReads {
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub store_reads: u64,
    pub store_read_nanos: u64,
}

struct Generations {
    current: Generation,
    previous: Generation,
    /// Nodes no deeper than `shallow_depth`, up to `shallow_limit` bytes; none at 0.
    shallow: Generation,
    shallow_limit: usize,
    shallow_depth: u16,
    /// Times a full shallow part started over.
    shallow_resets: u64,
    /// Per-entry charge for the map slot, shared buffer header and allocation padding.
    entry_overhead: usize,
}

#[derive(Default)]
struct Generation {
    entries: HashMap<Hash384, Arc<Vec<u8>>>,
    bytes: usize,
}

impl Generation {
    /// An empty generation with room for as many entries as `full` held, so filling it does
    /// not grow and rehash its table again and again while the shard is locked.
    fn sized_like(full: &Self) -> Self {
        Self {
            entries: HashMap::with_capacity(full.entries.len()),
            bytes: 0,
        }
    }

    fn remove(&mut self, id: &Hash384, overhead: usize) -> Option<Arc<Vec<u8>>> {
        let bytes = self.entries.remove(id)?;
        self.bytes = self.bytes.saturating_sub(bytes.len() + overhead);
        Some(bytes)
    }
}

impl NodeCache {
    pub(crate) fn new(entry_limit: usize, byte_limit: usize, entry_overhead: usize) -> Self {
        let count = (entry_limit / SHARD_ENTRIES).clamp(1, MAX_SHARDS);
        let shards = (0..count)
            .map(|_| Shard {
                generations: Mutex::new(Generations::new(entry_overhead, 0)),
                entry_limit: (entry_limit / count).div_ceil(2).max(1),
                byte_limit: (byte_limit / count).div_ceil(2).max(1),
            })
            .collect();
        Self {
            shards,
            reads: NodeReads::default(),
            seen: (cfg!(feature = "measurement")
                || crate::measurement("TENRAI_NODE_CACHE_SEEN").is_some())
            .then(SeenNodes::new),
        }
    }

    /// Whether the cache took in this node before; `None` unless a measurement build tracks it.
    pub(crate) fn seen_before(&self, id: Hash384) -> Option<bool> {
        self.seen.as_ref().map(|seen| seen.holds(&id))
    }

    /// The same cache with a shallow part of `bytes`, entries counted with their overhead, for
    /// branches and extensions down to `depth`.
    pub(crate) fn with_shallow_part(self, bytes: usize, depth: u16) -> Self {
        let share = bytes / self.shards.len();
        for shard in &self.shards {
            if let Ok(mut generations) = shard.generations.lock() {
                generations.shallow_limit = share;
                generations.shallow_depth = depth;
            }
        }
        self
    }

    fn shard(&self, id: &Hash384) -> &Shard {
        &self.shards[self.shard_index(id)]
    }

    fn shard_index(&self, id: &Hash384) -> usize {
        let at = usize::from(u16::from_le_bytes([id.0[0], id.0[1]]));
        at % self.shards.len()
    }

    /// Splits `items` by the shard of their node, keeping their order within a shard.
    fn by_shard<T>(
        &self,
        items: impl IntoIterator<Item = T>,
        id: impl Fn(&T) -> &Hash384,
    ) -> Vec<Vec<T>> {
        let mut split: Vec<Vec<T>> = (0..self.shards.len()).map(|_| Vec::new()).collect();
        for item in items {
            split[self.shard_index(id(&item))].push(item);
        }
        split
    }

    /// How deep the nodes the shallow part keeps are.
    pub(crate) fn shallow_depth(&self) -> u16 {
        self.shards[0]
            .generations
            .lock()
            .map_or(SHALLOW_NODE_DEPTH, |generations| generations.shallow_depth)
    }

    /// How many of `ids` the cache holds now, exactly, and how many it may have taken in at some
    /// time: the seen set is a bit set with false positives, so that count is an upper bound,
    /// and none when this build does not track it. Counts no read and moves no node.
    #[cfg(feature = "measurement")]
    pub(crate) fn held_and_seen(
        &self,
        ids: impl IntoIterator<Item = Hash384>,
    ) -> (u64, Option<u64>) {
        let (mut held, mut seen) = (0, 0);
        for (shard, ids) in self.shards.iter().zip(self.by_shard(ids, |id| id)) {
            if ids.is_empty() {
                continue;
            }
            if let Ok(generations) = shard.generations.lock() {
                held += ids.iter().filter(|id| generations.holds(id)).count() as u64;
            }
            if let Some(tracked) = &self.seen {
                seen += ids.iter().filter(|id| tracked.holds(id)).count() as u64;
            }
        }
        (held, self.seen.as_ref().map(|_| seen))
    }

    /// How many of `ids` the cache holds now, without counting a read or moving a node.
    #[cfg(feature = "measurement")]
    pub(crate) fn held_count(&self, ids: impl IntoIterator<Item = Hash384>) -> u64 {
        self.held_and_seen(ids).0
    }

    pub(crate) fn get(&self, id: Hash384) -> Option<Arc<Vec<u8>>> {
        let found = self.shard(&id).lookup(id);
        let counter = if found.is_some() {
            tenrai_traidag::read_purpose::note_cached();
            &self.reads.hits
        } else {
            &self.reads.misses
        };
        counter.fetch_add(1, Ordering::Relaxed);
        found
    }

    /// The node's bytes if the cache holds it, without counting a read or moving the node.
    pub(crate) fn peek(&self, id: Hash384) -> Option<Arc<Vec<u8>>> {
        let generations = self.shard(&id).generations.lock().ok()?;
        [
            &generations.shallow,
            &generations.current,
            &generations.previous,
        ]
        .into_iter()
        .find_map(|generation| generation.entries.get(&id).cloned())
    }

    /// One read of a missed node from the store, and how long it took.
    pub(crate) fn note_store_read(&self, took: std::time::Duration) {
        self.note_store_reads(1, took);
    }

    pub(crate) fn note_store_reads(&self, count: u64, took: std::time::Duration) {
        tenrai_traidag::read_purpose::note_stored(count, took);
        self.reads.stored.fetch_add(count, Ordering::Relaxed);
        self.reads.stored_nanos.fetch_add(
            u64::try_from(took.as_nanos()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    pub(crate) fn reads(&self) -> StateNodeReads {
        StateNodeReads {
            cache_hits: self.reads.hits.load(Ordering::Relaxed),
            cache_misses: self.reads.misses.load(Ordering::Relaxed),
            store_reads: self.reads.stored.load(Ordering::Relaxed),
            store_read_nanos: self.reads.stored_nanos.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn put(&self, id: Hash384, bytes: Arc<Vec<u8>>) {
        if let Some(seen) = &self.seen {
            seen.mark(&id);
        }
        let shard = self.shard(&id);
        let aged = shard.generations.lock().ok().and_then(|mut generations| {
            generations.insert(id, bytes, shard.entry_limit, shard.byte_limit)
        });
        drop(aged);
    }

    #[cfg(test)]
    pub(crate) fn put_all<'a>(&self, nodes: impl IntoIterator<Item = (Hash384, &'a [u8])>) {
        self.put_owned(nodes.into_iter().map(|(id, bytes)| (id, bytes.to_vec())));
    }

    #[cfg(test)]
    pub(crate) fn put_owned(&self, nodes: impl IntoIterator<Item = (Hash384, Vec<u8>)>) {
        self.put_shared(nodes.into_iter().map(|(id, bytes)| (id, Arc::new(bytes))));
    }

    /// Bound pending updates per shard while sharing bytes with the address index.
    pub(crate) fn put_shared(&self, nodes: impl IntoIterator<Item = (Hash384, Arc<Vec<u8>>)>) {
        let mut batches: Vec<Vec<_>> = (0..self.shards.len()).map(|_| Vec::new()).collect();
        for (id, bytes) in nodes {
            let index = self.shard_index(&id);
            let batch = &mut batches[index];
            batch.push((id, bytes));
            if batch.len() == PUT_TURN {
                self.put_batch(&self.shards[index], batch);
            }
        }
        for (shard, batch) in self.shards.iter().zip(&mut batches) {
            if !batch.is_empty() {
                self.put_batch(shard, batch);
            }
        }
    }

    fn put_batch(&self, shard: &Shard, batch: &mut Vec<(Hash384, Arc<Vec<u8>>)>) {
        if let Some(seen) = &self.seen {
            batch.iter().for_each(|(id, _)| seen.mark(id));
        }
        let mut aged = Vec::new();
        let nodes = batch.drain(..);
        if let Ok(mut generations) = shard.generations.lock() {
            for (id, bytes) in nodes {
                aged.extend(generations.insert(id, bytes, shard.entry_limit, shard.byte_limit));
            }
        }
        drop(aged);
    }

    /// Move released nodes out of the shallow tier while historical reads can still use them.
    pub(crate) fn demote(&self, ids: &[Hash384]) {
        for (shard, ids) in self.shards.iter().zip(self.by_shard(ids, |id| id)) {
            for turn in ids.chunks(PUT_TURN) {
                let mut aged = Vec::new();
                if let Ok(mut generations) = shard.generations.lock() {
                    let overhead = generations.entry_overhead;
                    for id in turn {
                        if let Some(bytes) = generations.shallow.remove(id, overhead) {
                            aged.extend(generations.insert_general(
                                **id,
                                bytes,
                                shard.entry_limit,
                                shard.byte_limit,
                            ));
                        }
                    }
                }
                drop(aged);
            }
        }
    }

    /// Evict deleted nodes from all tiers. Their bytes are freed after the shard's lock is
    /// released, so no read of the shard waits for the allocator.
    pub(crate) fn forget(&self, ids: &[Hash384]) {
        for (shard, ids) in self.shards.iter().zip(self.by_shard(ids, |id| id)) {
            let mut gone = Vec::with_capacity(ids.len());
            if let Ok(mut generations) = shard.generations.lock() {
                let overhead = generations.entry_overhead;
                for id in ids {
                    gone.extend(generations.shallow.remove(id, overhead));
                    gone.extend(generations.current.remove(id, overhead));
                    gone.extend(generations.previous.remove(id, overhead));
                }
            }
            drop(gone);
        }
    }

    /// Whether the shallow part holds the node, where only `forget` drops it.
    #[cfg(test)]
    pub(crate) fn holds_shallow(&self, id: Hash384) -> bool {
        self.shard(&id)
            .generations
            .lock()
            .is_ok_and(|generations| generations.shallow.entries.contains_key(&id))
    }

    /// Empties the cache and gives its shallow part another size and depth.
    #[cfg(test)]
    pub(crate) fn reshape_shallow_for_test(&self, bytes: usize, depth: u16) {
        let share = bytes / self.shards.len();
        for shard in &self.shards {
            if let Ok(mut generations) = shard.generations.lock() {
                let overhead = generations.entry_overhead;
                *generations = Generations::new(overhead, share);
                generations.shallow_depth = depth;
            }
        }
    }

    /// Only tests delete nodes.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn clear(&self) {
        for shard in &self.shards {
            if let Ok(mut generations) = shard.generations.lock() {
                let (overhead, limit, depth) = (
                    generations.entry_overhead,
                    generations.shallow_limit,
                    generations.shallow_depth,
                );
                *generations = Generations::new(overhead, limit);
                generations.shallow_depth = depth;
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.shards
            .iter()
            .filter_map(|shard| {
                shard.generations.lock().ok().map(|generations| {
                    generations.current.entries.len()
                        + generations.previous.entries.len()
                        + generations.shallow.entries.len()
                })
            })
            .sum()
    }

    #[cfg(test)]
    pub(crate) fn cached_bytes(&self) -> usize {
        self.shards
            .iter()
            .filter_map(|shard| {
                shard
                    .generations
                    .lock()
                    .ok()
                    .map(|generations| generations.bytes())
            })
            .sum()
    }

    pub(super) fn try_cached_bytes(&self) -> Option<usize> {
        self.shards
            .iter()
            .map(|shard| Some(shard.generations.try_lock().ok()?.bytes()))
            .sum()
    }

    /// The cache's fill, unless a reader holds a shard just now.
    pub(super) fn try_state(&self) -> Option<DecodedStateCache> {
        let mut state = DecodedStateCache::default();
        for shard in &self.shards {
            let generations = shard.generations.try_lock().ok()?;
            state.shallow_entries += generations.shallow.entries.len();
            state.shallow_bytes += generations.shallow.bytes;
            state.shallow_limit_bytes += generations.shallow_limit;
            state.shallow_depth = generations.shallow_depth;
            state.shallow_resets += generations.shallow_resets;
            state.general_entries +=
                generations.current.entries.len() + generations.previous.entries.len();
            state.general_bytes += generations.current.bytes + generations.previous.bytes;
            state.general_limit_bytes += shard.byte_limit.saturating_mul(2);
        }
        Some(state)
    }

    /// Whether every shard's shallow part has room, below `fill_percent` of its share, for the
    /// nodes of `ids` that go to it at `cost` bytes each.
    pub(crate) fn shallow_room_for<'a>(
        &self,
        ids: impl IntoIterator<Item = &'a Hash384>,
        cost: usize,
        fill_percent: usize,
    ) -> bool {
        let mut added = [0_usize; MAX_SHARDS];
        for id in ids {
            let bytes = &mut added[self.shard_index(id)];
            *bytes = bytes.saturating_add(cost);
        }
        self.shards.iter().zip(added).all(|(shard, added)| {
            shard.generations.lock().is_ok_and(|generations| {
                generations.shallow.bytes.saturating_add(added)
                    <= generations.shallow_limit / 100 * fill_percent
            })
        })
    }

    #[cfg(test)]
    pub(crate) fn shallow_len(&self) -> usize {
        self.shards
            .iter()
            .filter_map(|shard| {
                shard
                    .generations
                    .lock()
                    .ok()
                    .map(|generations| generations.shallow.entries.len())
            })
            .sum()
    }
}

impl Shard {
    fn lookup(&self, id: Hash384) -> Option<Arc<Vec<u8>>> {
        let asked = std::time::Instant::now();
        let mut generations = self.generations.lock().ok()?;
        tenrai_traidag::read_purpose::note_cache_lock_wait(asked.elapsed());
        if let Some(bytes) = generations.shallow.entries.get(&id) {
            return Some(bytes.clone());
        }
        if let Some(bytes) = generations.current.entries.get(&id) {
            return Some(bytes.clone());
        }
        let bytes = generations.take_previous(id)?;
        let aged = generations.insert_general(id, bytes.clone(), self.entry_limit, self.byte_limit);
        drop(generations);
        drop(aged);
        Some(bytes)
    }
}

impl Generations {
    #[cfg(feature = "measurement")]
    fn holds(&self, id: &Hash384) -> bool {
        self.shallow.entries.contains_key(id)
            || self.current.entries.contains_key(id)
            || self.previous.entries.contains_key(id)
    }

    fn bytes(&self) -> usize {
        self.current.bytes + self.previous.bytes + self.shallow.bytes
    }

    fn new(entry_overhead: usize, shallow_limit: usize) -> Self {
        Self {
            current: Generation::default(),
            previous: Generation::default(),
            shallow: Generation::default(),
            shallow_limit,
            shallow_depth: SHALLOW_NODE_DEPTH,
            shallow_resets: 0,
            entry_overhead,
        }
    }

    /// Keeps a branch or extension close to a root in the shallow part; `false` for any other
    /// node, which goes to the generations. A full shallow part starts over, and the nodes the
    /// next cuts read come back first.
    fn insert_shallow(
        &mut self,
        id: Hash384,
        bytes: &Arc<Vec<u8>>,
        aged: &mut Option<Generation>,
    ) -> bool {
        let cost = bytes.len() + self.entry_overhead;
        if cost > self.shallow_limit
            || !node_depth(bytes).is_some_and(|depth| depth <= self.shallow_depth)
        {
            return false;
        }
        if self.shallow.entries.contains_key(&id) {
            return true;
        }
        if self.shallow.bytes + cost > self.shallow_limit {
            let fresh = Generation::sized_like(&self.shallow);
            *aged = Some(std::mem::replace(&mut self.shallow, fresh));
            self.shallow_resets += 1;
        }
        self.shallow.entries.insert(id, bytes.clone());
        self.shallow.bytes += cost;
        true
    }

    fn take_previous(&mut self, id: Hash384) -> Option<Arc<Vec<u8>>> {
        let bytes = self.previous.entries.remove(&id)?;
        self.previous.bytes = self
            .previous
            .bytes
            .checked_sub(bytes.len() + self.entry_overhead)
            .expect("node-cache byte accounting follows inserted values");
        Some(bytes)
    }

    /// Return the evicted generation for disposal outside the lock.
    fn insert(
        &mut self,
        id: Hash384,
        bytes: Arc<Vec<u8>>,
        entry_limit: usize,
        byte_limit: usize,
    ) -> Option<Generation> {
        let mut aged = None;
        if self.insert_shallow(id, &bytes, &mut aged) {
            return aged;
        }
        self.insert_general(id, bytes, entry_limit, byte_limit)
    }

    /// Adds to the generations only, also a node close to a root.
    fn insert_general(
        &mut self,
        id: Hash384,
        bytes: Arc<Vec<u8>>,
        entry_limit: usize,
        byte_limit: usize,
    ) -> Option<Generation> {
        let overhead = self.entry_overhead;
        let bytes_len = bytes.len() + overhead;
        if bytes_len > byte_limit {
            return None;
        }

        let existing_len = self
            .current
            .entries
            .get(&id)
            .map_or(0, |existing| existing.len() + overhead);
        let next_bytes = self
            .current
            .bytes
            .checked_sub(existing_len)
            .and_then(|used| used.checked_add(bytes_len));
        let needs_turnover = !self.current.entries.contains_key(&id)
            && (self.current.entries.len() >= entry_limit
                || next_bytes.is_none_or(|used| used > byte_limit));
        let aged = needs_turnover.then(|| {
            let fresh = Generation::sized_like(&self.current);
            let full = std::mem::replace(&mut self.current, fresh);
            std::mem::replace(&mut self.previous, full)
        });

        let existing_len = self
            .current
            .entries
            .get(&id)
            .map_or(0, |existing| existing.len() + overhead);
        let Some(next_bytes) = self
            .current
            .bytes
            .checked_sub(existing_len)
            .and_then(|used| used.checked_add(bytes_len))
        else {
            return aged;
        };
        if next_bytes > byte_limit {
            return aged;
        }

        self.current.entries.insert(id, bytes);
        self.current.bytes = next_bytes;
        aged
    }
}
