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

/// Nodes are content addressed and never deleted, so a hit is always right.
/// Two generations: a full one ages out, entries still in use move back on their next hit.
/// Nodes close to a root stay in the shallow part instead; see `SHALLOW_NODE_DEPTH`.
pub(crate) struct NodeCache {
    generations: Mutex<Generations>,
    entry_limit: usize,
    byte_limit: usize,
    reads: NodeReads,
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

impl NodeCache {
    pub(crate) fn new(entry_limit: usize, byte_limit: usize, entry_overhead: usize) -> Self {
        Self {
            generations: Mutex::new(Generations::new(entry_overhead, 0)),
            entry_limit: entry_limit.div_ceil(2).max(1),
            byte_limit: byte_limit.div_ceil(2).max(1),
            reads: NodeReads::default(),
        }
    }

    /// The same cache with a shallow part of `bytes`, entries counted with their overhead, for
    /// branches and extensions down to `depth`.
    pub(crate) fn with_shallow_part(self, bytes: usize, depth: u16) -> Self {
        if let Ok(mut generations) = self.generations.lock() {
            generations.shallow_limit = bytes;
            generations.shallow_depth = depth;
        }
        self
    }

    /// How deep the nodes the shallow part keeps are.
    pub(crate) fn shallow_depth(&self) -> u16 {
        self.generations
            .lock()
            .map_or(SHALLOW_NODE_DEPTH, |generations| generations.shallow_depth)
    }

    pub(crate) fn get(&self, id: Hash384) -> Option<Arc<Vec<u8>>> {
        let found = self.lookup(id);
        let counter = if found.is_some() {
            &self.reads.hits
        } else {
            &self.reads.misses
        };
        counter.fetch_add(1, Ordering::Relaxed);
        found
    }

    fn lookup(&self, id: Hash384) -> Option<Arc<Vec<u8>>> {
        let mut generations = self.generations.lock().ok()?;
        if let Some(bytes) = generations.shallow.entries.get(&id) {
            return Some(bytes.clone());
        }
        if let Some(bytes) = generations.current.entries.get(&id) {
            return Some(bytes.clone());
        }
        let bytes = generations.take_previous(id)?;
        generations.insert(id, bytes.clone(), self.entry_limit, self.byte_limit);
        Some(bytes)
    }

    /// One read of a missed node from the store, and how long it took.
    pub(crate) fn note_store_read(&self, took: std::time::Duration) {
        self.note_store_reads(1, took);
    }

    pub(crate) fn note_store_reads(&self, count: u64, took: std::time::Duration) {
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
        if let Ok(mut generations) = self.generations.lock() {
            generations.insert(id, bytes, self.entry_limit, self.byte_limit);
        }
    }

    pub(crate) fn put_all<'a>(&self, nodes: impl IntoIterator<Item = (Hash384, &'a [u8])>) {
        if let Ok(mut generations) = self.generations.lock() {
            for (id, bytes) in nodes {
                generations.insert(
                    id,
                    Arc::new(bytes.to_vec()),
                    self.entry_limit,
                    self.byte_limit,
                );
            }
        }
    }

    /// Drops nodes the new head no longer holds from the shallow part, where nothing else ages
    /// them out; the generations age out whatever else they hold.
    pub(crate) fn forget(&self, ids: &[Hash384]) {
        if let Ok(mut generations) = self.generations.lock() {
            let overhead = generations.entry_overhead;
            for id in ids {
                if let Some(bytes) = generations.shallow.entries.remove(id) {
                    generations.shallow.bytes = generations
                        .shallow
                        .bytes
                        .saturating_sub(bytes.len() + overhead);
                }
            }
        }
    }

    /// Whether the shallow part holds the node, where only `forget` drops it.
    #[cfg(test)]
    pub(crate) fn holds_shallow(&self, id: Hash384) -> bool {
        self.generations
            .lock()
            .is_ok_and(|generations| generations.shallow.entries.contains_key(&id))
    }

    /// Empties the cache and gives its shallow part another size and depth.
    #[cfg(test)]
    pub(crate) fn reshape_shallow_for_test(&self, bytes: usize, depth: u16) {
        if let Ok(mut generations) = self.generations.lock() {
            let overhead = generations.entry_overhead;
            *generations = Generations::new(overhead, bytes);
            generations.shallow_depth = depth;
        }
    }

    /// Only tests delete nodes.
    #[cfg(test)]
    pub(crate) fn clear(&self) {
        if let Ok(mut generations) = self.generations.lock() {
            let (overhead, limit, depth) = (
                generations.entry_overhead,
                generations.shallow_limit,
                generations.shallow_depth,
            );
            *generations = Generations::new(overhead, limit);
            generations.shallow_depth = depth;
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.generations
            .lock()
            .map(|generations| {
                generations.current.entries.len()
                    + generations.previous.entries.len()
                    + generations.shallow.entries.len()
            })
            .unwrap_or(0)
    }

    #[cfg(test)]
    pub(crate) fn cached_bytes(&self) -> usize {
        self.generations
            .lock()
            .map(|generations| generations.bytes())
            .unwrap_or(0)
    }

    pub(super) fn try_cached_bytes(&self) -> Option<usize> {
        Some(self.generations.try_lock().ok()?.bytes())
    }

    /// The cache's fill, unless a reader holds it just now.
    pub(super) fn try_state(&self) -> Option<DecodedStateCache> {
        let generations = self.generations.try_lock().ok()?;
        Some(DecodedStateCache {
            shallow_entries: generations.shallow.entries.len(),
            shallow_bytes: generations.shallow.bytes,
            shallow_limit_bytes: generations.shallow_limit,
            shallow_depth: generations.shallow_depth,
            shallow_resets: generations.shallow_resets,
            general_entries: generations.current.entries.len() + generations.previous.entries.len(),
            general_bytes: generations.current.bytes + generations.previous.bytes,
            general_limit_bytes: self.byte_limit.saturating_mul(2),
        })
    }

    /// Bytes the shallow part holds and may hold.
    pub(super) fn shallow_fill(&self) -> Option<(usize, usize)> {
        let generations = self.generations.lock().ok()?;
        Some((generations.shallow.bytes, generations.shallow_limit))
    }

    #[cfg(test)]
    pub(crate) fn shallow_len(&self) -> usize {
        self.generations
            .lock()
            .map(|generations| generations.shallow.entries.len())
            .unwrap_or(0)
    }
}

impl Generations {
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
    fn insert_shallow(&mut self, id: Hash384, bytes: &Arc<Vec<u8>>) -> bool {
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
            self.shallow = Generation::default();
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

    fn insert(&mut self, id: Hash384, bytes: Arc<Vec<u8>>, entry_limit: usize, byte_limit: usize) {
        if self.insert_shallow(id, &bytes) {
            return;
        }
        let overhead = self.entry_overhead;
        let bytes_len = bytes.len() + overhead;
        if bytes_len > byte_limit {
            return;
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
        if needs_turnover {
            self.previous = std::mem::take(&mut self.current);
        }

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
            return;
        };
        if next_bytes > byte_limit {
            return;
        }

        self.current.entries.insert(id, bytes);
        self.current.bytes = next_bytes;
    }
}
