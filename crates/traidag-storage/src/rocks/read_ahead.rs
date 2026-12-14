//! Parallelize node reads for a snapshot walk. The walk checks each node in its
//! original order.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use tenrai_primitives::Hash384;
use tenrai_traidag::patricia::walk::{WalkPlace, nodes_below};
use tenrai_traidag::patricia::{
    Child, KEY_BYTES, Key, MapError, MapValue, NodeReader, PatriciaConfig, WalkError, WalkLimits,
    WalkStats, visit_leaves,
};

use super::{StateHistoryPin, TraiDagStore, finalized_state::StateNodeScanReader};

/// Far more readers would only queue at the disk, and the node has other work.
const MAX_READERS: usize = 8;
/// What may wait for the walk. It only has to outrun the readers, not to hold a part of the map.
const MAX_READY_BYTES: usize = 32 << 20;
/// Readers that filled what may wait go on once the walk has taken half of it, not after every
/// node it takes, so a reader is woken when there is work for it rather than for each node.
const RESUME_READY_BYTES: usize = MAX_READY_BYTES / 2;

#[derive(Default)]
struct Ahead {
    /// Pending reads in traversal order.
    next: BTreeMap<WalkPlace, Hash384>,
    reading: HashSet<Hash384>,
    ready: HashMap<Hash384, Vec<u8>>,
    ready_bytes: usize,
    /// The readers filled what may wait and rest until the walk took half of it.
    full: bool,
    /// Readers waiting for something to read or for room.
    idle: usize,
    /// The node the walk waits for while a reader has it.
    awaited: Option<Hash384>,
    stopped: bool,
}

pub(super) struct ReadAhead<'a, R> {
    config: PatriciaConfig,
    reader: &'a R,
    /// Nodes the walk takes from elsewhere, with everything below them, so no reader reads them.
    elsewhere: Option<&'a (dyn Fn(Hash384) -> bool + Sync)>,
    ahead: Mutex<Ahead>,
    /// Readers wait here for something to read or for room.
    work: Condvar,
    /// The walk waits here for the node a reader has.
    arrived: Condvar,
}

/// Runs `walk` of the map at `root` with a reader that has the nodes ready before it asks. A walk
/// that goes another way, or stops early, costs only the reads made for nothing.
pub(super) fn with_read_ahead<R, T>(
    config: PatriciaConfig,
    root: Hash384,
    reader: &R,
    walk: impl FnOnce(&ReadAhead<'_, R>) -> T,
) -> T
where
    R: NodeReader + Sync,
{
    let readers = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(MAX_READERS);
    with_readers_ahead(config, root, reader, readers, None, walk)
}

/// Runs `walk` as [`with_read_ahead`] does, with `readers` threads, which leave the nodes that
/// `elsewhere` names to the walk. A node it names wrongly the walk reads when it gets there, and
/// the readers go on below it.
pub(super) fn with_readers_ahead<R, T>(
    config: PatriciaConfig,
    root: Hash384,
    reader: &R,
    readers: usize,
    elsewhere: Option<&(dyn Fn(Hash384) -> bool + Sync)>,
    walk: impl FnOnce(&ReadAhead<'_, R>) -> T,
) -> T
where
    R: NodeReader + Sync,
{
    let start = (root != config.empty_root())
        .then_some((([0; KEY_BYTES], 0), root))
        .into_iter()
        .collect();
    with_readers_ahead_from(config, start, reader, readers, elsewhere, walk)
}

/// Start read-ahead from the remaining traversal stack.
pub(super) fn with_readers_ahead_from<R, T>(
    config: PatriciaConfig,
    start: Vec<(WalkPlace, Hash384)>,
    reader: &R,
    readers: usize,
    elsewhere: Option<&(dyn Fn(Hash384) -> bool + Sync)>,
    walk: impl FnOnce(&ReadAhead<'_, R>) -> T,
) -> T
where
    R: NodeReader + Sync,
{
    let readers = if start.is_empty() { 0 } else { readers };
    let ahead = ReadAhead::new(config, start, reader, elsewhere);
    let purpose = tenrai_traidag::read_purpose::read_purpose();
    std::thread::scope(|scope| {
        let stop_at_the_end = StopOnDrop(&ahead);
        let mut started = false;
        for _ in 0..readers {
            let worker = std::thread::Builder::new().spawn_scoped(scope, || {
                tenrai_traidag::read_purpose::set_thread_read_purpose(purpose);
                ahead.read_on();
            });
            if worker.is_err() {
                break;
            }
            started = true;
        }
        if !started {
            ahead.stop();
        }
        let result = walk(&ahead);
        drop(stop_at_the_end);
        result
    })
}

impl TraiDagStore {
    /// Visits every leaf of the map at `root` in one walk of the store, on behalf of what needs a
    /// whole map at once. `kept` holds the state of `root` until the walk reads a view of the
    /// store; then it is let go, so the history goes at the node's pace while the walk lasts.
    pub fn visit_whole_map_leaves<E>(
        &self,
        config: PatriciaConfig,
        root: Child,
        limits: WalkLimits,
        kept: StateHistoryPin<'_>,
        visit: impl FnMut(Key, &MapValue) -> Result<(), E>,
    ) -> Result<WalkStats, WalkError<E>> {
        let view = self.read_view();
        drop(kept);
        let reader = StateNodeScanReader {
            store: self,
            view: Some(&view),
            paced: true,
            stop: None,
        };
        with_read_ahead(config, root.hash, &reader, |ahead| {
            visit_leaves(config, ahead, root, limits, visit)
        })
    }
}

/// Also on the way out of a panic, or the scope would wait for readers that wait for the walk.
struct StopOnDrop<'a, 'r, R>(&'a ReadAhead<'r, R>);

impl<R> Drop for StopOnDrop<'_, '_, R> {
    fn drop(&mut self) {
        self.0.stop();
    }
}

impl Ahead {
    fn keep_ready(&mut self, id: Hash384, bytes: Vec<u8>) {
        self.ready_bytes += bytes.len();
        if let Some(replaced) = self.ready.insert(id, bytes) {
            self.ready_bytes -= replaced.len();
        }
        self.full |= self.ready_bytes >= MAX_READY_BYTES;
    }

    /// The node the walk asks for, if it is ready, and whether the readers that rest go on now.
    fn take_ready(&mut self, id: Hash384) -> Option<(Vec<u8>, bool)> {
        let bytes = self.ready.remove(&id)?;
        self.ready_bytes -= bytes.len();
        let resume = self.full && self.ready_bytes < RESUME_READY_BYTES;
        self.full &= !resume;
        Some((bytes, resume))
    }

    /// Takes the walk's node out of what is still to read, so no reader reads it as well, and
    /// returns where it sits if that is known.
    fn dequeue(&mut self, id: Hash384, place: Option<WalkPlace>) -> Option<WalkPlace> {
        let place = match place {
            Some(place) => (self.next.get(&place) == Some(&id)).then_some(place),
            // Callers that do not say where seldom ask; the walks always say.
            None => self
                .next
                .iter()
                .find(|(_, next)| **next == id)
                .map(|(place, _)| *place),
        };
        if let Some(place) = place {
            self.next.remove(&place);
        }
        place
    }

    /// Adds what lies below a node the walk read itself, but for what a reader has already;
    /// how many it added.
    fn queue_below(&mut self, below: Vec<(WalkPlace, Hash384)>) -> usize {
        let mut added = 0;
        for (place, id) in below {
            if !self.reading.contains(&id) && !self.ready.contains_key(&id) {
                added += usize::from(self.next.insert(place, id).is_none());
            }
        }
        added
    }
}

impl<R> ReadAhead<'_, R> {
    fn lock(&self) -> MutexGuard<'_, Ahead> {
        self.ahead.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn stop(&self) {
        self.lock().stopped = true;
        self.work.notify_all();
        self.arrived.notify_all();
    }

    /// Wakes a resting reader for new work, unless the readers rest because they are ahead.
    fn wake_reader(&self, ahead: &Ahead, added: usize) {
        if added > 0 && ahead.idle > 0 && !ahead.full {
            self.work.notify_one();
        }
    }
}

impl<'a, R: NodeReader> ReadAhead<'a, R> {
    fn new(
        config: PatriciaConfig,
        start: Vec<(WalkPlace, Hash384)>,
        reader: &'a R,
        elsewhere: Option<&'a (dyn Fn(Hash384) -> bool + Sync)>,
    ) -> Self {
        let ahead = Ahead {
            next: start.into_iter().collect(),
            ..Ahead::default()
        };
        Self {
            config,
            reader,
            elsewhere,
            ahead: Mutex::new(ahead),
            work: Condvar::new(),
            arrived: Condvar::new(),
        }
    }

    fn read_on(&self) {
        // A reader that dies must not leave the walk waiting for the node it had.
        let _stop_if_this_panics = PanicStop(self);
        // Whole maps are walked beside the node's own work, which goes first.
        tenrai_platform::step_back_this_thread();
        let mut ahead = self.lock();
        loop {
            if ahead.stopped {
                return;
            }
            let Some((place, id)) = (!ahead.full).then(|| ahead.next.pop_first()).flatten() else {
                ahead.idle += 1;
                ahead = self
                    .work
                    .wait(ahead)
                    .unwrap_or_else(PoisonError::into_inner);
                ahead.idle -= 1;
                continue;
            };
            if self.elsewhere.is_some_and(|elsewhere| elsewhere(id)) {
                continue;
            }
            ahead.reading.insert(id);
            drop(ahead);
            let read = self.reader.read_node(id);
            let below = match &read {
                Ok(Some(bytes)) => nodes_below(self.config, id, bytes, place),
                _ => Vec::new(),
            };
            ahead = self.lock();
            ahead.reading.remove(&id);
            // A failed read stays for the walk to meet by itself, with its own error.
            if let Ok(Some(bytes)) = read {
                ahead.keep_ready(id, bytes);
            }
            let added = below.len();
            ahead.next.extend(below);
            if ahead.awaited == Some(id) {
                self.arrived.notify_one();
            }
            // This reader goes on with one of them; another may take the rest.
            self.wake_reader(&ahead, added.saturating_sub(1));
        }
    }

    /// The node `id` for the walk: ready, soon ready, or read here.
    fn read_for_the_walk(
        &self,
        id: Hash384,
        place: Option<WalkPlace>,
    ) -> Result<Option<Vec<u8>>, MapError> {
        let mut ahead = self.lock();
        let queued = loop {
            if let Some((bytes, resume)) = ahead.take_ready(id) {
                drop(ahead);
                if resume {
                    self.work.notify_all();
                }
                return Ok(Some(bytes));
            }
            if ahead.stopped {
                drop(ahead);
                return self.reader.read_node(id);
            }
            if !ahead.reading.contains(&id) {
                // The readers rest, have not come to this node, or leave it to the walk.
                break ahead.dequeue(id, place);
            }
            ahead.awaited = Some(id);
            ahead = self
                .arrived
                .wait(ahead)
                .unwrap_or_else(PoisonError::into_inner);
            ahead.awaited = None;
        };
        drop(ahead);
        let read = self.reader.read_node(id)?;
        if let (Some(bytes), Some(place)) = (&read, queued.or(place)) {
            let below = nodes_below(self.config, id, bytes, place);
            let mut ahead = self.lock();
            let added = ahead.queue_below(below);
            self.wake_reader(&ahead, added);
        }
        Ok(read)
    }
}

struct PanicStop<'a, 'r, R>(&'a ReadAhead<'r, R>);

impl<R> Drop for PanicStop<'_, '_, R> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.stop();
        }
    }
}

impl<R: NodeReader> NodeReader for ReadAhead<'_, R> {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        self.read_for_the_walk(id, None)
    }

    fn read_walked_node(&self, id: Hash384, place: WalkPlace) -> Result<Option<Vec<u8>>, MapError> {
        self.read_for_the_walk(id, Some(place))
    }
}

#[cfg(test)]
#[path = "tests/state/read_ahead.rs"]
mod tests;
