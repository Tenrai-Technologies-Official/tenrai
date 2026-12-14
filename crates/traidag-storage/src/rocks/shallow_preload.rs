//! Warm the upper trie levels in the decoded state cache.

use super::TraiDagStore;
use super::cut_reads::WalkTurn;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};
use tenrai_primitives::Hash384;
use tenrai_traidag::patricia::walk::{WalkPlace, nodes_below};
use tenrai_traidag::patricia::{KEY_BYTES, NodeReader, PatriciaConfig, node_depth};

/// Nodes one read asks the store for at once.
const BATCH: usize = 512;
/// Nodes one read asks for while a cut reads; the walk turns then let two such reads run.
const BATCH_BESIDE_CUTS: usize = 16;
/// Readers at once: enough for a disk that serves several requests in parallel, few enough
/// that the reads of the node's own work keep a short queue while the preload runs.
const READERS: usize = 4;
/// Subtrees handed out to the readers, from this many on the way down.
const SUBTREES: usize = 256;
/// Leave space for state reads during preload to avoid evicting the shallow cache.
const FILL_PERCENT: usize = 90;
/// What a branch or an extension costs the shallow part at most, with the cache's own overhead.
const NODE_COST: usize = 320;
/// How long the newest roots stay in use: asking for them takes the lock cut installs take.
const NEWEST_FOR: Duration = Duration::from_secs(1);

/// Nodes the preload reads a second at most, over all its readers: the upper levels of a large
/// state in hours, while most of a slow disk's reads stay with the node's own work.
const NODES_PER_SECOND: u64 = 1_000;

/// Spaces the preload's reads to at most a rate. A read that waited for the disk earns no credit,
/// so a slow stretch is never followed by a burst.
struct Pace {
    per_second: u64,
    next: Mutex<Instant>,
}

impl Pace {
    fn new() -> Self {
        let per_second = crate::measurement_text("TENRAI_PRELOAD_NODES_PER_SECOND")
            .and_then(|rate| rate.trim().parse::<u64>().ok())
            .filter(|rate| *rate > 0)
            .unwrap_or(NODES_PER_SECOND);
        Self {
            per_second,
            next: Mutex::new(Instant::now()),
        }
    }

    /// Waits until `nodes` more reads fit in the rate, or the walk is told to stop.
    fn take(&self, nodes: usize, stop: &AtomicBool) {
        let slot = Duration::from_secs_f64(nodes as f64 / self.per_second as f64);
        let start = {
            let mut next = self.next.lock().unwrap_or_else(PoisonError::into_inner);
            let start = (*next).max(Instant::now());
            *next = start + slot;
            start
        };
        while !stop.load(Ordering::Acquire) {
            let now = Instant::now();
            if now >= start {
                return;
            }
            std::thread::sleep((start - now).min(Duration::from_millis(100)));
        }
    }
}

/// What one preload read.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ShallowPreload {
    pub nodes: u64,
    pub bytes: u64,
    /// Nodes the store let go while the walk ran, looked up again in the newest state.
    pub replaced: u64,
    /// Every map was read down to the shallow depth.
    pub complete: bool,
}

/// The roots of the walked maps, in the order the walk got them, as the newest state has them.
pub type NewestRoots<'a> = dyn Fn() -> Option<Vec<Hash384>> + Sync + 'a;

type Pending = Vec<(WalkPlace, Hash384)>;

/// The newest roots, asked for at most once in `NEWEST_FOR`.
struct Newest<'a> {
    ask: &'a NewestRoots<'a>,
    known: Mutex<Option<(Instant, Vec<Hash384>)>>,
}

/// One map's walk.
struct Walk<'a> {
    config: PatriciaConfig,
    /// The map's place among the roots.
    map: usize,
    newest: &'a Newest<'a>,
    depth: u16,
    stop: &'a AtomicBool,
    counts: &'a Counts,
    pace: &'a Pace,
}

#[derive(Default)]
struct Counts {
    nodes: AtomicU64,
    bytes: AtomicU64,
    replaced: AtomicU64,
}

impl TraiDagStore {
    /// Warm the given roots until shutdown or until the cache is nearly full. A walk on a slow
    /// disk can outlast the old states the store keeps: each subtree starts from the newest
    /// state, and a node the store let go meanwhile is looked up there again.
    pub fn preload_shallow_trie(
        &self,
        roots: &[(PatriciaConfig, Hash384)],
        newest: &NewestRoots<'_>,
        stop: &AtomicBool,
    ) -> ShallowPreload {
        let depth = self.nodes().shallow_depth();
        let counts = Counts::default();
        let pace = Pace::new();
        let newest = Newest {
            ask: newest,
            known: Mutex::new(None),
        };
        for (map, (config, root)) in roots.iter().enumerate() {
            if stop.load(Ordering::Acquire) || self.walks_stopped() {
                return counts.ended(false);
            }
            if *root == config.empty_root() {
                continue;
            }
            let walk = Walk {
                config: *config,
                map,
                newest: &newest,
                depth,
                stop,
                counts: &counts,
                pace: &pace,
            };
            let mut level: Pending = vec![(([0; KEY_BYTES], 0), *root)];
            // Down to enough subtrees for the readers, one level at a time.
            while !level.is_empty() && level.len() < SUBTREES {
                match self.preload_batch(&walk, &level) {
                    Some(below) => level = below,
                    None => return counts.ended(false),
                }
            }
            if level.is_empty() {
                continue;
            }
            let queue = Mutex::new(level);
            let ended = AtomicBool::new(false);
            std::thread::scope(|scope| {
                for worker in 0..READERS {
                    let started = std::thread::Builder::new().spawn_scoped(scope, || {
                        tenrai_traidag::read_purpose::set_thread_read_purpose(
                            tenrai_traidag::read_purpose::ReadPurpose::Preload,
                        );
                        // The disk serves the node's own reads first; what this reads is kept.
                        tenrai_platform::step_back_this_thread();
                        tenrai_platform::yield_disk_this_thread();
                        while !ended.load(Ordering::Acquire)
                            && let Some((place, _)) = next_subtree(&queue)
                        {
                            if stop.load(Ordering::Acquire) || self.walks_stopped() {
                                ended.store(true, Ordering::Release);
                                return;
                            }
                            let subtree = match walk
                                .newest_root()
                                .and_then(|root| self.newest_place(&walk, root, place))
                            {
                                Some(Some(subtree)) if subtree.0.1 <= depth => subtree,
                                Some(_) => continue,
                                None => {
                                    ended.store(true, Ordering::Release);
                                    return;
                                }
                            };
                            if !self.preload_subtree(&walk, subtree) {
                                ended.store(true, Ordering::Release);
                                return;
                            }
                        }
                    });
                    if started.is_err() {
                        if worker == 0 {
                            ended.store(true, Ordering::Release);
                        }
                        break;
                    }
                }
            });
            if ended.load(Ordering::Acquire) {
                return counts.ended(false);
            }
        }
        counts.ended(true)
    }

    /// Depth first through one subtree, a batch of a level at a time; `false` once it has to end.
    fn preload_subtree(&self, walk: &Walk<'_>, subtree: (WalkPlace, Hash384)) -> bool {
        let mut stack = vec![vec![subtree]];
        while let Some(batch) = stack.pop() {
            let Some(below) = self.preload_batch(walk, &batch) else {
                return false;
            };
            stack.extend(below.chunks(BATCH).map(<[_]>::to_vec));
        }
        true
    }

    /// Reads the nodes of `batch` and returns those below them still within the depth; `None`
    /// when the preload has to end: stopped, the shallow part nearly full, or a node of the
    /// newest state missing.
    fn preload_batch(&self, walk: &Walk<'_>, batch: &[(WalkPlace, Hash384)]) -> Option<Pending> {
        if walk.stop.load(Ordering::Acquire)
            || self.walks_stopped()
            || !self.nodes().shallow_room_for(
                batch.iter().map(|(_, id)| id),
                NODE_COST,
                FILL_PERCENT,
            )
        {
            return None;
        }
        let ids = batch.iter().map(|(_, id)| *id).collect::<Vec<_>>();
        let read = self.preload_nodes(walk, &ids)?;
        let mut below = Vec::new();
        let mut newest = None;
        for ((place, id), node) in batch.iter().zip(read) {
            let Some(node) = node else {
                // Let go since the walk began: the newest state holds the place, or no key
                // runs through it any more.
                let root = match newest {
                    Some(root) => root,
                    None => *newest.insert(walk.newest_root()?),
                };
                if let Some(found) = self.newest_place(walk, root, *place)? {
                    if found.1 == *id {
                        return None;
                    }
                    walk.counts.replaced.fetch_add(1, Ordering::Relaxed);
                    if found.0.1 <= walk.depth {
                        below.push(found);
                    }
                }
                continue;
            };
            walk.counts.nodes.fetch_add(1, Ordering::Relaxed);
            walk.counts
                .bytes
                .fetch_add(node.len() as u64, Ordering::Relaxed);
            if node_depth(&node).is_some_and(|split| split < walk.depth) {
                below.extend(
                    nodes_below(walk.config, *id, &node, *place)
                        .into_iter()
                        .filter(|((_, at), _)| *at <= walk.depth),
                );
            }
        }
        Some(below)
    }

    /// Reads beside the cuts as a package walk does: the whole batch between cuts, a few nodes
    /// per walk turn while a cut reads. The rate is waited for before a turn is taken, so the
    /// wait holds nothing a cut or another reader could wait for.
    fn preload_nodes(&self, walk: &Walk<'_>, ids: &[Hash384]) -> Option<Vec<Option<Vec<u8>>>> {
        let mut read = Vec::with_capacity(ids.len());
        let mut rest = ids;
        while !rest.is_empty() {
            let wanted = if self.walks_take_turns() {
                BATCH_BESIDE_CUTS.min(rest.len())
            } else {
                rest.len()
            };
            walk.pace.take(wanted, walk.stop);
            if walk.stop.load(Ordering::Acquire) || self.walks_stopped() {
                return None;
            }
            let (turn, take) = self.preload_turn(wanted);
            let (now, later) = rest.split_at(take);
            read.extend(self.state_nodes().read_nodes(now).ok()?);
            drop(turn);
            rest = later;
        }
        Some(read)
    }

    /// A walk turn for up to `wanted` reads and how many it makes: a few while a cut reads, also
    /// one that began after `wanted` was chosen, whose reads not made go back to the rate.
    fn preload_turn(&self, wanted: usize) -> (WalkTurn<'_>, usize) {
        let turn = self.walk_turn_for(wanted);
        let take = if turn.takes_turns() {
            BATCH_BESIDE_CUTS.min(wanted)
        } else {
            wanted
        };
        self.walk_pace.give_back(wanted - take);
        (turn, take)
    }

    /// The node the newest state, under `root`, has at `place` or, past an extension, the first
    /// one below it; `Some(None)` when no key runs through the place, `None` when a node on the
    /// way cannot be read.
    fn newest_place(
        &self,
        walk: &Walk<'_>,
        root: Hash384,
        (path, depth): WalkPlace,
    ) -> Option<Option<(WalkPlace, Hash384)>> {
        if root == walk.config.empty_root() {
            return Some(None);
        }
        let mut at: (WalkPlace, Hash384) = (([0; KEY_BYTES], 0), root);
        while at.0.1 < depth {
            if walk.stop.load(Ordering::Acquire) || self.walks_stopped() {
                return None;
            }
            let node = self
                .state_nodes()
                .read_nodes(&[at.1])
                .ok()?
                .pop()
                .flatten()?;
            match nodes_below(walk.config, at.1, &node, at.0)
                .into_iter()
                .find(|((below, below_depth), _)| same_bits(below, &path, depth.min(*below_depth)))
            {
                Some(next) => at = next,
                None => return Some(None),
            }
        }
        Some(Some(at))
    }
}

impl Walk<'_> {
    fn newest_root(&self) -> Option<Hash384> {
        let mut known = self
            .newest
            .known
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if known
            .as_ref()
            .is_none_or(|(asked, _)| asked.elapsed() >= NEWEST_FOR)
        {
            *known = Some((Instant::now(), (self.newest.ask)()?));
        }
        known.as_ref()?.1.get(self.map).copied()
    }
}

impl Counts {
    fn ended(&self, complete: bool) -> ShallowPreload {
        ShallowPreload {
            nodes: self.nodes.load(Ordering::Relaxed),
            bytes: self.bytes.load(Ordering::Relaxed),
            replaced: self.replaced.load(Ordering::Relaxed),
            complete,
        }
    }
}

/// Whether two key paths agree on their first `bits` bits.
fn same_bits(a: &[u8; KEY_BYTES], b: &[u8; KEY_BYTES], bits: u16) -> bool {
    let bits = usize::from(bits).min(KEY_BYTES * 8);
    let (whole, rest) = (bits / 8, bits % 8);
    a[..whole] == b[..whole] && (rest == 0 || (a[whole] ^ b[whole]) >> (8 - rest) == 0)
}

fn next_subtree(queue: &Mutex<Pending>) -> Option<(WalkPlace, Hash384)> {
    queue.lock().unwrap_or_else(PoisonError::into_inner).pop()
}

#[cfg(test)]
#[path = "tests/state/shallow_preload.rs"]
mod tests;
