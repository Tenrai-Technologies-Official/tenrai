//! Warm the upper trie levels in the decoded state cache.

use super::TraiDagStore;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use tenrai_primitives::Hash384;
use tenrai_traidag::patricia::walk::{WalkPlace, nodes_below};
use tenrai_traidag::patricia::{KEY_BYTES, NodeReader, PatriciaConfig, node_depth};

/// Nodes one read asks the store for at once.
const BATCH: usize = 512;
/// Readers at once: enough for a disk that serves several requests in parallel, few enough
/// that the reads of the node's own work keep a short queue while the preload runs.
const READERS: usize = 4;
/// Subtrees handed out to the readers, from this many on the way down.
const SUBTREES: usize = 256;
/// Leave space for state reads during preload to avoid evicting the shallow cache.
const FILL_PERCENT: usize = 90;
/// What a branch or an extension costs the shallow part at most, with the cache's own overhead.
const NODE_COST: usize = 320;

/// What one preload read.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ShallowPreload {
    pub nodes: u64,
    pub bytes: u64,
    /// Every map was read down to the shallow depth.
    pub complete: bool,
}

type Pending = Vec<(WalkPlace, Hash384)>;

impl TraiDagStore {
    /// Warm the given roots until shutdown or until the cache is nearly full.
    pub fn preload_shallow_trie(
        &self,
        roots: &[(PatriciaConfig, Hash384)],
        stop: &AtomicBool,
    ) -> ShallowPreload {
        let depth = self.nodes().shallow_depth();
        let nodes = AtomicU64::new(0);
        let bytes = AtomicU64::new(0);
        let mut complete = true;
        for (config, root) in roots {
            let mut level: Pending = vec![(([0; KEY_BYTES], 0), *root)];
            // Down to enough subtrees for the readers, one level at a time.
            while !level.is_empty() && level.len() < SUBTREES {
                match self.preload_batch(*config, &level, depth, stop, (&nodes, &bytes)) {
                    Some(below) => level = below,
                    None => return ShallowPreload::ended(&nodes, &bytes, false),
                }
            }
            let queue = Mutex::new(level);
            let ended = AtomicBool::new(false);
            std::thread::scope(|scope| {
                for _ in 0..READERS {
                    scope.spawn(|| {
                        tenrai_traidag::read_purpose::set_thread_read_purpose(
                            tenrai_traidag::read_purpose::ReadPurpose::Preload,
                        );
                        // The node's own work goes first.
                        tenrai_platform::step_back_this_thread();
                        tenrai_platform::yield_disk_this_thread();
                        while let Some(subtree) = next_subtree(&queue) {
                            if !self.preload_subtree(
                                *config,
                                subtree,
                                depth,
                                stop,
                                (&nodes, &bytes),
                            ) {
                                ended.store(true, Ordering::Release);
                                return;
                            }
                        }
                    });
                }
            });
            if ended.load(Ordering::Acquire) {
                complete = false;
                break;
            }
        }
        ShallowPreload::ended(&nodes, &bytes, complete)
    }

    /// Depth first through one subtree, a batch of a level at a time; `false` once it has to end.
    fn preload_subtree(
        &self,
        config: PatriciaConfig,
        subtree: (WalkPlace, Hash384),
        depth: u16,
        stop: &AtomicBool,
        counts: (&AtomicU64, &AtomicU64),
    ) -> bool {
        let mut stack = vec![vec![subtree]];
        while let Some(batch) = stack.pop() {
            let Some(below) = self.preload_batch(config, &batch, depth, stop, counts) else {
                return false;
            };
            stack.extend(below.chunks(BATCH).map(<[_]>::to_vec));
        }
        true
    }

    /// Reads the nodes of `batch` and returns those below them still within `depth`; `None` when the
    /// preload has to end: stopped, or the shallow part nearly full.
    fn preload_batch(
        &self,
        config: PatriciaConfig,
        batch: &[(WalkPlace, Hash384)],
        depth: u16,
        stop: &AtomicBool,
        (nodes, bytes): (&AtomicU64, &AtomicU64),
    ) -> Option<Pending> {
        if stop.load(Ordering::Acquire)
            || self.walks_stopped()
            || !self.nodes().shallow_room_for(
                batch.iter().map(|(_, id)| id),
                NODE_COST,
                FILL_PERCENT,
            )
        {
            return None;
        }
        self.step_aside_for_cuts();
        let ids = batch.iter().map(|(_, id)| *id).collect::<Vec<_>>();
        let read = self.state_nodes().read_nodes(&ids).ok()?;
        let mut below = Vec::new();
        for ((place, id), node) in batch.iter().zip(read) {
            let Some(node) = node else { continue };
            nodes.fetch_add(1, Ordering::Relaxed);
            bytes.fetch_add(node.len() as u64, Ordering::Relaxed);
            if node_depth(&node).is_some_and(|split| split < depth) {
                below.extend(
                    nodes_below(config, *id, &node, *place)
                        .into_iter()
                        .filter(|((_, at), _)| *at <= depth),
                );
            }
        }
        Some(below)
    }
}

impl ShallowPreload {
    fn ended(nodes: &AtomicU64, bytes: &AtomicU64, complete: bool) -> Self {
        Self {
            nodes: nodes.load(Ordering::Relaxed),
            bytes: bytes.load(Ordering::Relaxed),
            complete,
        }
    }
}

fn next_subtree(queue: &Mutex<Pending>) -> Option<(WalkPlace, Hash384)> {
    queue
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .pop()
}

#[cfg(test)]
#[path = "tests/state/shallow_preload.rs"]
mod tests;
