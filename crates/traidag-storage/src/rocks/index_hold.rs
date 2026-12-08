//! The nodes and spenders of the last cuts this store installed, held for the address index: while
//! it keeps up with the installs it reads a cut's changes from them instead of from the store.

use super::{LockIndexError, StateNodeReader, TraiDagStore};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use tenrai_primitives::Hash384;
use tenrai_traidag::OutPoint;
use tenrai_traidag::patricia::{MapError, NodeReader};

/// Cuts held at most; an index further behind reads them from the store.
const HELD_CUTS: usize = 8;
/// Bytes of node values held at most; past it the oldest cuts go first.
const HELD_BYTES: usize = 256 << 20;

/// A cut's new state nodes and the ones it replaced, as the install and the node cache share them.
pub(crate) type HeldNodes = HashMap<Hash384, Arc<Vec<u8>>>;

/// Spenders of the inputs a cut applied, by the outpoint they spent.
pub type CutSpenders = BTreeMap<OutPoint, Hash384>;

#[derive(Default)]
pub(crate) struct IndexHold {
    cuts: Mutex<VecDeque<HeldCut>>,
}

struct HeldCut {
    height: u64,
    nodes: Option<Arc<HeldNodes>>,
    bytes: usize,
    spenders: Option<Arc<CutSpenders>>,
}

impl IndexHold {
    pub(crate) fn hold_nodes(&self, height: u64, nodes: HeldNodes) {
        let bytes = nodes
            .values()
            .fold(0usize, |total, bytes| total.saturating_add(bytes.len()));
        if bytes > HELD_BYTES {
            return;
        }
        self.with_cut(height, |cut| {
            cut.nodes = Some(Arc::new(nodes));
            cut.bytes = bytes;
        });
    }

    fn hold_spenders(&self, height: u64, spenders: CutSpenders) {
        self.with_cut(height, |cut| cut.spenders = Some(Arc::new(spenders)));
    }

    fn with_cut(&self, height: u64, change: impl FnOnce(&mut HeldCut)) {
        let mut cuts = self.cuts.lock().unwrap_or_else(PoisonError::into_inner);
        let at = match cuts.iter().position(|cut| cut.height == height) {
            Some(at) => at,
            None => {
                let at = cuts.partition_point(|cut| cut.height < height);
                cuts.insert(
                    at,
                    HeldCut {
                        height,
                        nodes: None,
                        bytes: 0,
                        spenders: None,
                    },
                );
                at
            }
        };
        change(&mut cuts[at]);
        while cuts.len() > HELD_CUTS || cuts.iter().map(|cut| cut.bytes).sum::<usize>() > HELD_BYTES
        {
            cuts.pop_front();
        }
    }

    fn cut<T>(&self, height: u64, part: impl FnOnce(&HeldCut) -> Option<T>) -> Option<T> {
        self.cuts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|cut| cut.height == height)
            .and_then(part)
    }

    fn release_through(&self, height: u64) {
        self.cuts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|cut| cut.height > height);
    }

    #[cfg(test)]
    pub(crate) fn heights(&self) -> Vec<u64> {
        self.cuts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|cut| cut.height)
            .collect()
    }
}

/// State nodes for the address index's reads of one cut: first the nodes held for it, then the
/// store with its node cache.
pub struct HeldStateNodes<'a> {
    held: Option<Arc<HeldNodes>>,
    stored: StateNodeReader<'a>,
    from_memory: AtomicU64,
    from_store: AtomicU64,
}

impl HeldStateNodes<'_> {
    /// Whether nodes are held for the cut.
    pub fn holds_the_cut(&self) -> bool {
        self.held.is_some()
    }

    /// Reads answered from the held nodes and reads that went on to the store.
    pub fn reads(&self) -> (u64, u64) {
        (
            self.from_memory.load(Ordering::Relaxed),
            self.from_store.load(Ordering::Relaxed),
        )
    }
}

impl NodeReader for HeldStateNodes<'_> {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        if let Some(bytes) = self.held.as_ref().and_then(|held| held.get(&id)) {
            self.from_memory.fetch_add(1, Ordering::Relaxed);
            return Ok(Some(bytes.as_ref().clone()));
        }
        self.from_store.fetch_add(1, Ordering::Relaxed);
        NodeReader::read_node(&self.stored, id)
    }
}

impl TraiDagStore {
    /// Turns the address index on or off. While it is off, every read of it is refused rather
    /// than answered from what an earlier run left, and no cut is held for it.
    pub fn set_address_index(&self, on: bool) {
        self.address_index.store(on, Ordering::Release);
        if !on {
            self.index_hold.release_through(u64::MAX);
        }
    }

    pub fn keeps_address_index(&self) -> bool {
        self.address_index.load(Ordering::Acquire)
    }

    pub(super) fn require_address_index(&self) -> Result<(), LockIndexError> {
        self.keeps_address_index()
            .then_some(())
            .ok_or(LockIndexError::Disabled)
    }

    /// Holds who spent what in the cut at `height` for the address index, which otherwise reads
    /// the blocks of that cut again.
    pub fn hold_cut_spenders(&self, height: u64, spenders: CutSpenders) {
        if self.keeps_address_index() {
            self.index_hold.hold_spenders(height, spenders);
        }
    }

    /// The spenders held for the cut at `height`, if any.
    pub fn held_cut_spenders(&self, height: u64) -> Option<Arc<CutSpenders>> {
        self.index_hold.cut(height, |cut| cut.spenders.clone())
    }

    /// Reads state nodes for the address index's look at the cut at `height`.
    pub fn held_state_nodes(&self, height: u64) -> HeldStateNodes<'_> {
        HeldStateNodes {
            held: self.index_hold.cut(height, |cut| cut.nodes.clone()),
            stored: self.state_nodes(),
            from_memory: AtomicU64::new(0),
            from_store: AtomicU64::new(0),
        }
    }

    /// Lets go of what is held for the cuts up to `height`, once the index has them.
    pub fn release_index_hold_through(&self, height: u64) {
        self.index_hold.release_through(height);
    }

    /// The hold the install hands a cut's nodes to, while the index is on.
    pub(super) fn index_hold_for_install(&self) -> Option<Arc<IndexHold>> {
        self.keeps_address_index()
            .then(|| Arc::clone(&self.index_hold))
    }
}

#[cfg(test)]
#[path = "tests/index_hold.rs"]
mod tests;
