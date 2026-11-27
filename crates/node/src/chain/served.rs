//! Shared serving index for admitted work and transactions. Reads avoid the
//! engine lock. An entry stays available until eviction or durable installation.

use super::work_pool::AdmittedWork;
use std::collections::HashMap;
use std::sync::{Arc, PoisonError, RwLock};
use tenrai_primitives::Hash384;
use tenrai_traidag::WireTransaction;

/// Readers of one shard never wait for writers of another.
const SHARDS: usize = 16;

#[derive(Default)]
pub(crate) struct ServedIndex {
    works: Shards<Arc<AdmittedWork>>,
    transactions: Shards<Arc<WireTransaction>>,
}

impl ServedIndex {
    pub(crate) fn work(&self, id: &Hash384) -> Option<Arc<AdmittedWork>> {
        self.works.get(id)
    }

    pub(crate) fn transaction(&self, id: &Hash384) -> Option<Arc<WireTransaction>> {
        self.transactions.get(id)
    }

    pub(crate) fn holds_work(&self, id: &Hash384) -> bool {
        self.works.contains(id)
    }

    pub(crate) fn insert_work(&self, id: Hash384, work: Arc<AdmittedWork>) {
        self.works.insert(id, work);
    }

    pub(crate) fn insert_transaction(&self, id: Hash384, transaction: Arc<WireTransaction>) {
        self.transactions.insert(id, transaction);
    }

    /// Entries held: blocks, transactions.
    #[cfg(test)]
    pub(crate) fn len(&self) -> (usize, usize) {
        (self.works.len(), self.transactions.len())
    }
}

/// The index a canonical pool or mempool writes. The copies taken to build a cut get none, so
/// their trial changes never reach it.
#[derive(Default)]
pub(crate) struct ServedHandle(Option<Arc<ServedIndex>>);

impl Clone for ServedHandle {
    fn clone(&self) -> Self {
        Self(None)
    }
}

impl ServedHandle {
    pub(crate) const fn new(index: Arc<ServedIndex>) -> Self {
        Self(Some(index))
    }

    pub(crate) fn insert_work(&self, id: Hash384, work: Arc<AdmittedWork>) {
        if let Some(index) = &self.0 {
            index.works.insert(id, work);
        }
    }

    pub(crate) fn remove_work(&self, id: &Hash384) {
        if let Some(index) = &self.0 {
            index.works.remove(id);
        }
    }

    pub(crate) fn insert_transaction(&self, id: Hash384, transaction: Arc<WireTransaction>) {
        if let Some(index) = &self.0 {
            index.transactions.insert(id, transaction);
        }
    }

    pub(crate) fn remove_transaction(&self, id: &Hash384) {
        if let Some(index) = &self.0 {
            index.transactions.remove(id);
        }
    }
}

struct Shards<T>([RwLock<HashMap<Hash384, T>>; SHARDS]);

impl<T> Default for Shards<T> {
    fn default() -> Self {
        Self(std::array::from_fn(|_| RwLock::new(HashMap::new())))
    }
}

impl<T: Clone> Shards<T> {
    /// IDs are hashes, so their first byte spreads them evenly.
    fn shard(&self, id: &Hash384) -> &RwLock<HashMap<Hash384, T>> {
        &self.0[usize::from(id.0[0]) % SHARDS]
    }

    fn get(&self, id: &Hash384) -> Option<T> {
        self.shard(id)
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
            .cloned()
    }

    fn contains(&self, id: &Hash384) -> bool {
        self.shard(id)
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(id)
    }

    fn insert(&self, id: Hash384, value: T) {
        let replaced = self
            .shard(&id)
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, value);
        drop(replaced);
    }

    /// The removed entry is dropped after the shard is free again, so freeing a large block never
    /// holds readers up.
    fn remove(&self, id: &Hash384) {
        let removed = self
            .shard(id)
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id);
        drop(removed);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.0
            .iter()
            .map(|shard| shard.read().unwrap_or_else(PoisonError::into_inner).len())
            .sum()
    }
}

#[cfg(test)]
#[path = "tests/history/served.rs"]
mod tests;
