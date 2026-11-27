use crate::{
    MAX_SNAPSHOT_FRAME_VALUE_BYTES, SnapshotNamespace,
    anchor_changes::AnchorNodeStore,
    ordered_index::{OrderedIndexError, OrderedIndexNodeReader},
    patricia::{MapError, NodeReader, StateUpdate},
};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
};
use tenrai_primitives::Hash384;
use thiserror::Error;

/// Local limits for materializing one snapshot's authenticated node pool.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SnapshotStateNodeLimits {
    max_nodes: usize,
    max_total_bytes: usize,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum SnapshotStateNodeLimitsError {
    #[error("snapshot state-node limit must be nonzero")]
    ZeroNodes,
    #[error("snapshot state-node byte limit must be nonzero")]
    ZeroBytes,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum SnapshotStateNodeError {
    #[error("snapshot state-node frame is empty or exceeds the frame limit")]
    NodeBytes,
    #[error("snapshot repeats a state-node address")]
    DuplicateNode,
    #[error("snapshot state-node count exceeds the local limit")]
    NodeLimit,
    #[error("snapshot state-node bytes exceed the local limit")]
    ByteLimit,
    #[error("snapshot state-node byte count overflowed")]
    ByteOverflow,
    #[error("snapshot state-node closure is incomplete or contains unreachable nodes")]
    ClosureMismatch,
}

/// What [`SnapshotStateNodes::into_parts`] hands back, in its order.
pub(crate) type SnapshotStateNodeParts = (
    BTreeMap<Hash384, Vec<u8>>,
    BTreeMap<u64, Vec<u8>>,
    BTreeMap<(SnapshotNamespace, Hash384), Vec<u8>>,
    Vec<(Hash384, Vec<u8>)>,
);

/// An isolated state-node source for one snapshot artifact.
///
/// It never consults durable state, caches, or the network. Typed map readers
/// validate node encodings and content addresses during traversal.
#[derive(Debug)]
pub struct SnapshotStateNodes {
    nodes: BTreeMap<Hash384, Vec<u8>>,
    /// Nodes a walk checked as they arrived, which no later walk has to reach.
    walked: BTreeMap<Hash384, Vec<u8>>,
    /// The rows of the record log by index.
    record_rows: BTreeMap<u64, Vec<u8>>,
    private_recovery_rows: BTreeMap<(SnapshotNamespace, Hash384), Vec<u8>>,
    private_nullifiers: BTreeSet<Hash384>,
    /// The frames of the anchor changes in the order they came in.
    anchor_changes: Vec<(Hash384, Vec<u8>)>,
    /// Nodes of the anchor states rebuilt from those changes.
    anchor_nodes: RefCell<BTreeMap<Hash384, Vec<u8>>>,
    /// The rebuilt nodes no state above them holds, by the height of the cut that released them.
    anchor_released: RefCell<BTreeMap<u64, Vec<Hash384>>>,
    limits: SnapshotStateNodeLimits,
    total_bytes: usize,
    visited: RefCell<BTreeSet<Hash384>>,
}

impl SnapshotStateNodeLimits {
    pub const fn new(
        max_nodes: usize,
        max_total_bytes: usize,
    ) -> Result<Self, SnapshotStateNodeLimitsError> {
        if max_nodes == 0 {
            return Err(SnapshotStateNodeLimitsError::ZeroNodes);
        }
        if max_total_bytes == 0 {
            return Err(SnapshotStateNodeLimitsError::ZeroBytes);
        }
        Ok(Self {
            max_nodes,
            max_total_bytes,
        })
    }

    pub const fn max_nodes(self) -> usize {
        self.max_nodes
    }

    pub const fn max_total_bytes(self) -> usize {
        self.max_total_bytes
    }
}

impl SnapshotStateNodes {
    pub fn empty(limits: SnapshotStateNodeLimits) -> Self {
        Self {
            nodes: BTreeMap::new(),
            walked: BTreeMap::new(),
            record_rows: BTreeMap::new(),
            private_recovery_rows: BTreeMap::new(),
            private_nullifiers: BTreeSet::new(),
            anchor_changes: Vec::new(),
            anchor_nodes: RefCell::new(BTreeMap::new()),
            anchor_released: RefCell::new(BTreeMap::new()),
            limits,
            total_bytes: 0,
            visited: RefCell::new(BTreeSet::new()),
        }
    }

    pub fn new(
        nodes: impl IntoIterator<Item = (Hash384, Vec<u8>)>,
        limits: SnapshotStateNodeLimits,
    ) -> Result<Self, SnapshotStateNodeError> {
        let mut source = Self::empty(limits);
        for (id, bytes) in nodes {
            source.insert(id, &bytes)?;
        }
        Ok(source)
    }

    pub fn insert(&mut self, id: Hash384, bytes: &[u8]) -> Result<(), SnapshotStateNodeError> {
        self.count(bytes)?;
        if self.nodes.contains_key(&id) || self.walked.contains_key(&id) {
            return Err(SnapshotStateNodeError::DuplicateNode);
        }
        self.nodes.insert(id, bytes.to_vec());
        self.total_bytes += bytes.len();
        Ok(())
    }

    /// Takes a node of a map whose walk has checked it, so it needs no closure check.
    pub fn insert_walked(
        &mut self,
        id: Hash384,
        bytes: &[u8],
    ) -> Result<(), SnapshotStateNodeError> {
        self.count(bytes)?;
        if self.nodes.contains_key(&id) || self.walked.contains_key(&id) {
            return Err(SnapshotStateNodeError::DuplicateNode);
        }
        self.walked.insert(id, bytes.to_vec());
        self.total_bytes += bytes.len();
        Ok(())
    }

    fn count(&self, bytes: &[u8]) -> Result<(), SnapshotStateNodeError> {
        if bytes.is_empty() || bytes.len() > MAX_SNAPSHOT_FRAME_VALUE_BYTES {
            return Err(SnapshotStateNodeError::NodeBytes);
        }
        if self.len() == self.limits.max_nodes() {
            return Err(SnapshotStateNodeError::NodeLimit);
        }
        let total_bytes = self
            .total_bytes
            .checked_add(bytes.len())
            .ok_or(SnapshotStateNodeError::ByteOverflow)?;
        if total_bytes > self.limits.max_total_bytes() {
            return Err(SnapshotStateNodeError::ByteLimit);
        }
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.nodes.len() + self.walked.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty() && self.walked.is_empty()
    }

    pub const fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Returns the canonical node pool after its local limits were checked.
    pub fn into_nodes(self) -> BTreeMap<Hash384, Vec<u8>> {
        self.into_parts().0
    }

    /// The nodes, the rows of the record log by index and the anchor change frames.
    pub(crate) fn into_parts(self) -> SnapshotStateNodeParts {
        let mut nodes = self.nodes;
        nodes.extend(self.walked);
        nodes.extend(self.anchor_nodes.into_inner());
        (
            nodes,
            self.record_rows,
            self.private_recovery_rows,
            self.anchor_changes,
        )
    }

    /// Takes the next row of the record log.
    pub fn insert_record_row(&mut self, index: u64, row: &[u8]) {
        self.record_rows.insert(index, row.to_vec());
    }

    /// Takes a compact row; the verifier checks its root and complete prefix.
    pub fn insert_private_recovery_row(
        &mut self,
        namespace: SnapshotNamespace,
        key: Hash384,
        row: &[u8],
    ) -> Result<(), SnapshotStateNodeError> {
        self.count(row)?;
        if self.private_recovery_rows.contains_key(&(namespace, key)) {
            return Err(SnapshotStateNodeError::DuplicateNode);
        }
        if namespace == SnapshotNamespace::PrivateSpendLog {
            let nullifier = Hash384(
                row.try_into()
                    .map_err(|_| SnapshotStateNodeError::NodeBytes)?,
            );
            if !self.private_nullifiers.insert(nullifier) {
                return Err(SnapshotStateNodeError::DuplicateNode);
            }
        }
        self.total_bytes += row.len();
        self.private_recovery_rows
            .insert((namespace, key), row.to_vec());
        Ok(())
    }

    pub fn private_recovery_rows(&self) -> &BTreeMap<(SnapshotNamespace, Hash384), Vec<u8>> {
        &self.private_recovery_rows
    }

    /// Takes the next anchor change frame.
    pub fn insert_anchor_change(&mut self, key: Hash384, value: &[u8]) {
        self.anchor_changes.push((key, value.to_vec()));
    }

    /// The anchor change frames in the order they came in.
    pub fn anchor_changes(&self) -> &[(Hash384, Vec<u8>)] {
        &self.anchor_changes
    }

    /// Hands the anchor change frames over, as a store that rebuilds them elsewhere takes them.
    pub fn with_anchor_changes(mut self, changes: Vec<(Hash384, Vec<u8>)>) -> Self {
        self.anchor_changes = changes;
        self
    }

    /// The nodes the anchor states rebuilt here added.
    pub fn take_anchor_nodes(&self) -> BTreeMap<Hash384, Vec<u8>> {
        std::mem::take(&mut *self.anchor_nodes.borrow_mut())
    }

    /// Of those nodes, the ones no state above them holds, by the height of the cut that
    /// released them.
    pub fn take_anchor_released(&self) -> BTreeMap<u64, Vec<Hash384>> {
        std::mem::take(&mut *self.anchor_released.borrow_mut())
    }

    /// Starts a fresh typed traversal over this immutable artifact.
    pub fn clear_visited(&self) {
        self.visited.borrow_mut().clear();
    }

    /// Requires every node that was not walked on arrival, and only those, to be reachable.
    pub fn require_complete_closure(&self) -> Result<(), SnapshotStateNodeError> {
        let supplied: BTreeSet<_> = self.nodes.keys().copied().collect();
        (*self.visited.borrow() == supplied)
            .then_some(())
            .ok_or(SnapshotStateNodeError::ClosureMismatch)
    }
}

impl NodeReader for SnapshotStateNodes {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        let node = self.nodes.get(&id).cloned();
        if node.is_some() {
            self.visited.borrow_mut().insert(id);
            return Ok(node);
        }
        if let Some(node) = self.walked.get(&id) {
            return Ok(Some(node.clone()));
        }
        Ok(self.anchor_nodes.borrow().get(&id).cloned())
    }
}

impl AnchorNodeStore for SnapshotStateNodes {
    type WriteError = SnapshotStateNodeError;

    fn write_anchor_nodes(
        &self,
        height: u64,
        update: &StateUpdate,
    ) -> Result<(), Self::WriteError> {
        let mut nodes = self.anchor_nodes.borrow_mut();
        let mut released = self.anchor_released.borrow_mut();
        for (id, bytes) in update.nodes() {
            if self.nodes.contains_key(&id)
                || self.walked.contains_key(&id)
                || nodes.contains_key(&id)
            {
                continue;
            }
            nodes.insert(id, bytes.to_vec());
            released.entry(height + 1).or_default().push(id);
        }
        Ok(())
    }
}

impl OrderedIndexNodeReader for SnapshotStateNodes {
    fn read_ordered_index_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, OrderedIndexError> {
        NodeReader::read_node(self, id)
            .map_err(|error| OrderedIndexError::Reader(error.to_string()))
    }
}

#[cfg(test)]
#[path = "tests/snapshot_state_nodes.rs"]
mod tests;
