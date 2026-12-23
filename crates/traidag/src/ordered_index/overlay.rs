use super::{
    ORDERED_INDEX_MAX_TREE_DEPTH, ORDERED_INDEX_MAX_UPDATE_NODES,
    ORDERED_INDEX_MAX_UPDATE_OPERATIONS, OrderedIndex, OrderedIndexEntry, OrderedIndexError,
    OrderedIndexNodeReader,
    node::{Node, encoded_key_bit, first_differing_bit, load_node},
};
use std::collections::{BTreeMap, BTreeSet};
use tenrai_primitives::Hash384;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OrderedIndexOverlayLimits {
    pub max_nodes: usize,
    pub max_operations: usize,
}

impl Default for OrderedIndexOverlayLimits {
    fn default() -> Self {
        Self {
            max_nodes: ORDERED_INDEX_MAX_UPDATE_NODES,
            max_operations: ORDERED_INDEX_MAX_UPDATE_OPERATIONS,
        }
    }
}

impl OrderedIndexOverlayLimits {
    pub const fn single() -> Self {
        Self {
            max_nodes: 2_048,
            max_operations: 1,
        }
    }

    pub(crate) fn validate(self) -> Result<(), OrderedIndexError> {
        if self.max_nodes == 0
            || self.max_nodes > ORDERED_INDEX_MAX_UPDATE_NODES
            || self.max_operations == 0
            || self.max_operations > ORDERED_INDEX_MAX_UPDATE_OPERATIONS
        {
            return Err(OrderedIndexError::UpdateLimit);
        }
        Ok(())
    }
}

/// Immutable nodes written while advancing one ordered-index root.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrderedIndexUpdate {
    config_id: Hash384,
    base_root: Hash384,
    root: Hash384,
    pub(crate) nodes: BTreeMap<Hash384, Vec<u8>>,
}

impl OrderedIndexUpdate {
    pub const fn config_id(&self) -> Hash384 {
        self.config_id
    }

    pub const fn base_root(&self) -> Hash384 {
        self.base_root
    }

    pub const fn root(&self) -> Hash384 {
        self.root
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn nodes(&self) -> impl Iterator<Item = (Hash384, &[u8])> {
        self.nodes.iter().map(|(id, bytes)| (*id, bytes.as_slice()))
    }
}

/// Mutable view over immutable nodes. `finish` returns only reachable new nodes.
pub struct OrderedIndexOverlay<'a, R: OrderedIndexNodeReader> {
    index: &'a OrderedIndex,
    reader: &'a R,
    limits: OrderedIndexOverlayLimits,
    base_root: Hash384,
    root: Hash384,
    nodes: BTreeMap<Hash384, Vec<u8>>,
    reused: BTreeMap<Hash384, Vec<u8>>,
    operations: usize,
}

struct InsertContext<'a> {
    key: &'a [u8],
    value: &'a [u8],
    existing_key: &'a [u8],
    split_bit: u16,
}

impl<'a, R: OrderedIndexNodeReader> OrderedIndexOverlay<'a, R> {
    pub(crate) fn new(
        index: &'a OrderedIndex,
        reader: &'a R,
        limits: OrderedIndexOverlayLimits,
    ) -> Self {
        Self {
            index,
            reader,
            limits,
            base_root: index.root(),
            root: index.root(),
            nodes: BTreeMap::new(),
            reused: BTreeMap::new(),
            operations: 0,
        }
    }

    pub const fn base_root(&self) -> Hash384 {
        self.base_root
    }

    pub const fn root(&self) -> Hash384 {
        self.root
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn get(&self, key: &[u8]) -> Result<Option<OrderedIndexEntry>, OrderedIndexError> {
        self.index.check_key(key)?;
        let Some((_, entry)) = self.find_leaf(key)? else {
            return Ok(None);
        };
        Ok((entry.key() == key).then_some(entry))
    }

    pub fn insert(&mut self, key: Vec<u8>, value: Vec<u8>) -> Result<(), OrderedIndexError> {
        self.consume_operation()?;
        self.index.check_key(&key)?;
        self.index.check_value(&value)?;

        if self.root == self.index.empty_root() {
            self.root = self.stage(Node::leaf(self.index, key, value)?)?;
            return Ok(());
        }

        let (_, existing) = self
            .find_leaf(&key)?
            .ok_or(OrderedIndexError::MissingNode)?;
        let split_bit =
            first_differing_bit(existing.key(), &key).ok_or(OrderedIndexError::DuplicateKey)?;
        let context = InsertContext {
            key: &key,
            value: &value,
            existing_key: existing.key(),
            split_bit,
        };
        self.root = self.insert_at(self.root, &context, 0, None)?;
        Ok(())
    }

    pub fn remove(&mut self, key: &[u8]) -> Result<Option<OrderedIndexEntry>, OrderedIndexError> {
        self.consume_operation()?;
        self.index.check_key(key)?;
        if self.root == self.index.empty_root() {
            return Ok(None);
        }
        let (next, removed) = self.remove_at(self.root, key, 0, None)?;
        if let Some(removed) = removed {
            self.root = next.unwrap_or(self.index.empty_root());
            Ok(Some(removed))
        } else {
            Ok(None)
        }
    }

    pub fn finish(mut self) -> Result<OrderedIndexUpdate, OrderedIndexError> {
        self.nodes.append(&mut self.reused);
        self.retain_reachable_nodes()?;
        Ok(OrderedIndexUpdate {
            config_id: self.index.config_id(),
            base_root: self.base_root,
            root: self.root,
            nodes: self.nodes,
        })
    }

    fn consume_operation(&mut self) -> Result<(), OrderedIndexError> {
        if self.operations >= self.limits.max_operations {
            return Err(OrderedIndexError::UpdateLimit);
        }
        // Only a completed operation has a root covering every live path.
        if self.nodes.len() + ORDERED_INDEX_MAX_TREE_DEPTH + 2 > self.limits.max_nodes {
            self.retain_reachable_nodes()?;
        }
        self.operations += 1;
        Ok(())
    }

    fn find_leaf(
        &self,
        key: &[u8],
    ) -> Result<Option<(Hash384, OrderedIndexEntry)>, OrderedIndexError> {
        if self.root == self.index.empty_root() {
            return Ok(None);
        }
        let mut id = self.root;
        let mut previous_bit = None;
        for depth in 0..ORDERED_INDEX_MAX_TREE_DEPTH {
            match self.load(id)? {
                Node::Leaf(entry) => return Ok(Some((id, entry))),
                Node::Branch(branch) => {
                    if previous_bit.is_some_and(|previous| branch.bit <= previous) {
                        return Err(OrderedIndexError::NonCanonicalBranch);
                    }
                    previous_bit = Some(branch.bit);
                    id = if encoded_key_bit(key, branch.bit) {
                        branch.right
                    } else {
                        branch.left
                    };
                }
            }
            if depth + 1 == ORDERED_INDEX_MAX_TREE_DEPTH {
                return Err(OrderedIndexError::TreeDepthLimit);
            }
        }
        Err(OrderedIndexError::TreeDepthLimit)
    }

    fn insert_at(
        &mut self,
        id: Hash384,
        context: &InsertContext<'_>,
        depth: usize,
        previous_bit: Option<u16>,
    ) -> Result<Hash384, OrderedIndexError> {
        if depth >= ORDERED_INDEX_MAX_TREE_DEPTH {
            return Err(OrderedIndexError::TreeDepthLimit);
        }
        match self.load(id)? {
            Node::Leaf(existing) => {
                let actual_split = first_differing_bit(existing.key(), context.key)
                    .ok_or(OrderedIndexError::DuplicateKey)?;
                if actual_split != context.split_bit {
                    return Err(OrderedIndexError::NonCanonicalBranch);
                }
                let inserted = self.stage(Node::leaf(
                    self.index,
                    context.key.to_vec(),
                    context.value.to_vec(),
                )?)?;
                let (left, right) = if encoded_key_bit(context.key, context.split_bit) {
                    (id, inserted)
                } else {
                    (inserted, id)
                };
                self.stage(Node::branch(self.index, context.split_bit, left, right)?)
            }
            Node::Branch(branch) => {
                if previous_bit.is_some_and(|previous| branch.bit <= previous) {
                    return Err(OrderedIndexError::NonCanonicalBranch);
                }
                if context.split_bit < branch.bit {
                    let inserted = self.stage(Node::leaf(
                        self.index,
                        context.key.to_vec(),
                        context.value.to_vec(),
                    )?)?;
                    let existing_on_right =
                        encoded_key_bit(context.existing_key, context.split_bit);
                    if existing_on_right == encoded_key_bit(context.key, context.split_bit) {
                        return Err(OrderedIndexError::NonCanonicalBranch);
                    }
                    let (left, right) = if existing_on_right {
                        (inserted, id)
                    } else {
                        (id, inserted)
                    };
                    return self.stage(Node::branch(self.index, context.split_bit, left, right)?);
                }
                if branch.bit == context.split_bit {
                    return Err(OrderedIndexError::NonCanonicalBranch);
                }
                let on_right = encoded_key_bit(context.key, branch.bit);
                let updated = self.insert_at(
                    if on_right { branch.right } else { branch.left },
                    context,
                    depth + 1,
                    Some(branch.bit),
                )?;
                let (left, right) = if on_right {
                    (branch.left, updated)
                } else {
                    (updated, branch.right)
                };
                self.stage(Node::branch(self.index, branch.bit, left, right)?)
            }
        }
    }

    fn remove_at(
        &mut self,
        id: Hash384,
        key: &[u8],
        depth: usize,
        previous_bit: Option<u16>,
    ) -> Result<(Option<Hash384>, Option<OrderedIndexEntry>), OrderedIndexError> {
        if depth >= ORDERED_INDEX_MAX_TREE_DEPTH {
            return Err(OrderedIndexError::TreeDepthLimit);
        }
        match self.load(id)? {
            Node::Leaf(entry) => {
                if entry.key() == key {
                    Ok((None, Some(entry)))
                } else {
                    Ok((Some(id), None))
                }
            }
            Node::Branch(branch) => {
                if previous_bit.is_some_and(|previous| branch.bit <= previous) {
                    return Err(OrderedIndexError::NonCanonicalBranch);
                }
                let on_right = encoded_key_bit(key, branch.bit);
                let selected = if on_right { branch.right } else { branch.left };
                let other = if on_right { branch.left } else { branch.right };
                let (updated, removed) =
                    self.remove_at(selected, key, depth + 1, Some(branch.bit))?;
                let Some(removed) = removed else {
                    return Ok((Some(id), None));
                };
                let next = match updated {
                    Some(updated) => self.stage(if on_right {
                        Node::branch(self.index, branch.bit, other, updated)?
                    } else {
                        Node::branch(self.index, branch.bit, updated, other)?
                    })?,
                    None => other,
                };
                Ok((Some(next), Some(removed)))
            }
        }
    }

    fn load(&self, id: Hash384) -> Result<Node, OrderedIndexError> {
        if let Some(bytes) = self.nodes.get(&id).or_else(|| self.reused.get(&id)) {
            return Node::decode(self.index, id, bytes);
        }
        load_node(self.index, self.reader, id)
    }

    fn stage(&mut self, node: Node) -> Result<Hash384, OrderedIndexError> {
        let id = node.id(self.index);
        let bytes = node.encode();
        if let Some(existing) = self.nodes.get(&id).or_else(|| self.reused.get(&id)) {
            if existing != &bytes {
                return Err(OrderedIndexError::NodeConflict);
            }
            return Ok(id);
        }
        let over_staged = matches!(&node, Node::Branch(branch)
            if self.nodes.contains_key(&branch.left) || self.nodes.contains_key(&branch.right));
        if !over_staged && let Some(existing) = self.reader.read_ordered_index_node(id)? {
            if existing != bytes {
                return Err(OrderedIndexError::NodeConflict);
            }
            if crate::settlement::work_index(self.index.config()) {
                self.reused.insert(id, bytes);
            }
            return Ok(id);
        }
        if self.nodes.len() >= self.limits.max_nodes {
            return Err(OrderedIndexError::UpdateLimit);
        }
        self.nodes.insert(id, bytes);
        Ok(id)
    }

    fn retain_reachable_nodes(&mut self) -> Result<(), OrderedIndexError> {
        let mut reachable = BTreeSet::new();
        self.collect_reachable_staged(self.root, 0, None, &mut reachable)?;
        self.nodes.retain(|id, _| reachable.contains(id));
        Ok(())
    }

    fn collect_reachable_staged(
        &self,
        id: Hash384,
        depth: usize,
        previous_bit: Option<u16>,
        reachable: &mut BTreeSet<Hash384>,
    ) -> Result<(), OrderedIndexError> {
        if !self.nodes.contains_key(&id) {
            return Ok(());
        }
        if depth >= ORDERED_INDEX_MAX_TREE_DEPTH {
            return Err(OrderedIndexError::TreeDepthLimit);
        }
        if !reachable.insert(id) {
            return Err(OrderedIndexError::RepeatedNode);
        }
        match self.load(id)? {
            Node::Leaf(_) => Ok(()),
            Node::Branch(branch) => {
                if previous_bit.is_some_and(|previous| branch.bit <= previous) {
                    return Err(OrderedIndexError::NonCanonicalBranch);
                }
                self.collect_reachable_staged(branch.left, depth + 1, Some(branch.bit), reachable)?;
                self.collect_reachable_staged(branch.right, depth + 1, Some(branch.bit), reachable)
            }
        }
    }
}
