mod paths;

use super::{
    Child, KEY_BITS, Key, MapChange, MapError, MapValue, Node, NodeReader, OverlayLimits,
    PatriciaConfig, StateDelta, StateUpdate, common_prefix_len, key_bit,
};
use paths::Removed;
use std::cell::RefCell;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, HashMap};
use tenrai_primitives::Hash384;

/// A subtree: one the store holds, or one built here that has no hash yet.
#[derive(Clone, Copy)]
enum Link {
    Stored(Child),
    Built { index: usize, subtotal: u128 },
}

impl Link {
    const fn subtotal(self) -> u128 {
        match self {
            Self::Stored(child) => child.subtotal,
            Self::Built { subtotal, .. } => subtotal,
        }
    }
}

#[derive(Clone)]
enum Built {
    Leaf {
        key: Key,
        value: Vec<u8>,
        subtotal: u128,
    },
    Branch {
        depth: u16,
        left: Link,
        right: Link,
    },
    Extension {
        start: u16,
        length: u16,
        path: Key,
        child: Link,
    },
}

/// Batch checkpoint used to roll back a failed operation.
#[derive(Clone, Copy)]
pub struct BatchMark {
    root: Link,
    built: usize,
    journal: usize,
}

/// Apply changes in order, checking stored nodes once and hashing changed paths
/// when requested. Failed changes leave the root intact. Limits apply since `begin`.
pub struct PatriciaBatch<'a, R: NodeReader> {
    config: PatriciaConfig,
    config_id: Hash384,
    reader: &'a R,
    limits: OverlayLimits,
    base_root: Hash384,
    empty: Hash384,
    root: Link,
    built: Vec<Built>,
    hashes: RefCell<Vec<Option<Hash384>>>,
    loaded: RefCell<HashMap<Hash384, Node>>,
    journal: Vec<MapChange>,
    step: (usize, usize),
}

impl<R: NodeReader> Clone for PatriciaBatch<'_, R> {
    fn clone(&self) -> Self {
        Self {
            config: self.config,
            config_id: self.config_id,
            reader: self.reader,
            limits: self.limits,
            base_root: self.base_root,
            empty: self.empty,
            root: self.root,
            built: self.built.clone(),
            hashes: self.hashes.clone(),
            loaded: self.loaded.clone(),
            journal: self.journal.clone(),
            step: self.step,
        }
    }
}

impl<'a, R: NodeReader> PatriciaBatch<'a, R> {
    pub(super) fn new(
        config: PatriciaConfig,
        config_id: Hash384,
        root: Hash384,
        reader: &'a R,
        limits: OverlayLimits,
    ) -> Self {
        Self {
            config,
            config_id,
            reader,
            limits,
            base_root: root,
            empty: config.empty_root(),
            root: Link::Stored(Child::new(root, 0)),
            built: Vec::new(),
            hashes: RefCell::new(Vec::new()),
            loaded: RefCell::new(HashMap::new()),
            journal: Vec::new(),
            step: (0, 0),
        }
    }

    pub const fn base_root(&self) -> Hash384 {
        self.base_root
    }

    /// The root after every change so far.
    pub fn root(&self) -> Hash384 {
        self.hash(self.root)
    }

    pub fn total(&self) -> Result<u128, MapError> {
        match self.root {
            Link::Built { subtotal, .. } => Ok(subtotal),
            Link::Stored(child) if child.hash == self.empty => Ok(0),
            Link::Stored(child) => self.load(child.hash)?.subtotal(),
        }
    }

    /// Whether any change was applied and not rolled back.
    pub fn changed(&self) -> bool {
        !self.journal.is_empty()
    }

    /// Starts a step and marks where the map stands.
    pub fn begin(&mut self) -> BatchMark {
        self.step = (self.built.len(), self.journal.len());
        BatchMark {
            root: self.root,
            built: self.built.len(),
            journal: self.journal.len(),
        }
    }

    /// Drops every change since `mark`. Nodes read from the store stay known.
    pub fn rollback(&mut self, mark: BatchMark) {
        self.root = mark.root;
        self.built.truncate(mark.built);
        self.hashes.get_mut().truncate(mark.built);
        self.journal.truncate(mark.journal);
        self.step = (mark.built, mark.journal);
    }

    pub fn get(&self, key: Key) -> Result<Option<MapValue>, MapError> {
        let mut current = self.root;
        let mut depth = 0_u16;
        loop {
            if self.is_empty(current) {
                return Ok(None);
            }
            match self.node(current)? {
                Built::Leaf {
                    key: leaf_key,
                    value,
                    subtotal,
                } => {
                    return Ok((leaf_key == key).then(|| MapValue::new(value, subtotal)));
                }
                Built::Branch {
                    depth: node_depth,
                    left,
                    right,
                } => {
                    if node_depth != depth {
                        return Err(MapError::PathMismatch);
                    }
                    current = if key_bit(&key, depth) { right } else { left };
                    depth += 1;
                }
                Built::Extension {
                    start,
                    length,
                    path,
                    child,
                } => {
                    if start != depth {
                        return Err(MapError::PathMismatch);
                    }
                    if common_prefix_len(&path, &key, start).min(length) != length {
                        return Ok(None);
                    }
                    current = child;
                    depth = start + length;
                }
            }
        }
    }

    pub fn insert(&mut self, key: Key, value: MapValue) -> Result<(), MapError> {
        if self.get(key)?.is_some() {
            return Err(MapError::DuplicateKey);
        }
        if value.bytes().len() > self.config.max_value_bytes() as usize {
            return Err(MapError::ValueTooLarge);
        }
        self.room_for_change()?;
        let leaf = self.build(Built::Leaf {
            key,
            value: value.bytes().to_vec(),
            subtotal: value.subtotal(),
        })?;
        self.root = if self.is_empty(self.root) {
            self.span(0, KEY_BITS, &key, leaf)?
        } else {
            self.insert_at(self.root, 0, key, leaf)?
        };
        self.journal.push(MapChange {
            key,
            before: None,
            after: Some(value),
        });
        Ok(())
    }

    pub fn remove(&mut self, key: Key) -> Result<Option<MapValue>, MapError> {
        let (next, previous) = match self.remove_at(self.root, 0, key)? {
            Removed::Missing => return Ok(None),
            Removed::Emptied(previous) => (Link::Stored(Child::new(self.empty, 0)), previous),
            Removed::Replaced(next, previous) => (next, previous),
        };
        self.root = next;
        self.journal.push(MapChange {
            key,
            before: Some(previous.clone()),
            after: None,
        });
        Ok(Some(previous))
    }

    /// Hashes what changed and returns the nodes the new root reaches and the store lacks.
    pub fn finish(self) -> Result<StateUpdate, MapError> {
        let mut nodes = BTreeMap::new();
        self.collect(self.root, &mut nodes)?;
        let root = self.root();
        let total = self.total()?;

        let mut net: BTreeMap<Key, (Option<MapValue>, Option<MapValue>)> = BTreeMap::new();
        for change in self.journal {
            match net.entry(change.key) {
                Entry::Vacant(entry) => {
                    entry.insert((change.before, change.after));
                }
                Entry::Occupied(mut entry) => entry.get_mut().1 = change.after,
            }
        }
        let changes = net
            .into_iter()
            .filter(|(_, (before, after))| before != after)
            .map(|(key, (before, after))| MapChange { key, before, after })
            .collect();
        Ok(StateUpdate {
            config_id: self.config_id,
            base_root: self.base_root,
            root,
            total,
            nodes,
            delta: StateDelta { changes },
        })
    }

    fn is_empty(&self, link: Link) -> bool {
        matches!(link, Link::Stored(child) if child.hash == self.empty)
    }

    pub(super) fn room_for_change(&self) -> Result<(), MapError> {
        if self.journal.len() - self.step.1 >= self.limits.max_changes {
            return Err(MapError::UpdateLimit);
        }
        Ok(())
    }

    fn load(&self, id: Hash384) -> Result<Node, MapError> {
        if let Some(node) = self.loaded.borrow().get(&id) {
            return Ok(node.clone());
        }
        let bytes = self.reader.read_node(id)?.ok_or(MapError::MissingNode)?;
        let node = Node::decode(self.config, id, &bytes)?;
        self.loaded.borrow_mut().insert(id, node.clone());
        Ok(node)
    }

    fn node(&self, link: Link) -> Result<Built, MapError> {
        let child = match link {
            Link::Built { index, .. } => return Ok(self.built[index].clone()),
            Link::Stored(child) => child,
        };
        Ok(match self.load(child.hash)? {
            Node::Leaf {
                key,
                value,
                subtotal,
            } => Built::Leaf {
                key,
                value,
                subtotal,
            },
            Node::Branch { depth, left, right } => Built::Branch {
                depth,
                left: Link::Stored(left),
                right: Link::Stored(right),
            },
            Node::Extension {
                start,
                length,
                path,
                child,
            } => Built::Extension {
                start,
                length,
                path,
                child: Link::Stored(child),
            },
        })
    }

    /// Takes a node in after the checks its hash would make, so hashing it later cannot fail.
    fn build(&mut self, node: Built) -> Result<Link, MapError> {
        if self.built.len() - self.step.0 >= self.limits.max_nodes {
            return Err(MapError::UpdateLimit);
        }
        let subtotal = match &node {
            Built::Leaf { subtotal, .. } => *subtotal,
            Built::Branch { left, right, .. } => left
                .subtotal()
                .checked_add(right.subtotal())
                .ok_or(MapError::SubtotalOverflow)?,
            Built::Extension {
                start,
                length,
                child,
                ..
            } => {
                if *length == 0 {
                    return Err(MapError::ZeroLengthExtension);
                }
                if start.checked_add(*length).is_none_or(|end| end > KEY_BITS) {
                    return Err(MapError::DepthOutOfRange);
                }
                child.subtotal()
            }
        };
        self.built.push(node);
        self.hashes.get_mut().push(None);
        Ok(Link::Built {
            index: self.built.len() - 1,
            subtotal,
        })
    }

    fn hash(&self, link: Link) -> Hash384 {
        let index = match link {
            Link::Stored(child) => return child.hash,
            Link::Built { index, .. } => index,
        };
        if let Some(hash) = self.hashes.borrow()[index] {
            return hash;
        }
        self.hash_as(index, &self.stored_form(index))
    }

    fn hash_as(&self, index: usize, node: &Node) -> Hash384 {
        if let Some(hash) = self.hashes.borrow()[index] {
            return hash;
        }
        let hash = node
            .id(self.config)
            .expect("a node is checked when it is built");
        self.hashes.borrow_mut()[index] = Some(hash);
        hash
    }

    /// The node as the store will hold it, with its children named by their hashes.
    fn stored_form(&self, index: usize) -> Node {
        let child = |link: Link| Child::new(self.hash(link), link.subtotal());
        match &self.built[index] {
            Built::Leaf {
                key,
                value,
                subtotal,
            } => Node::Leaf {
                key: *key,
                value: value.clone(),
                subtotal: *subtotal,
            },
            Built::Branch { depth, left, right } => Node::Branch {
                depth: *depth,
                left: child(*left),
                right: child(*right),
            },
            Built::Extension {
                start,
                length,
                path,
                child: below,
            } => Node::Extension {
                start: *start,
                length: *length,
                path: *path,
                child: child(*below),
            },
        }
    }

    /// Children first, so each node is put together once, when their hashes are known.
    fn collect(&self, link: Link, nodes: &mut BTreeMap<Hash384, Vec<u8>>) -> Result<(), MapError> {
        let Link::Built { index, .. } = link else {
            return Ok(());
        };
        match &self.built[index] {
            Built::Leaf { .. } => {}
            Built::Branch { left, right, .. } => {
                self.collect(*left, nodes)?;
                self.collect(*right, nodes)?;
            }
            Built::Extension { child, .. } => self.collect(*child, nodes)?,
        }
        let node = self.stored_form(index);
        let id = self.hash_as(index, &node);
        if self.loaded.borrow().contains_key(&id) {
            return Ok(());
        }
        let bytes = node.encode();
        match nodes.entry(id) {
            Entry::Vacant(entry) => {
                entry.insert(bytes);
            }
            Entry::Occupied(entry) if *entry.get() == bytes => {}
            Entry::Occupied(_) => return Err(MapError::NodeConflict),
        }
        Ok(())
    }
}
