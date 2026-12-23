use super::{
    Child, KEY_BITS, KEY_BYTES, Key, MapChange, MapError, MapValue, Node, NodeReader,
    OverlayLimits, PatriciaConfig, StateDelta, StateUpdate, common_prefix_len, key_bit,
    masked_path, set_key_bit,
};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use tenrai_primitives::Hash384;

#[derive(Clone)]
struct PendingChange {
    initial: Option<MapValue>,
    current: Option<MapValue>,
}

pub struct PatriciaOverlay<'a, R: NodeReader> {
    config: PatriciaConfig,
    config_id: Hash384,
    reader: &'a R,
    limits: OverlayLimits,
    base_root: Hash384,
    root: Child,
    nodes: BTreeMap<Hash384, Vec<u8>>,
    decoded: RefCell<BTreeMap<Hash384, Node>>,
    durable: RefCell<BTreeSet<Hash384>>,
    changes: BTreeMap<Key, PendingChange>,
}

impl<'a, R: NodeReader> PatriciaOverlay<'a, R> {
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
            root: Child::new(root, 0),
            nodes: BTreeMap::new(),
            decoded: RefCell::new(BTreeMap::new()),
            durable: RefCell::new(BTreeSet::new()),
            changes: BTreeMap::new(),
        }
    }

    fn root_child(&self) -> Result<Child, MapError> {
        if self.root.hash == self.config.empty_root() {
            return Ok(Child::new(self.root.hash, 0));
        }
        Ok(Child::new(
            self.root.hash,
            self.load(self.root.hash)?.subtotal()?,
        ))
    }

    pub const fn base_root(&self) -> Hash384 {
        self.base_root
    }

    pub const fn root(&self) -> Hash384 {
        self.root.hash
    }

    pub fn total(&self) -> Result<u128, MapError> {
        Ok(self.root_child()?.subtotal)
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn new_nodes(&self) -> impl Iterator<Item = (Hash384, &[u8])> {
        self.nodes.iter().map(|(id, bytes)| (*id, bytes.as_slice()))
    }

    pub fn get(&self, key: Key) -> Result<Option<MapValue>, MapError> {
        let mut current = self.root.hash;
        let empty = self.config.empty_root();
        let mut depth = 0_u16;
        loop {
            if current == empty {
                return Ok(None);
            }
            match self.load(current)? {
                Node::Leaf {
                    key: leaf_key,
                    value,
                    subtotal,
                } => {
                    return Ok((leaf_key == key).then(|| MapValue::new(value, subtotal)));
                }
                Node::Branch {
                    depth: node_depth,
                    left,
                    right,
                } => {
                    if node_depth != depth || depth >= KEY_BITS {
                        return Err(MapError::PathMismatch);
                    }
                    current = if key_bit(&key, depth) {
                        right.hash
                    } else {
                        left.hash
                    };
                    depth += 1;
                }
                Node::Extension {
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
                    current = child.hash;
                    depth = start + length;
                }
            }
        }
    }

    pub fn insert(&mut self, key: Key, value: MapValue) -> Result<(), MapError> {
        if self.get(key)?.is_some() {
            return Err(MapError::DuplicateKey);
        }
        self.put(key, value).map(|_| ())
    }

    pub fn put(&mut self, key: Key, value: MapValue) -> Result<Option<MapValue>, MapError> {
        if value.bytes().len() > self.config.max_value_bytes() as usize {
            return Err(MapError::ValueTooLarge);
        }
        self.ensure_change_capacity(key)?;
        let previous = self.get(key)?;
        let leaf = self.stage(Node::Leaf {
            key,
            value: value.bytes().to_vec(),
            subtotal: value.subtotal(),
        })?;
        self.root = if self.root.hash == self.config.empty_root() {
            self.span(0, KEY_BITS, &key, leaf)?
        } else {
            self.insert_at(self.root.hash, 0, key, leaf)?
        };
        self.record_change(key, previous.clone(), Some(value));
        Ok(previous)
    }

    pub fn remove(&mut self, key: Key) -> Result<Option<MapValue>, MapError> {
        let Some(previous) = self.get(key)? else {
            return Ok(None);
        };
        self.ensure_change_capacity(key)?;
        match self.remove_at(self.root.hash, 0, key)? {
            Removal::Missing => return Ok(None),
            Removal::Emptied => self.root = Child::new(self.config.empty_root(), 0),
            Removal::Replaced(next) => self.root = next,
        }
        self.record_change(key, Some(previous.clone()), None);
        Ok(Some(previous))
    }

    pub fn finish(mut self) -> Result<StateUpdate, MapError> {
        self.retain_reachable_nodes()?;
        let total = self.root_child()?.subtotal;
        let changes = self
            .changes
            .into_iter()
            .filter_map(|(key, change)| {
                (change.initial != change.current).then_some(MapChange {
                    key,
                    before: change.initial,
                    after: change.current,
                })
            })
            .collect();
        Ok(StateUpdate {
            config_id: self.config_id,
            base_root: self.base_root,
            root: self.root.hash,
            total,
            nodes: self.nodes,
            delta: StateDelta { changes },
        })
    }

    fn load(&self, id: Hash384) -> Result<Node, MapError> {
        if let Some(node) = self.decoded.borrow().get(&id) {
            return Ok(node.clone());
        }
        let bytes = self.reader.read_node(id)?.ok_or(MapError::MissingNode)?;
        let node = Node::decode(self.config, id, &bytes)?;
        self.decoded.borrow_mut().insert(id, node.clone());
        self.durable.borrow_mut().insert(id);
        Ok(node)
    }

    fn stage(&mut self, node: Node) -> Result<Child, MapError> {
        if self.nodes.len() >= self.limits.max_nodes {
            return Err(MapError::UpdateLimit);
        }
        let subtotal = node.subtotal()?;
        let hash = node.id(self.config)?;
        self.nodes.entry(hash).or_insert_with(|| node.encode());
        self.decoded.borrow_mut().insert(hash, node);
        Ok(Child::new(hash, subtotal))
    }

    fn span(&mut self, start: u16, end: u16, path: &Key, child: Child) -> Result<Child, MapError> {
        if start == end {
            return Ok(child);
        }
        if child.hash != self.config.empty_root()
            && let Node::Extension {
                start: child_start,
                length: child_length,
                path: child_path,
                child: grandchild,
            } = self.load(child.hash)?
            && child_start == end
        {
            let mut merged = *path;
            for bit in child_start..child_start + child_length {
                set_key_bit(&mut merged, bit, key_bit(&child_path, bit));
            }
            let length = end - start + child_length;
            return self.stage(Node::Extension {
                start,
                length,
                path: masked_path(&merged, start, length),
                child: grandchild,
            });
        }
        self.stage(Node::Extension {
            start,
            length: end - start,
            path: masked_path(path, start, end - start),
            child,
        })
    }

    fn insert_at(
        &mut self,
        current: Hash384,
        depth: u16,
        key: Key,
        leaf: Child,
    ) -> Result<Child, MapError> {
        match self.load(current)? {
            Node::Leaf { key: existing, .. } => {
                if existing == key {
                    Ok(leaf)
                } else {
                    Err(MapError::PathMismatch)
                }
            }
            Node::Branch {
                depth: node_depth,
                left,
                right,
            } => {
                if node_depth != depth {
                    return Err(MapError::PathMismatch);
                }
                if key_bit(&key, depth) {
                    let next = self.descend(right, depth + 1, key, leaf)?;
                    self.stage(Node::Branch {
                        depth,
                        left,
                        right: next,
                    })
                } else {
                    let next = self.descend(left, depth + 1, key, leaf)?;
                    self.stage(Node::Branch {
                        depth,
                        left: next,
                        right,
                    })
                }
            }
            Node::Extension {
                start,
                length,
                path,
                child,
            } => {
                if start != depth {
                    return Err(MapError::PathMismatch);
                }
                let shared = common_prefix_len(&path, &key, start).min(length);
                if shared == length {
                    let next = if start + length == KEY_BITS {
                        leaf
                    } else {
                        self.insert_at(child.hash, start + length, key, leaf)?
                    };
                    return self.span(start, start + length, &path, next);
                }
                let split = start + shared;
                let old_tail = self.span(split + 1, start + length, &path, child)?;
                let new_tail = self.span(split + 1, KEY_BITS, &key, leaf)?;
                let branch = if key_bit(&key, split) {
                    self.stage(Node::Branch {
                        depth: split,
                        left: old_tail,
                        right: new_tail,
                    })?
                } else {
                    self.stage(Node::Branch {
                        depth: split,
                        left: new_tail,
                        right: old_tail,
                    })?
                };
                self.span(start, split, &path, branch)
            }
        }
    }

    fn descend(
        &mut self,
        current: Child,
        depth: u16,
        key: Key,
        leaf: Child,
    ) -> Result<Child, MapError> {
        if current.hash == self.config.empty_root() {
            return self.span(depth, KEY_BITS, &key, leaf);
        }
        self.insert_at(current.hash, depth, key, leaf)
    }

    fn remove_at(&mut self, current: Hash384, depth: u16, key: Key) -> Result<Removal, MapError> {
        match self.load(current)? {
            Node::Leaf { key: existing, .. } => Ok(if existing == key {
                Removal::Emptied
            } else {
                Removal::Missing
            }),
            Node::Extension {
                start,
                length,
                path,
                child,
            } => {
                if start != depth {
                    return Err(MapError::PathMismatch);
                }
                if common_prefix_len(&path, &key, start).min(length) != length {
                    return Ok(Removal::Missing);
                }
                match self.remove_at(child.hash, start + length, key)? {
                    Removal::Missing => Ok(Removal::Missing),
                    Removal::Emptied => Ok(Removal::Emptied),
                    Removal::Replaced(next) => Ok(Removal::Replaced(self.span(
                        start,
                        start + length,
                        &path,
                        next,
                    )?)),
                }
            }
            Node::Branch {
                depth: node_depth,
                left,
                right,
            } => {
                if node_depth != depth {
                    return Err(MapError::PathMismatch);
                }
                let takes_right = key_bit(&key, depth);
                let target = if takes_right { right } else { left };
                match self.remove_at(target.hash, depth + 1, key)? {
                    Removal::Missing => Ok(Removal::Missing),
                    Removal::Replaced(next) => {
                        let node = if takes_right {
                            Node::Branch {
                                depth,
                                left,
                                right: next,
                            }
                        } else {
                            Node::Branch {
                                depth,
                                left: next,
                                right,
                            }
                        };
                        Ok(Removal::Replaced(self.stage(node)?))
                    }
                    Removal::Emptied => {
                        let survivor = if takes_right { left } else { right };
                        let mut path = [0_u8; KEY_BYTES];
                        set_key_bit(&mut path, depth, !takes_right);
                        Ok(Removal::Replaced(self.span(
                            depth,
                            depth + 1,
                            &path,
                            survivor,
                        )?))
                    }
                }
            }
        }
    }

    fn ensure_change_capacity(&mut self, key: Key) -> Result<(), MapError> {
        if !self.changes.contains_key(&key) && self.changes.len() >= self.limits.max_changes {
            return Err(MapError::UpdateLimit);
        }
        Ok(())
    }

    fn record_change(&mut self, key: Key, before: Option<MapValue>, after: Option<MapValue>) {
        self.changes
            .entry(key)
            .and_modify(|change| change.current = after.clone())
            .or_insert(PendingChange {
                initial: before,
                current: after,
            });
    }

    fn retain_reachable_nodes(&mut self) -> Result<(), MapError> {
        let mut reachable = BTreeSet::new();
        let mut frontier = vec![self.root.hash];
        let empty = self.config.empty_root();
        while let Some(id) = frontier.pop() {
            if id == empty || !self.nodes.contains_key(&id) || !reachable.insert(id) {
                continue;
            }
            match self.load(id)? {
                Node::Leaf { .. } => {}
                Node::Branch { left, right, .. } => {
                    frontier.push(left.hash);
                    frontier.push(right.hash);
                }
                Node::Extension { child, .. } => frontier.push(child.hash),
            }
        }
        let durable = self.durable.borrow();
        self.nodes
            .retain(|id, _| reachable.contains(id) && !durable.contains(id));
        Ok(())
    }
}

enum Removal {
    Missing,
    Emptied,
    Replaced(Child),
}
