use super::{
    Child, KEY_BITS, KEY_BYTES, Key, MapError, Node, PatriciaConfig, Removal, branch_hash,
    common_prefix_len, extension_hash, key_bit, leaf_hash, masked_path, set_key_bit,
};
use std::collections::BTreeMap;
use tenrai_primitives::Hash384;

pub struct PatriciaMap {
    pub(super) config: PatriciaConfig,
    pub(super) nodes: BTreeMap<Hash384, Node>,
    pub(super) root: Child,
}

impl PatriciaMap {
    pub fn new(config: PatriciaConfig) -> Self {
        Self {
            config,
            nodes: BTreeMap::new(),
            root: Child::new(config.empty_root(), 0),
        }
    }

    pub const fn config(&self) -> PatriciaConfig {
        self.config
    }

    pub const fn root(&self) -> Hash384 {
        self.root.hash
    }

    pub const fn total(&self) -> u128 {
        self.root.subtotal
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn leaves(&self) -> Result<Vec<(Key, Vec<u8>)>, MapError> {
        let mut out = Vec::new();
        if self.root.hash != self.config.empty_root() {
            self.collect_leaves(self.root.hash, &mut out)?;
        }
        Ok(out)
    }

    fn collect_leaves(
        &self,
        current: Hash384,
        out: &mut Vec<(Key, Vec<u8>)>,
    ) -> Result<(), MapError> {
        match self.nodes.get(&current).ok_or(MapError::MissingNode)? {
            Node::Leaf { key, value, .. } => {
                out.push((*key, value.clone()));
                Ok(())
            }
            Node::Extension { child, .. } => self.collect_leaves(child.hash, out),
            Node::Branch { left, right, .. } => {
                self.collect_leaves(left.hash, out)?;
                self.collect_leaves(right.hash, out)
            }
        }
    }

    pub fn chained_extension_count(&self) -> usize {
        self.nodes
            .values()
            .filter(|node| match node {
                Node::Extension { child, .. } => {
                    matches!(self.nodes.get(&child.hash), Some(Node::Extension { .. }))
                }
                _ => false,
            })
            .count()
    }

    pub fn zero_length_extension_count(&self) -> usize {
        self.nodes
            .values()
            .filter(|node| matches!(node, Node::Extension { length: 0, .. }))
            .count()
    }

    fn stage(&mut self, node: Node) -> Result<Child, MapError> {
        let subtotal = node.subtotal()?;
        let hash = match &node {
            Node::Leaf {
                key,
                value,
                subtotal,
            } => leaf_hash(self.config.domain, key, value, *subtotal),
            Node::Branch { depth, left, right } => {
                branch_hash(self.config.domain, *depth, *left, *right)
            }
            Node::Extension {
                start,
                length,
                path,
                child,
            } => {
                if matches!(self.nodes.get(&child.hash), Some(Node::Extension { .. })) {
                    return Err(MapError::ExtensionChainsExtension);
                }
                extension_hash(self.config.domain, *start, *length, path, *child)?
            }
        };
        self.nodes.insert(hash, node);
        Ok(Child::new(hash, subtotal))
    }

    fn span(&mut self, start: u16, end: u16, path: &Key, child: Child) -> Result<Child, MapError> {
        if start == end {
            return Ok(child);
        }
        if let Some(Node::Extension {
            start: child_start,
            length: child_length,
            path: child_path,
            child: grandchild,
        }) = self.nodes.get(&child.hash).cloned()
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

    pub fn remove(&mut self, key: Key) -> Result<bool, MapError> {
        if self.root.hash == self.config.empty_root() {
            return Ok(false);
        }
        match self.remove_at(self.root.hash, key)? {
            Removal::Missing => Ok(false),
            Removal::Emptied => {
                self.root = Child::new(self.config.empty_root(), 0);
                Ok(true)
            }
            Removal::Replaced(next) => {
                self.root = next;
                Ok(true)
            }
        }
    }

    fn remove_at(&mut self, current: Hash384, key: Key) -> Result<Removal, MapError> {
        let node = self
            .nodes
            .get(&current)
            .cloned()
            .ok_or(MapError::MissingNode)?;
        match node {
            Node::Leaf { key: existing, .. } => {
                if existing == key {
                    Ok(Removal::Emptied)
                } else {
                    Ok(Removal::Missing)
                }
            }
            Node::Extension {
                start,
                length,
                path,
                child,
            } => {
                if common_prefix_len(&path, &key, start).min(length) != length {
                    return Ok(Removal::Missing);
                }
                match self.remove_at(child.hash, key)? {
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
            Node::Branch { depth, left, right } => {
                let takes_right = key_bit(&key, depth);
                let target = if takes_right { right } else { left };
                match self.remove_at(target.hash, key)? {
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

    pub fn put(&mut self, key: Key, value: Vec<u8>, subtotal: u128) -> Result<(), MapError> {
        if value.len() > self.config.max_value_bytes as usize {
            return Err(MapError::ValueTooLarge);
        }
        let leaf = self.stage(Node::Leaf {
            key,
            value,
            subtotal,
        })?;
        self.root = if self.root.hash == self.config.empty_root() {
            self.span(0, KEY_BITS, &key, leaf)?
        } else {
            self.insert_at(self.root.hash, 0, key, leaf)?
        };
        Ok(())
    }

    fn insert_at(
        &mut self,
        current: Hash384,
        _depth: u16,
        key: Key,
        leaf: Child,
    ) -> Result<Child, MapError> {
        let node = self
            .nodes
            .get(&current)
            .cloned()
            .ok_or(MapError::MissingNode)?;
        match node {
            Node::Leaf { key: existing, .. } => {
                if existing == key {
                    return Ok(leaf);
                }
                Err(MapError::MissingNode)
            }
            Node::Branch {
                depth: d,
                left,
                right,
            } => {
                if key_bit(&key, d) {
                    let next = self.descend(right, d + 1, key, leaf)?;
                    self.stage(Node::Branch {
                        depth: d,
                        left,
                        right: next,
                    })
                } else {
                    let next = self.descend(left, d + 1, key, leaf)?;
                    self.stage(Node::Branch {
                        depth: d,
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
}
