use super::{Built, Link, PatriciaBatch};
use crate::patricia::{
    KEY_BITS, KEY_BYTES, Key, MapError, MapValue, NodeReader, common_prefix_len, key_bit,
    masked_path, set_key_bit,
};

/// Remaining subtree and the value removed from it.
pub(super) enum Removed {
    Missing,
    Emptied(MapValue),
    Replaced(Link, MapValue),
}

/// The path rewrites. Each returns the subtree that replaces the one it was given.
impl<R: NodeReader> PatriciaBatch<'_, R> {
    pub(super) fn span(
        &mut self,
        start: u16,
        end: u16,
        path: &Key,
        child: Link,
    ) -> Result<Link, MapError> {
        if start == end {
            return Ok(child);
        }
        if !self.is_empty(child)
            && let Built::Extension {
                start: child_start,
                length: child_length,
                path: child_path,
                child: grandchild,
            } = self.node(child)?
            && child_start == end
        {
            let mut merged = *path;
            for bit in child_start..child_start + child_length {
                set_key_bit(&mut merged, bit, key_bit(&child_path, bit));
            }
            let length = end - start + child_length;
            return self.build(Built::Extension {
                start,
                length,
                path: masked_path(&merged, start, length),
                child: grandchild,
            });
        }
        self.build(Built::Extension {
            start,
            length: end - start,
            path: masked_path(path, start, end - start),
            child,
        })
    }

    pub(super) fn insert_at(
        &mut self,
        current: Link,
        depth: u16,
        key: Key,
        leaf: Link,
    ) -> Result<Link, MapError> {
        match self.node(current)? {
            Built::Leaf { key: existing, .. } => {
                if existing == key {
                    Ok(leaf)
                } else {
                    Err(MapError::PathMismatch)
                }
            }
            Built::Branch {
                depth: node_depth,
                left,
                right,
            } => {
                if node_depth != depth {
                    return Err(MapError::PathMismatch);
                }
                if key_bit(&key, depth) {
                    let next = self.descend(right, depth + 1, key, leaf)?;
                    self.build(Built::Branch {
                        depth,
                        left,
                        right: next,
                    })
                } else {
                    let next = self.descend(left, depth + 1, key, leaf)?;
                    self.build(Built::Branch {
                        depth,
                        left: next,
                        right,
                    })
                }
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
                let shared = common_prefix_len(&path, &key, start).min(length);
                if shared == length {
                    let next = if start + length == KEY_BITS {
                        leaf
                    } else {
                        self.insert_at(child, start + length, key, leaf)?
                    };
                    return self.span(start, start + length, &path, next);
                }
                let split = start + shared;
                let old_tail = self.span(split + 1, start + length, &path, child)?;
                let new_tail = self.span(split + 1, KEY_BITS, &key, leaf)?;
                let branch = if key_bit(&key, split) {
                    self.build(Built::Branch {
                        depth: split,
                        left: old_tail,
                        right: new_tail,
                    })?
                } else {
                    self.build(Built::Branch {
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
        current: Link,
        depth: u16,
        key: Key,
        leaf: Link,
    ) -> Result<Link, MapError> {
        if self.is_empty(current) {
            return self.span(depth, KEY_BITS, &key, leaf);
        }
        self.insert_at(current, depth, key, leaf)
    }

    pub(super) fn remove_at(
        &mut self,
        current: Link,
        depth: u16,
        key: Key,
    ) -> Result<Removed, MapError> {
        if self.is_empty(current) {
            return Ok(Removed::Missing);
        }
        match self.node(current)? {
            Built::Leaf {
                key: existing,
                value,
                subtotal,
            } => {
                if existing != key {
                    return Ok(Removed::Missing);
                }
                self.room_for_change()?;
                Ok(Removed::Emptied(MapValue::new(value, subtotal)))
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
                    return Ok(Removed::Missing);
                }
                match self.remove_at(child, start + length, key)? {
                    Removed::Replaced(next, previous) => Ok(Removed::Replaced(
                        self.span(start, start + length, &path, next)?,
                        previous,
                    )),
                    other => Ok(other),
                }
            }
            Built::Branch {
                depth: node_depth,
                left,
                right,
            } => {
                if node_depth != depth {
                    return Err(MapError::PathMismatch);
                }
                let takes_right = key_bit(&key, depth);
                let target = if takes_right { right } else { left };
                match self.remove_at(target, depth + 1, key)? {
                    Removed::Missing => Ok(Removed::Missing),
                    Removed::Replaced(next, previous) => {
                        let node = if takes_right {
                            Built::Branch {
                                depth,
                                left,
                                right: next,
                            }
                        } else {
                            Built::Branch {
                                depth,
                                left: next,
                                right,
                            }
                        };
                        Ok(Removed::Replaced(self.build(node)?, previous))
                    }
                    Removed::Emptied(previous) => {
                        let survivor = if takes_right { left } else { right };
                        let mut path = [0_u8; KEY_BYTES];
                        set_key_bit(&mut path, depth, !takes_right);
                        Ok(Removed::Replaced(
                            self.span(depth, depth + 1, &path, survivor)?,
                            previous,
                        ))
                    }
                }
            }
        }
    }
}
