use super::{KEY_BITS, Key, MapError, MapValue, Node, NodeReader, PatriciaConfig, key_bit};
use tenrai_primitives::Hash384;

/// One leaf that differs between two roots of the same map.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LeafChange {
    Removed(Key, MapValue),
    Inserted(Key, MapValue),
}

/// A subtree positioned at the bit depth the caller tracks alongside it.
#[derive(Clone)]
enum Shape {
    Empty,
    Stored(Hash384),
    Leaf(Key, MapValue),
    Branch(Hash384, Hash384),
    Tail { end: u16, path: Key, child: Hash384 },
}

/// Walks only where the two roots disagree; shared subtrees are skipped by hash.
pub fn diff_leaves<R: NodeReader>(
    config: PatriciaConfig,
    reader: &R,
    before: Hash384,
    after: Hash384,
    max_nodes: usize,
) -> Result<Vec<LeafChange>, MapError> {
    let mut differ = Differ {
        config,
        reader,
        empty: config.empty_root(),
        budget: max_nodes,
        changes: Vec::new(),
    };
    differ.diff(Shape::Stored(before), Shape::Stored(after), 0)?;
    Ok(differ.changes)
}

struct Differ<'a, R> {
    config: PatriciaConfig,
    reader: &'a R,
    empty: Hash384,
    budget: usize,
    changes: Vec<LeafChange>,
}

impl<R: NodeReader> Differ<'_, R> {
    fn diff(&mut self, before: Shape, after: Shape, depth: u16) -> Result<(), MapError> {
        if let (Shape::Stored(left), Shape::Stored(right)) = (&before, &after)
            && left == right
        {
            return Ok(());
        }
        let before = self.resolve(before, depth)?;
        let after = self.resolve(after, depth)?;
        match (before, after) {
            (Shape::Empty, Shape::Empty) => Ok(()),
            (Shape::Empty, inserted) => self.emit(inserted, depth, false),
            (removed, Shape::Empty) => self.emit(removed, depth, true),
            (Shape::Leaf(left_key, left), Shape::Leaf(right_key, right)) => {
                if left_key != right_key || left != right {
                    self.changes.push(LeafChange::Removed(left_key, left));
                    self.changes.push(LeafChange::Inserted(right_key, right));
                }
                Ok(())
            }
            (
                Shape::Tail {
                    end: left_end,
                    path: left_path,
                    child: left_child,
                },
                Shape::Tail {
                    end: right_end,
                    path: right_path,
                    child: right_child,
                },
            ) => {
                let limit = left_end.min(right_end);
                let mut stop = depth;
                while stop < limit && key_bit(&left_path, stop) == key_bit(&right_path, stop) {
                    stop += 1;
                }
                let left = Shape::Tail {
                    end: left_end,
                    path: left_path,
                    child: left_child,
                };
                let right = Shape::Tail {
                    end: right_end,
                    path: right_path,
                    child: right_child,
                };
                if stop == depth {
                    return self.split_and_diff(left, right, depth);
                }
                self.diff(advance(left, stop), advance(right, stop), stop)
            }
            (left, right) => self.split_and_diff(left, right, depth),
        }
    }

    fn split_and_diff(&mut self, before: Shape, after: Shape, depth: u16) -> Result<(), MapError> {
        if depth >= KEY_BITS {
            return Err(MapError::PathMismatch);
        }
        let (before_zero, before_one) = split(before, depth)?;
        let (after_zero, after_one) = split(after, depth)?;
        self.diff(before_zero, after_zero, depth + 1)?;
        self.diff(before_one, after_one, depth + 1)
    }

    fn resolve(&mut self, shape: Shape, depth: u16) -> Result<Shape, MapError> {
        let Shape::Stored(id) = shape else {
            return Ok(shape);
        };
        if id == self.empty {
            return Ok(Shape::Empty);
        }
        if self.budget == 0 {
            return Err(MapError::ValidationLimit);
        }
        self.budget -= 1;
        let bytes = self.reader.read_node(id)?.ok_or(MapError::MissingNode)?;
        match Node::decode(self.config, id, &bytes)? {
            Node::Leaf {
                key,
                value,
                subtotal,
            } if depth == KEY_BITS => Ok(Shape::Leaf(key, MapValue::new(value, subtotal))),
            Node::Branch {
                depth: node_depth,
                left,
                right,
            } if node_depth == depth => Ok(Shape::Branch(left.hash, right.hash)),
            Node::Extension {
                start,
                length,
                path,
                child,
            } if start == depth => Ok(Shape::Tail {
                end: start + length,
                path,
                child: child.hash,
            }),
            _ => Err(MapError::PathMismatch),
        }
    }

    fn emit(&mut self, shape: Shape, depth: u16, removed: bool) -> Result<(), MapError> {
        let mut pending = vec![(shape, depth)];
        while let Some((shape, depth)) = pending.pop() {
            match self.resolve(shape, depth)? {
                Shape::Empty => {}
                Shape::Leaf(key, value) => self.changes.push(if removed {
                    LeafChange::Removed(key, value)
                } else {
                    LeafChange::Inserted(key, value)
                }),
                Shape::Branch(left, right) => {
                    pending.push((Shape::Stored(right), depth + 1));
                    pending.push((Shape::Stored(left), depth + 1));
                }
                Shape::Tail { end, child, .. } => pending.push((Shape::Stored(child), end)),
                Shape::Stored(_) => unreachable!("resolve never returns a stored shape"),
            }
        }
        Ok(())
    }
}

fn advance(shape: Shape, stop: u16) -> Shape {
    match shape {
        Shape::Tail { end, child, .. } if stop == end => Shape::Stored(child),
        other => other,
    }
}

fn split(shape: Shape, depth: u16) -> Result<(Shape, Shape), MapError> {
    match shape {
        Shape::Empty => Ok((Shape::Empty, Shape::Empty)),
        Shape::Branch(left, right) => Ok((Shape::Stored(left), Shape::Stored(right))),
        Shape::Tail { end, path, child } => {
            let rest = advance(Shape::Tail { end, path, child }, depth + 1);
            if key_bit(&path, depth) {
                Ok((Shape::Empty, rest))
            } else {
                Ok((rest, Shape::Empty))
            }
        }
        Shape::Leaf(..) | Shape::Stored(_) => Err(MapError::PathMismatch),
    }
}
