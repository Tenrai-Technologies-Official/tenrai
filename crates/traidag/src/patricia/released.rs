use super::{KEY_BITS, Key, MapError, Node, NodeReader, PatriciaConfig, key_bit};
use tenrai_primitives::Hash384;

/// The stored nodes of `before` that `after` no longer holds: what a change of the map replaced
/// or removed. A node names the depth it sits at and the keys below it, so it has one place in
/// every version of the map, and one found where the two roots differ is in no other place of
/// `after`. Shared subtrees are skipped by hash, so the walk stays on the changed paths.
pub fn released_nodes<R: NodeReader>(
    config: PatriciaConfig,
    reader: &R,
    before: Hash384,
    after: Hash384,
    max_nodes: usize,
) -> Result<Vec<Hash384>, MapError> {
    let mut walk = Release {
        config,
        reader,
        empty: config.empty_root(),
        budget: max_nodes,
        released: Vec::new(),
    };
    walk.compare(Shape::Stored(before), Shape::Stored(after), 0)?;
    Ok(walk.released)
}

/// A subtree positioned at the bit depth the walk tracks alongside it.
#[derive(Clone)]
enum Shape {
    Empty,
    Stored(Hash384),
    Leaf,
    Branch(Hash384, Hash384),
    Tail { end: u16, path: Key, child: Hash384 },
}

struct Release<'a, R> {
    config: PatriciaConfig,
    reader: &'a R,
    empty: Hash384,
    budget: usize,
    released: Vec<Hash384>,
}

impl<R: NodeReader> Release<'_, R> {
    fn compare(&mut self, before: Shape, after: Shape, depth: u16) -> Result<(), MapError> {
        if let (Shape::Stored(left), Shape::Stored(right)) = (&before, &after)
            && left == right
        {
            return Ok(());
        }
        let before = self.resolve(before, depth, true)?;
        if matches!(before, Shape::Empty) {
            return Ok(());
        }
        let after = self.resolve(after, depth, false)?;
        match (before, after) {
            (removed, Shape::Empty) => self.release_all(removed, depth),
            // A leaf sits at the full key depth, where the other side holds a leaf or nothing.
            (Shape::Leaf, _) => Ok(()),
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
                    return self.split_and_compare(left, right, depth);
                }
                self.compare(advance(left, stop), advance(right, stop), stop)
            }
            (left, right) => self.split_and_compare(left, right, depth),
        }
    }

    fn split_and_compare(
        &mut self,
        before: Shape,
        after: Shape,
        depth: u16,
    ) -> Result<(), MapError> {
        if depth >= KEY_BITS {
            return Err(MapError::PathMismatch);
        }
        let (before_zero, before_one) = split(before, depth)?;
        let (after_zero, after_one) = split(after, depth)?;
        self.compare(before_zero, after_zero, depth + 1)?;
        self.compare(before_one, after_one, depth + 1)
    }

    /// Reads a stored node; one of `before` is released, since the two sides differ here.
    fn resolve(&mut self, shape: Shape, depth: u16, released: bool) -> Result<Shape, MapError> {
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
        let shape = match Node::decode(self.config, id, &bytes)? {
            Node::Leaf { .. } if depth == KEY_BITS => Shape::Leaf,
            Node::Branch {
                depth: node_depth,
                left,
                right,
            } if node_depth == depth => Shape::Branch(left.hash, right.hash),
            Node::Extension {
                start,
                length,
                path,
                child,
            } if start == depth => Shape::Tail {
                end: start + length,
                path,
                child: child.hash,
            },
            _ => return Err(MapError::PathMismatch),
        };
        if released {
            self.released.push(id);
        }
        Ok(shape)
    }

    /// Releases a whole subtree `after` does not hold; its own node was released when it was read.
    fn release_all(&mut self, shape: Shape, depth: u16) -> Result<(), MapError> {
        let mut pending = vec![(shape, depth)];
        while let Some((shape, depth)) = pending.pop() {
            match self.resolve(shape, depth, true)? {
                Shape::Empty | Shape::Leaf => {}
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
        Shape::Leaf | Shape::Stored(_) => Err(MapError::PathMismatch),
    }
}
