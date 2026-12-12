use super::{
    Child, KEY_BITS, KEY_BYTES, Key, MapError, MapValue, Node, NodeReader, PatriciaConfig, Proof,
    common_prefix_len, key_bit, set_key_bit,
};
use std::{cmp::Ordering, collections::BTreeMap};
use tenrai_primitives::Hash384;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WalkLimits {
    pub max_nodes: usize,
    pub max_leaves: usize,
}

impl WalkLimits {
    pub const fn new(max_nodes: usize, max_leaves: usize) -> Self {
        Self {
            max_nodes,
            max_leaves,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WalkStats {
    node_count: usize,
    leaf_count: usize,
    total: u128,
}

impl WalkStats {
    pub const fn node_count(self) -> usize {
        self.node_count
    }

    pub const fn leaf_count(self) -> usize {
        self.leaf_count
    }

    pub const fn total(self) -> u128 {
        self.total
    }
}

#[derive(Debug)]
pub enum WalkError<E> {
    Map(MapError),
    Visitor(E),
}

pub fn visit_leaves<R, E, F>(
    config: PatriciaConfig,
    reader: &R,
    root: Child,
    limits: WalkLimits,
    mut visit: F,
) -> Result<WalkStats, WalkError<E>>
where
    R: NodeReader,
    F: FnMut(Key, &MapValue) -> Result<(), E>,
{
    traverse(
        config,
        reader,
        root,
        limits,
        |_| Ok(false),
        |_, _| Ok(()),
        |key, value| visit(key, value),
    )
}

pub(crate) fn collect_reachable_nodes<R: NodeReader>(
    config: PatriciaConfig,
    reader: &R,
    root: Child,
    limits: WalkLimits,
) -> Result<Vec<(Hash384, Vec<u8>)>, MapError> {
    let mut nodes = BTreeMap::new();
    visit_reachable_nodes(config, reader, root, limits, |id, bytes| {
        nodes.insert(id, bytes);
        Ok::<(), ()>(())
    })
    .map_err(|error| match error {
        WalkError::Map(error) => error,
        WalkError::Visitor(()) => unreachable!("node collection cannot fail"),
    })?;
    Ok(nodes.into_iter().collect())
}

/// Walks the validated node closure without retaining it in memory.
pub(crate) fn visit_reachable_nodes<R, E, F>(
    config: PatriciaConfig,
    reader: &R,
    root: Child,
    limits: WalkLimits,
    visit: F,
) -> Result<WalkStats, WalkError<E>>
where
    R: NodeReader,
    F: FnMut(Hash384, Vec<u8>) -> Result<(), E>,
{
    traverse(
        config,
        reader,
        root,
        limits,
        |_| Ok(false),
        visit,
        |_, _| Ok::<(), E>(()),
    )
}

/// Walks the nodes below `root` that `known` does not name. A known node stands for everything
/// below it, so the caller must hold the closure of every node it names.
pub(crate) fn visit_unknown_nodes<R, E, K, F>(
    config: PatriciaConfig,
    reader: &R,
    root: Child,
    limits: WalkLimits,
    known: K,
    visit: F,
) -> Result<WalkStats, WalkError<E>>
where
    R: NodeReader,
    K: FnMut(Hash384) -> Result<bool, E>,
    F: FnMut(Hash384, Vec<u8>) -> Result<(), E>,
{
    traverse(config, reader, root, limits, known, visit, |_, _| {
        Ok::<(), E>(())
    })
}

/// Reuse unchanged nodes from an earlier walk. Check each reused node against its
/// expected hash and report how many came from `earlier`.
pub(crate) fn visit_reachable_nodes_beside<R, P, E, F>(
    config: PatriciaConfig,
    reader: &R,
    root: Child,
    limits: WalkLimits,
    earlier: P,
    mut visit: F,
) -> Result<(WalkStats, u64), WalkError<E>>
where
    R: NodeReader,
    P: FnMut() -> Option<(Hash384, Vec<u8>)>,
    F: FnMut(Hash384, Vec<u8>) -> Result<(), E>,
{
    visit_reachable_nodes_beside_from(
        config,
        reader,
        root,
        limits,
        None,
        earlier,
        |id, bytes, _| visit(id, bytes),
    )
}

/// Resume at the marked node and visit the remaining nodes with their restart marks.
pub(crate) fn visit_reachable_nodes_beside_from<R, P, E, F>(
    config: PatriciaConfig,
    reader: &R,
    root: Child,
    limits: WalkLimits,
    from: Option<ResumedWalk>,
    earlier: P,
    mut visit: F,
) -> Result<(WalkStats, u64), WalkError<E>>
where
    R: NodeReader,
    P: FnMut() -> Option<(Hash384, Vec<u8>)>,
    F: FnMut(Hash384, Vec<u8>, &dyn Fn() -> WalkMark) -> Result<(), E>,
{
    let mut walk = match from {
        Some(ResumedWalk {
            walk, mark, bytes, ..
        }) => {
            visit(mark.id, bytes, &|| mark).map_err(WalkError::Visitor)?;
            walk
        }
        None => TreeWalk::new(config, root, limits).map_err(WalkError::Map)?,
    };
    let mut earlier = EarlierWalk::new(config, limits, earlier);
    let mut reused = 0_u64;
    while let Some(id) = walk.next_node().map_err(WalkError::Map)? {
        let position = walk
            .position()
            .ok_or(WalkError::Map(MapError::PathMismatch))?;
        let before = walk.stats;
        let bytes = match earlier.take(id, position) {
            Some(bytes) => {
                reused += 1;
                bytes
            }
            None => reader
                .read_walked_node(id, position)
                .map_err(WalkError::Map)?
                .ok_or(WalkError::Map(MapError::MissingNode))?,
        };
        walk.accept_node(&bytes).map_err(WalkError::Map)?;
        let mark = || WalkMark {
            place: position,
            id,
            nodes_before: before.node_count as u64,
            leaves_before: before.leaf_count as u64,
        };
        visit(id, bytes, &mark).map_err(WalkError::Visitor)?;
    }
    Ok((walk.finish().map_err(WalkError::Map)?, reused))
}

/// Node position and traversal counts before visiting it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WalkMark {
    pub place: WalkPlace,
    pub id: Hash384,
    pub nodes_before: u64,
    pub leaves_before: u64,
}

/// Rebuild the stack from the verified root path. Visit the marked node first.
#[derive(Debug)]
pub struct ResumedWalk {
    root: Child,
    walk: TreeWalk,
    mark: WalkMark,
    bytes: Vec<u8>,
}

impl ResumedWalk {
    pub(crate) fn find<R: NodeReader>(
        config: PatriciaConfig,
        reader: &R,
        root: Child,
        limits: WalkLimits,
        mark: WalkMark,
    ) -> Result<Self, MapError> {
        let counted = |count: u64, limit: usize| {
            usize::try_from(count)
                .ok()
                .filter(|count| *count < limit)
                .ok_or(MapError::ValidationLimit)
        };
        let nodes = counted(mark.nodes_before, limits.max_nodes)?;
        let leaves = counted(mark.leaves_before, limits.max_leaves)?;
        if leaves > nodes {
            return Err(MapError::ValidationLimit);
        }
        let mut walk = TreeWalk::new(config, root, limits)?;
        while let Some(id) = walk.next_node()? {
            let place = walk.position().ok_or(MapError::PathMismatch)?;
            if place == mark.place {
                if id != mark.id {
                    return Err(MapError::PathMismatch);
                }
                let bytes = reader
                    .read_walked_node(id, place)?
                    .ok_or(MapError::MissingNode)?;
                walk.stats.node_count = nodes;
                walk.stats.leaf_count = leaves;
                walk.accept_node(&bytes)?;
                return Ok(Self {
                    root,
                    walk,
                    mark,
                    bytes,
                });
            }
            if leads_to(place, mark.place) {
                let bytes = reader
                    .read_walked_node(id, place)?
                    .ok_or(MapError::MissingNode)?;
                walk.accept_node(&bytes)?;
            } else if place < mark.place {
                // This subtree precedes the restart mark.
                walk.skip_node()?;
            } else {
                return Err(MapError::PathMismatch);
            }
        }
        Err(MapError::PathMismatch)
    }

    pub(crate) const fn root(&self) -> Child {
        self.root
    }

    /// Pending nodes and positions for read-ahead.
    pub fn pending(&self) -> Vec<(WalkPlace, Hash384)> {
        self.walk
            .pending
            .iter()
            .map(|(child, depth, path)| ((*path, *depth), child.hash))
            .collect()
    }
}

/// Check whether this position lies on the root-to-target path.
fn leads_to(place: WalkPlace, target: WalkPlace) -> bool {
    let ((path, depth), (mut target_path, target_depth)) = (place, target);
    if depth >= target_depth {
        return false;
    }
    let whole = usize::from(depth / 8);
    let rest = depth % 8;
    if rest > 0 {
        target_path[whole] &= 0xff_u8 << (8 - rest);
        target_path[whole + 1..].fill(0);
    } else {
        target_path[whole..].fill(0);
    }
    target_path == path
}

/// An earlier walk of a map kept in step with a later one. Walks visit nodes by ascending path
/// and, on one path, top down, so its position only ever moves forward.
struct EarlierWalk<P> {
    config: PatriciaConfig,
    limits: WalkLimits,
    frames: P,
    walk: Option<TreeWalk>,
    next: Option<EarlierNode>,
    ended: bool,
}

struct EarlierNode {
    id: Hash384,
    position: (Key, u16),
    bytes: Vec<u8>,
}

impl<P: FnMut() -> Option<(Hash384, Vec<u8>)>> EarlierWalk<P> {
    fn new(config: PatriciaConfig, limits: WalkLimits, frames: P) -> Self {
        Self {
            config,
            limits,
            frames,
            walk: None,
            next: None,
            ended: false,
        }
    }

    /// The bytes of the node `id` if the earlier walk has it at `wanted`.
    fn take(&mut self, id: Hash384, wanted: (Key, u16)) -> Option<Vec<u8>> {
        loop {
            self.load();
            let node = self.next.as_ref()?;
            match node.position.cmp(&wanted) {
                Ordering::Less => {
                    self.accept_next();
                }
                Ordering::Equal if node.id == id => return self.accept_next(),
                _ => return None,
            }
        }
    }

    fn load(&mut self) {
        if self.ended || self.next.is_some() {
            return;
        }
        self.next = self.next_frame();
        self.ended = self.next.is_none();
    }

    fn next_frame(&mut self) -> Option<EarlierNode> {
        let (id, bytes) = (self.frames)()?;
        if self.walk.is_none() {
            let total = Node::decode(self.config, id, &bytes)
                .ok()?
                .subtotal()
                .ok()?;
            self.walk = Some(TreeWalk::new(self.config, Child::new(id, total), self.limits).ok()?);
        }
        let walk = self.walk.as_mut()?;
        if walk.next_node().ok()? != Some(id) {
            return None;
        }
        Some(EarlierNode {
            id,
            position: walk.position()?,
            bytes,
        })
    }

    /// Passes the next node and the children it brings; a node that fails ends the earlier walk.
    fn accept_next(&mut self) -> Option<Vec<u8>> {
        let node = self.next.take()?;
        let accepted = self.walk.as_mut()?.accept_node(&node.bytes).is_ok();
        self.ended = !accepted;
        accepted.then_some(node.bytes)
    }
}

/// Path and significant bit count used to order nodes during traversal.
pub type WalkPlace = (Key, u16);

/// The nodes directly below the node `id` at `place`, where a walk will meet them, for a reader that
/// goes ahead of a walk. The walk checks all of it again, so bytes that do not decode just have
/// nothing below them.
pub fn nodes_below(
    config: PatriciaConfig,
    id: Hash384,
    bytes: &[u8],
    place: WalkPlace,
) -> Vec<(WalkPlace, Hash384)> {
    let (path, depth) = place;
    match Node::decode(config, id, bytes) {
        Ok(Node::Branch { left, right, .. }) if depth < KEY_BITS => {
            let mut right_path = path;
            set_key_bit(&mut right_path, depth, true);
            vec![
                ((path, depth + 1), left.hash),
                ((right_path, depth + 1), right.hash),
            ]
        }
        Ok(Node::Extension {
            length,
            path: span,
            child,
            ..
        }) => {
            let mut below = path;
            for (bit, spanned) in below.iter_mut().zip(span) {
                *bit |= spanned;
            }
            vec![((below, depth.saturating_add(length)), child.hash)]
        }
        _ => Vec::new(),
    }
}

/// Depth first, so it holds one path of the tree however large the tree is. Every node sits at
/// the path its leaves' keys spell, which reaches each node once: a second way to the same node
/// would have to end at a leaf with two keys.
fn traverse<R, E, K, N, F>(
    config: PatriciaConfig,
    reader: &R,
    root: Child,
    limits: WalkLimits,
    mut known: K,
    mut visit_node: N,
    mut visit_leaf: F,
) -> Result<WalkStats, WalkError<E>>
where
    R: NodeReader,
    K: FnMut(Hash384) -> Result<bool, E>,
    N: FnMut(Hash384, Vec<u8>) -> Result<(), E>,
    F: FnMut(Key, &MapValue) -> Result<(), E>,
{
    let mut walk = TreeWalk::new(config, root, limits).map_err(WalkError::Map)?;
    while let Some(id) = walk.next_node().map_err(WalkError::Map)? {
        if known(id).map_err(WalkError::Visitor)? {
            walk.skip_node().map_err(WalkError::Map)?;
            continue;
        }
        let place = walk
            .position()
            .ok_or(WalkError::Map(MapError::PathMismatch))?;
        let bytes = reader
            .read_walked_node(id, place)
            .map_err(WalkError::Map)?
            .ok_or(WalkError::Map(MapError::MissingNode))?;
        let leaf = walk.accept_node(&bytes).map_err(WalkError::Map)?;
        visit_node(id, bytes).map_err(WalkError::Visitor)?;
        if let Some((key, value)) = leaf {
            visit_leaf(key, &value).map_err(WalkError::Visitor)?;
        }
    }
    walk.finish().map_err(WalkError::Map)
}

/// The checks of one walk of a tree, one node at a time, whatever brings the nodes: a store it
/// reads them from, or a snapshot that must carry them in exactly this order. It needs no memory
/// beyond one path of the tree.
#[derive(Clone, Debug)]
pub(crate) struct TreeWalk {
    config: PatriciaConfig,
    limits: WalkLimits,
    empty: Hash384,
    root_total: u128,
    pending: Vec<(Child, u16, Key)>,
    current: Option<(Child, u16, Key)>,
    stats: WalkStats,
}

impl TreeWalk {
    pub(crate) fn new(
        config: PatriciaConfig,
        root: Child,
        limits: WalkLimits,
    ) -> Result<Self, MapError> {
        if limits.max_nodes == 0 || limits.max_leaves == 0 {
            return Err(MapError::ValidationLimit);
        }
        let empty = config.empty_root();
        let mut pending = Vec::new();
        if root.hash == empty {
            if root.subtotal != 0 {
                return Err(MapError::SubtotalMismatch);
            }
        } else {
            pending.push((root, 0_u16, [0_u8; KEY_BYTES]));
        }
        Ok(Self {
            config,
            limits,
            empty,
            root_total: root.subtotal,
            pending,
            current: None,
            stats: WalkStats::default(),
        })
    }

    /// The node the walk needs next; `None` when it has seen them all. Each answer needs
    /// [`Self::accept_node`] or [`Self::skip_node`] before the next.
    pub(crate) fn next_node(&mut self) -> Result<Option<Hash384>, MapError> {
        let Some(next) = self.pending.pop() else {
            return Ok(None);
        };
        if next.0.hash == self.empty {
            return Err(MapError::PathMismatch);
        }
        self.current = Some(next);
        Ok(Some(next.0.hash))
    }

    /// Current path and its significant bit count.
    pub(crate) fn position(&self) -> Option<(Key, u16)> {
        self.current.map(|(_, depth, path)| (path, depth))
    }

    /// Stands in for the whole subtree below the named node, for a caller that holds it.
    pub(crate) fn skip_node(&mut self) -> Result<(), MapError> {
        let (child, _, _) = self.current.take().ok_or(MapError::PathMismatch)?;
        self.stats.total = self
            .stats
            .total
            .checked_add(child.subtotal)
            .ok_or(MapError::SubtotalOverflow)?;
        Ok(())
    }

    /// Checks the bytes of the named node against all that leads to it, and hands out a leaf.
    pub(crate) fn accept_node(
        &mut self,
        bytes: &[u8],
    ) -> Result<Option<(Key, MapValue)>, MapError> {
        let (child, depth, path) = self.current.take().ok_or(MapError::PathMismatch)?;
        if self.stats.node_count >= self.limits.max_nodes {
            return Err(MapError::ValidationLimit);
        }
        self.stats.node_count += 1;

        let node = Node::decode(self.config, child.hash, bytes)?;
        if node.subtotal()? != child.subtotal {
            return Err(MapError::SubtotalMismatch);
        }
        match node {
            Node::Leaf {
                key,
                value,
                subtotal,
            } => {
                if depth != KEY_BITS || key != path {
                    return Err(MapError::PathMismatch);
                }
                if self.stats.leaf_count >= self.limits.max_leaves {
                    return Err(MapError::ValidationLimit);
                }
                self.stats.total = self
                    .stats
                    .total
                    .checked_add(subtotal)
                    .ok_or(MapError::SubtotalOverflow)?;
                self.stats.leaf_count += 1;
                Ok(Some((key, MapValue::new(value, subtotal))))
            }
            Node::Branch {
                depth: node_depth,
                left,
                right,
            } => {
                if node_depth != depth || depth >= KEY_BITS {
                    return Err(MapError::PathMismatch);
                }
                let mut right_path = path;
                set_key_bit(&mut right_path, depth, true);
                self.push((right, depth + 1, right_path))?;
                self.push((left, depth + 1, path))?;
                Ok(None)
            }
            Node::Extension {
                start,
                length,
                path: span,
                child: next,
            } => {
                if start != depth {
                    return Err(MapError::PathMismatch);
                }
                let mut below = path;
                for (bit, spanned) in below.iter_mut().zip(span) {
                    *bit |= spanned;
                }
                self.push((next, start + length, below))?;
                Ok(None)
            }
        }
    }

    /// Ends a walk that has seen every node: the leaves must add up to what the root says.
    pub(crate) fn finish(self) -> Result<WalkStats, MapError> {
        if !self.pending.is_empty() || self.current.is_some() {
            return Err(MapError::MissingNode);
        }
        if self.stats.total != self.root_total {
            return Err(MapError::SubtotalMismatch);
        }
        Ok(self.stats)
    }

    fn push(&mut self, entry: (Child, u16, Key)) -> Result<(), MapError> {
        if self.pending.len() >= self.limits.max_nodes {
            return Err(MapError::ValidationLimit);
        }
        self.pending.push(entry);
        Ok(())
    }
}

pub fn prove<R: NodeReader>(
    config: PatriciaConfig,
    reader: &R,
    root: Hash384,
    key: Key,
) -> Result<Proof, MapError> {
    let mut path = Vec::new();
    let mut current = root;
    let empty = config.empty_root();
    while current != empty {
        let bytes = reader.read_node(current)?.ok_or(MapError::MissingNode)?;
        let node = Node::decode(config, current, &bytes)?;
        path.push(node.clone());
        match node {
            Node::Leaf { .. } => break,
            Node::Branch { depth, left, right } => {
                current = if key_bit(&key, depth) {
                    right.hash
                } else {
                    left.hash
                };
            }
            Node::Extension {
                start,
                length,
                path: span,
                child,
            } => {
                if common_prefix_len(&span, &key, start).min(length) != length {
                    break;
                }
                current = child.hash;
            }
        }
    }
    Ok(Proof::from_path(path))
}

#[cfg(test)]
#[path = "tests/walk.rs"]
mod tests;
