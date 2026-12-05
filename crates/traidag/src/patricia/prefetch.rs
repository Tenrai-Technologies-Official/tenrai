use super::{
    KEY_BITS, Key, Node, NodeReader, PatriciaConfig, common_prefix_len, key_bit, masked_path,
};
use std::collections::BTreeSet;
use tenrai_primitives::Hash384;

const MAX_PATHS_PER_BATCH: usize = 128;

struct Path<'a> {
    node: Hash384,
    keys: &'a [Key],
    depth: u16,
    sibling: Option<Hash384>,
}

pub(super) fn change_paths<R: NodeReader>(
    config: PatriciaConfig,
    root: Hash384,
    reader: &R,
    keys: impl IntoIterator<Item = Key>,
) {
    let mut keys = keys.into_iter();
    loop {
        let mut batch: Vec<_> = keys.by_ref().take(MAX_PATHS_PER_BATCH).collect();
        if batch.is_empty() {
            return;
        }
        batch.sort_unstable();
        batch.dedup();
        read_paths(config, root, reader, &batch);
    }
}

fn read_paths<R: NodeReader>(config: PatriciaConfig, root: Hash384, reader: &R, keys: &[Key]) {
    let mut paths = vec![Path {
        node: root,
        keys,
        depth: 0,
        sibling: None,
    }];
    let mut seen = BTreeSet::new();
    let mut rewrite_nodes = BTreeSet::new();
    let mut next = Vec::new();
    while !paths.is_empty() {
        let ids = paths.iter().map(|path| path.node).collect::<Vec<_>>();
        let Ok(nodes) = reader.read_nodes(&ids) else {
            return;
        };
        seen.extend(ids);
        for (path, bytes) in paths.drain(..).zip(nodes) {
            if let Some(bytes) = bytes
                && let Ok(node) = Node::decode(config, path.node, &bytes)
            {
                path.advance(node, &mut next, &mut rewrite_nodes);
            }
        }
        std::mem::swap(&mut paths, &mut next);
    }
    let extra: Vec<_> = rewrite_nodes.difference(&seen).copied().collect();
    if !extra.is_empty() {
        let _ = reader.read_nodes(&extra);
    }
}

impl<'a> Path<'a> {
    fn advance(self, node: Node, next: &mut Vec<Self>, rewrite_nodes: &mut BTreeSet<Hash384>) {
        match node {
            Node::Branch { depth, left, right } if depth == self.depth => {
                let split = self.keys.partition_point(|key| !key_bit(key, depth));
                let (left_keys, right_keys) = self.keys.split_at(split);
                for (keys, child, sibling) in [(left_keys, left, right), (right_keys, right, left)]
                {
                    if !keys.is_empty() {
                        next.push(Self {
                            node: child.hash,
                            keys,
                            depth: depth + 1,
                            sibling: (depth + 1 < KEY_BITS).then_some(sibling.hash),
                        });
                    }
                }
            }
            Node::Extension {
                start,
                length,
                path,
                child,
            } if start == self.depth => {
                let lower = self
                    .keys
                    .partition_point(|key| masked_path(key, start, length) < path);
                let upper = self
                    .keys
                    .partition_point(|key| masked_path(key, start, length) <= path);
                if lower < upper {
                    next.push(Self {
                        node: child.hash,
                        keys: &self.keys[lower..upper],
                        depth: start + length,
                        sibling: self.sibling,
                    });
                } else if self
                    .keys
                    .iter()
                    .any(|key| common_prefix_len(&path, key, start) + 1 < length)
                {
                    rewrite_nodes.insert(child.hash);
                }
            }
            Node::Leaf { key, .. } if self.keys.binary_search(&key).is_ok() => {
                rewrite_nodes.extend(self.sibling);
            }
            _ => {}
        }
    }
}
