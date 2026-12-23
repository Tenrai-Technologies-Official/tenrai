use super::{
    Child, KEY_BITS, Key, Node, PatriciaConfig, Proof, branch_hash, common_prefix_len, empty_root,
    extension_hash, key_bit, leaf_hash,
};
use tenrai_primitives::Hash384;

pub fn verify_proof(
    config: PatriciaConfig,
    root: Hash384,
    key: Key,
    expected: Option<&[u8]>,
    proof: &Proof,
) -> bool {
    proven_root(config, key, expected, proof).is_some_and(|proven| proven.hash == root)
}

/// One path binds both children of every branch, so the root total falls out of it.
pub fn proven_root(
    config: PatriciaConfig,
    key: Key,
    expected: Option<&[u8]>,
    proof: &Proof,
) -> Option<Child> {
    let domain = config.domain();
    if expected.is_some_and(|value| value.len() > config.max_value_bytes() as usize) {
        return None;
    }
    if proof.path.is_empty() {
        return expected
            .is_none()
            .then(|| Child::new(empty_root(domain), 0));
    }

    let mut depth = 0_u16;
    let mut absent = false;
    for (index, node) in proof.path.iter().enumerate() {
        let last = index + 1 == proof.path.len();
        match node {
            Node::Leaf {
                key: leaf_key,
                value,
                ..
            } => {
                if !last {
                    return None;
                }
                if *leaf_key == key {
                    if expected != Some(value.as_slice()) {
                        return None;
                    }
                } else {
                    absent = true;
                }
            }
            Node::Branch { depth: d, .. } => {
                if *d != depth || depth >= KEY_BITS || last {
                    return None;
                }
                depth = d + 1;
            }
            Node::Extension {
                start,
                length,
                path,
                ..
            } => {
                let end = start.checked_add(*length)?;
                if *start != depth || *length == 0 || end > KEY_BITS {
                    return None;
                }
                let shared = common_prefix_len(path, &key, *start).min(*length);
                if shared != *length {
                    if !last {
                        return None;
                    }
                    absent = true;
                } else if last {
                    return None;
                }
                depth = end;
            }
        }
    }
    if absent != expected.is_none() {
        return None;
    }

    let mut computed = node_child(domain, proof.path.last()?)?;
    if matches!(proof.path.last(), Some(Node::Branch { .. })) {
        return None;
    }
    for (index, node) in proof.path.iter().enumerate().rev().skip(1) {
        let declared = match node {
            Node::Branch { depth, left, right } => {
                if node_child(domain, &proof.path[index + 1])? != computed {
                    return None;
                }
                if key_bit(&key, *depth) { *right } else { *left }
            }
            Node::Extension { child, .. } => *child,
            Node::Leaf { .. } => return None,
        };
        if declared != computed {
            return None;
        }
        computed = node_child(domain, node)?;
    }
    Some(computed)
}

fn node_child(domain: &[u8], node: &Node) -> Option<Child> {
    let subtotal = node.subtotal().ok()?;
    let hash = match node {
        Node::Leaf {
            key,
            value,
            subtotal,
        } => leaf_hash(domain, key, value, *subtotal),
        Node::Branch { depth, left, right } => branch_hash(domain, *depth, *left, *right),
        Node::Extension {
            start,
            length,
            path,
            child,
        } => extension_hash(domain, *start, *length, path, *child).ok()?,
    };
    Some(Child::new(hash, subtotal))
}
