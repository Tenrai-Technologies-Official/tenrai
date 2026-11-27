use super::{
    CHILD_BYTES, KEY_BITS, KEY_BYTES, Key, MapError, Node, PatriciaConfig, PatriciaMap, TAG_BRANCH,
    TAG_EXTENSION, TAG_LEAF, common_prefix_len, decode_child, encode_child, key_bit, masked_path,
};

pub const MAX_PROOF_NODES: usize = KEY_BITS as usize + 1;
const PROOF_BRANCH_BYTES: usize = 1 + 2 + CHILD_BYTES * 2;
const PROOF_EXTENSION_BYTES: usize = 1 + 2 + 2 + KEY_BYTES + CHILD_BYTES;
const PROOF_INTERNAL_BYTES: usize = if PROOF_BRANCH_BYTES > PROOF_EXTENSION_BYTES {
    PROOF_BRANCH_BYTES
} else {
    PROOF_EXTENSION_BYTES
};

/// Per-map wire bound: record widths differ by two orders of magnitude.
pub const fn max_proof_bytes(max_value_bytes: usize) -> usize {
    4 + MAX_PROOF_NODES * PROOF_INTERNAL_BYTES + 1 + KEY_BYTES + 4 + max_value_bytes + 16
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Proof {
    pub(super) path: Vec<Node>,
}

impl Proof {
    pub fn encoded_len(&self) -> usize {
        self.path
            .iter()
            .map(|node| match node {
                Node::Leaf { value, .. } => 1 + KEY_BYTES + 4 + value.len() + 16,
                Node::Branch { .. } => PROOF_BRANCH_BYTES,
                Node::Extension { .. } => PROOF_EXTENSION_BYTES,
            })
            .sum()
    }

    pub fn len(&self) -> usize {
        self.path.len()
    }

    pub fn is_empty(&self) -> bool {
        self.path.is_empty()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len() + 4);
        out.extend_from_slice(&(self.path.len() as u32).to_be_bytes());
        for node in &self.path {
            match node {
                Node::Leaf {
                    key,
                    value,
                    subtotal,
                } => {
                    out.push(TAG_LEAF);
                    out.extend_from_slice(key);
                    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
                    out.extend_from_slice(value);
                    out.extend_from_slice(&subtotal.to_be_bytes());
                }
                Node::Branch { depth, left, right } => {
                    out.push(TAG_BRANCH);
                    out.extend_from_slice(&depth.to_be_bytes());
                    encode_child(&mut out, *left);
                    encode_child(&mut out, *right);
                }
                Node::Extension {
                    start,
                    length,
                    path,
                    child,
                } => {
                    out.push(TAG_EXTENSION);
                    out.extend_from_slice(&start.to_be_bytes());
                    out.extend_from_slice(&length.to_be_bytes());
                    out.extend_from_slice(&masked_path(path, *start, *length));
                    encode_child(&mut out, *child);
                }
            }
        }
        out
    }

    pub fn decode(bytes: &[u8], config: PatriciaConfig) -> Result<Self, MapError> {
        let max_value_bytes = config.max_value_bytes() as usize;
        if bytes.len() > config.max_proof_bytes() {
            return Err(MapError::ProofTooLarge);
        }
        if bytes.len() < 4 {
            return Err(MapError::ProofTruncated);
        }
        let count = u32::from_be_bytes(bytes[..4].try_into().expect("checked length")) as usize;
        if count > MAX_PROOF_NODES {
            return Err(MapError::ProofTooLarge);
        }
        let mut path = Vec::with_capacity(count);
        let mut offset = 4;
        for _ in 0..count {
            let tag = *bytes.get(offset).ok_or(MapError::ProofTruncated)?;
            offset += 1;
            match tag {
                TAG_LEAF => {
                    let key: Key = bytes
                        .get(offset..offset + KEY_BYTES)
                        .ok_or(MapError::ProofTruncated)?
                        .try_into()
                        .expect("checked length");
                    offset += KEY_BYTES;
                    let length = u32::from_be_bytes(
                        bytes
                            .get(offset..offset + 4)
                            .ok_or(MapError::ProofTruncated)?
                            .try_into()
                            .expect("checked length"),
                    ) as usize;
                    offset += 4;
                    if length > max_value_bytes {
                        return Err(MapError::ProofTooLarge);
                    }
                    let value = bytes
                        .get(offset..offset + length)
                        .ok_or(MapError::ProofTruncated)?
                        .to_vec();
                    offset += length;
                    let subtotal = u128::from_be_bytes(
                        bytes
                            .get(offset..offset + 16)
                            .ok_or(MapError::ProofTruncated)?
                            .try_into()
                            .expect("checked length"),
                    );
                    offset += 16;
                    path.push(Node::Leaf {
                        key,
                        value,
                        subtotal,
                    });
                }
                TAG_BRANCH => {
                    let raw = bytes
                        .get(offset..offset + 2 + CHILD_BYTES * 2)
                        .ok_or(MapError::ProofTruncated)?;
                    offset += 2 + CHILD_BYTES * 2;
                    path.push(Node::Branch {
                        depth: u16::from_be_bytes(raw[..2].try_into().expect("checked length")),
                        left: decode_child(&raw[2..2 + CHILD_BYTES]),
                        right: decode_child(&raw[2 + CHILD_BYTES..]),
                    });
                }
                TAG_EXTENSION => {
                    let raw = bytes
                        .get(offset..offset + 4 + KEY_BYTES + CHILD_BYTES)
                        .ok_or(MapError::ProofTruncated)?;
                    offset += 4 + KEY_BYTES + CHILD_BYTES;
                    let start = u16::from_be_bytes(raw[..2].try_into().expect("checked length"));
                    let length = u16::from_be_bytes(raw[2..4].try_into().expect("checked length"));
                    if length == 0 {
                        return Err(MapError::ZeroLengthExtension);
                    }
                    if start.checked_add(length).is_none_or(|end| end > KEY_BITS) {
                        return Err(MapError::DepthOutOfRange);
                    }
                    let path_bits: Key = raw[4..4 + KEY_BYTES].try_into().expect("checked length");
                    for bit in 0..KEY_BITS {
                        if (bit < start || bit >= start + length) && key_bit(&path_bits, bit) {
                            return Err(MapError::NonCanonicalPadding);
                        }
                    }
                    path.push(Node::Extension {
                        start,
                        length,
                        path: path_bits,
                        child: decode_child(&raw[4 + KEY_BYTES..]),
                    });
                }
                _ => return Err(MapError::UnknownNodeTag),
            }
        }
        if offset != bytes.len() {
            return Err(MapError::TrailingProofBytes);
        }
        Ok(Self { path })
    }

    pub(super) fn from_path(path: Vec<Node>) -> Self {
        Self { path }
    }

    #[cfg(test)]
    pub(crate) fn path_for_test(&mut self) -> &mut Vec<Node> {
        &mut self.path
    }

    #[cfg(test)]
    pub(crate) fn from_path_for_test(path: Vec<Node>) -> Self {
        Self { path }
    }
}

impl PatriciaMap {
    pub fn prove(&self, key: Key) -> Proof {
        let mut path = Vec::new();
        let mut current = self.root.hash;
        let empty = self.config.empty_root();
        while current != empty {
            let Some(node) = self.nodes.get(&current).cloned() else {
                break;
            };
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
        Proof { path }
    }
}
