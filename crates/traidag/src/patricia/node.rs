use super::{
    CHILD_BYTES, KEY_BITS, KEY_BYTES, Key, MapError, Node, PatriciaConfig, TAG_BRANCH,
    TAG_EXTENSION, TAG_LEAF, branch_hash, decode_child, encode_child, extension_hash, leaf_hash,
    masked_path,
};
use tenrai_primitives::Hash384;

const LEAF_FIXED_BYTES: usize = 1 + KEY_BYTES + 4 + 16;
const BRANCH_BYTES: usize = 1 + 2 + CHILD_BYTES * 2;
const EXTENSION_BYTES: usize = 1 + 2 + 2 + KEY_BYTES + CHILD_BYTES;

/// The depth a branch splits at or an extension starts at, read from the encoding without
/// decoding the node; `None` for a leaf or bytes that are no node.
pub fn node_depth(bytes: &[u8]) -> Option<u16> {
    match bytes.first() {
        Some(&(TAG_BRANCH | TAG_EXTENSION)) => bytes
            .get(1..3)
            .map(|depth| u16::from_be_bytes([depth[0], depth[1]])),
        _ => None,
    }
}

/// Whether `bytes` encode a node of a map with `config` whose content hash is `id`.
pub fn node_matches(config: PatriciaConfig, id: Hash384, bytes: &[u8]) -> bool {
    Node::decode(config, id, bytes).is_ok()
}

pub const fn max_node_bytes(config: PatriciaConfig) -> usize {
    let leaf = LEAF_FIXED_BYTES + config.max_value_bytes() as usize;
    let internal = if BRANCH_BYTES > EXTENSION_BYTES {
        BRANCH_BYTES
    } else {
        EXTENSION_BYTES
    };
    if leaf > internal { leaf } else { internal }
}

impl Node {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Leaf {
                key,
                value,
                subtotal,
            } => {
                let mut bytes = Vec::with_capacity(LEAF_FIXED_BYTES + value.len());
                bytes.push(TAG_LEAF);
                bytes.extend_from_slice(key);
                bytes.extend_from_slice(&(value.len() as u32).to_be_bytes());
                bytes.extend_from_slice(value);
                bytes.extend_from_slice(&subtotal.to_be_bytes());
                bytes
            }
            Self::Branch { depth, left, right } => {
                let mut bytes = Vec::with_capacity(BRANCH_BYTES);
                bytes.push(TAG_BRANCH);
                bytes.extend_from_slice(&depth.to_be_bytes());
                encode_child(&mut bytes, *left);
                encode_child(&mut bytes, *right);
                bytes
            }
            Self::Extension {
                start,
                length,
                path,
                child,
            } => {
                let mut bytes = Vec::with_capacity(EXTENSION_BYTES);
                bytes.push(TAG_EXTENSION);
                bytes.extend_from_slice(&start.to_be_bytes());
                bytes.extend_from_slice(&length.to_be_bytes());
                bytes.extend_from_slice(&masked_path(path, *start, *length));
                encode_child(&mut bytes, *child);
                bytes
            }
        }
    }

    pub fn id(&self, config: PatriciaConfig) -> Result<Hash384, MapError> {
        let domain = config.domain();
        Ok(match self {
            Self::Leaf {
                key,
                value,
                subtotal,
            } => leaf_hash(domain, key, value, *subtotal),
            Self::Branch { depth, left, right } => branch_hash(domain, *depth, *left, *right),
            Self::Extension {
                start,
                length,
                path,
                child,
            } => extension_hash(domain, *start, *length, path, *child)?,
        })
    }

    /// Canonical encoding and hash are both re-checked; where it sat proves nothing.
    pub fn decode(config: PatriciaConfig, id: Hash384, bytes: &[u8]) -> Result<Self, MapError> {
        if bytes.len() > max_node_bytes(config) {
            return Err(MapError::NodeTooLarge);
        }
        let Some((&tag, body)) = bytes.split_first() else {
            return Err(MapError::MalformedNode);
        };
        let node = match tag {
            TAG_LEAF => decode_leaf(config, body)?,
            TAG_BRANCH => decode_branch(body)?,
            TAG_EXTENSION => decode_extension(body)?,
            _ => return Err(MapError::UnknownNodeTag),
        };
        if node.id(config)? != id {
            return Err(MapError::NodeHashMismatch);
        }
        Ok(node)
    }
}

fn decode_leaf(config: PatriciaConfig, body: &[u8]) -> Result<Node, MapError> {
    let key: Key = body
        .get(..KEY_BYTES)
        .ok_or(MapError::MalformedNode)?
        .try_into()
        .expect("checked length");
    let length = u32::from_be_bytes(
        body.get(KEY_BYTES..KEY_BYTES + 4)
            .ok_or(MapError::MalformedNode)?
            .try_into()
            .expect("checked length"),
    ) as usize;
    if length > config.max_value_bytes() as usize {
        return Err(MapError::ValueTooLarge);
    }
    if body.len() != LEAF_FIXED_BYTES - 1 + length {
        return Err(MapError::MalformedNode);
    }
    let (value, subtotal) = body[KEY_BYTES + 4..].split_at(length);
    let subtotal = u128::from_be_bytes(subtotal.try_into().expect("checked length"));
    Ok(Node::Leaf {
        key,
        value: value.to_vec(),
        subtotal,
    })
}

pub(super) fn decode_branch(body: &[u8]) -> Result<Node, MapError> {
    if body.len() != BRANCH_BYTES - 1 {
        return Err(MapError::MalformedNode);
    }
    let depth = u16::from_be_bytes(body[..2].try_into().expect("checked length"));
    if depth >= KEY_BITS {
        return Err(MapError::DepthOutOfRange);
    }
    Ok(Node::Branch {
        depth,
        left: decode_child(&body[2..2 + CHILD_BYTES]),
        right: decode_child(&body[2 + CHILD_BYTES..]),
    })
}

fn decode_extension(body: &[u8]) -> Result<Node, MapError> {
    let raw = body
        .get(..EXTENSION_BYTES - 1)
        .ok_or(MapError::MalformedNode)?;
    let start = u16::from_be_bytes(raw[..2].try_into().expect("checked length"));
    let length = u16::from_be_bytes(raw[2..4].try_into().expect("checked length"));
    if length == 0 {
        return Err(MapError::ZeroLengthExtension);
    }
    if start.checked_add(length).is_none_or(|end| end > KEY_BITS) {
        return Err(MapError::DepthOutOfRange);
    }
    let path: Key = raw[4..4 + KEY_BYTES].try_into().expect("checked length");
    if path != masked_path(&path, start, length) {
        return Err(MapError::NonCanonicalPadding);
    }
    if raw.len() != body.len() {
        return Err(MapError::MalformedNode);
    }
    Ok(Node::Extension {
        start,
        length,
        path,
        child: decode_child(&raw[4 + KEY_BYTES..]),
    })
}
