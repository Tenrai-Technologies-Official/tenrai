mod batch;
mod diff;
mod map;
pub mod maps;
mod memory;
mod node;
mod overlay;
mod prefetch;
mod proof;
mod released;
mod sorted_root;
mod sorted_root_stream;
mod state_map;
mod update;
mod verify;
pub mod walk;

pub use batch::{BatchMark, PatriciaBatch};
pub use diff::{LeafChange, diff_leaves};
pub use map::PatriciaMap;
pub use memory::MemoryNodeStore;
pub use node::{max_node_bytes, node_depth, node_matches};
pub use overlay::PatriciaOverlay;
pub use proof::{MAX_PROOF_NODES, Proof, max_proof_bytes};
pub use released::released_nodes;
pub use sorted_root::root_of_sorted_keys;
pub use sorted_root_stream::SortedKeyRoot;
pub use state_map::{StateMap, ValidationLimits};
pub use update::{MapChange, MapValue, OverlayLimits, StateDelta, StateUpdate};
pub use verify::{proven_root, verify_proof};
pub use walk::{WalkError, WalkLimits, WalkStats, visit_leaves};

pub trait NodeReader {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError>;

    fn read_nodes(&self, ids: &[Hash384]) -> Result<Vec<Option<Vec<u8>>>, MapError> {
        ids.iter().map(|&id| self.read_node(id)).collect()
    }

    /// Reads the node `id` that a walk meets at `place`. A reader that reads ahead of a walk
    /// learns from it where the walk goes on below the node; any other reads it as `read_node`.
    fn read_walked_node(
        &self,
        id: Hash384,
        place: walk::WalkPlace,
    ) -> Result<Option<Vec<u8>>, MapError> {
        let _ = place;
        self.read_node(id)
    }
}

use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

pub const KEY_BYTES: usize = 48;
pub const KEY_BITS: u16 = 384;

pub type Key = [u8; KEY_BYTES];

/// Bound into every node so a future revision cannot reuse a domain's roots.
pub const PATRICIA_SCHEMA_VERSION: u16 = 1;

/// Domain plus record width, so a decoder never takes its bound from the sender.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PatriciaConfig {
    domain: &'static [u8],
    max_value_bytes: u32,
}

impl PatriciaConfig {
    pub const fn new(domain: &'static [u8], max_value_bytes: u32) -> Self {
        assert!(!domain.is_empty());
        assert!(max_value_bytes > 0);
        assert!(max_value_bytes <= MAX_VALUE_BYTES);
        Self {
            domain,
            max_value_bytes,
        }
    }

    pub const fn domain(self) -> &'static [u8] {
        self.domain
    }

    pub const fn max_value_bytes(self) -> u32 {
        self.max_value_bytes
    }

    pub const fn max_proof_bytes(self) -> usize {
        max_proof_bytes(self.max_value_bytes as usize)
    }

    pub fn empty_root(self) -> Hash384 {
        empty_root(self.domain)
    }
}

pub const MAX_VALUE_BYTES: u32 = 1_048_576;

fn hash(domain: &[u8], tag: &[u8], parts: &[&[u8]]) -> Hash384 {
    let version = PATRICIA_SCHEMA_VERSION.to_be_bytes();
    let mut framed: Vec<&[u8]> = Vec::with_capacity(parts.len() + 2);
    framed.push(&version);
    framed.push(tag);
    framed.extend_from_slice(parts);
    sha384_domain_hash(domain, &framed)
}

/// A child hash plus its subtotal, which the parent binds and cannot re-derive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Child {
    pub hash: Hash384,
    pub subtotal: u128,
}

impl Child {
    pub const fn new(hash: Hash384, subtotal: u128) -> Self {
        Self { hash, subtotal }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Node {
    Leaf {
        key: Key,
        value: Vec<u8>,
        subtotal: u128,
    },
    Branch {
        depth: u16,
        left: Child,
        right: Child,
    },
    Extension {
        start: u16,
        length: u16,
        path: Key,
        child: Child,
    },
}

impl Node {
    pub fn subtotal(&self) -> Result<u128, MapError> {
        match self {
            Self::Leaf { subtotal, .. } => Ok(*subtotal),
            Self::Branch { left, right, .. } => left
                .subtotal
                .checked_add(right.subtotal)
                .ok_or(MapError::SubtotalOverflow),
            Self::Extension { child, .. } => Ok(child.subtotal),
        }
    }
}

pub(super) const CHILD_BYTES: usize = 48 + 16;
pub(super) const TAG_LEAF: u8 = 0;
pub(super) const TAG_BRANCH: u8 = 1;
pub(super) const TAG_EXTENSION: u8 = 2;

pub(super) fn encode_child(out: &mut Vec<u8>, child: Child) {
    out.extend_from_slice(child.hash.as_bytes());
    out.extend_from_slice(&child.subtotal.to_be_bytes());
}

pub(super) fn decode_child(raw: &[u8]) -> Child {
    Child::new(
        Hash384(raw[..48].try_into().expect("checked length")),
        u128::from_be_bytes(raw[48..].try_into().expect("checked length")),
    )
}

pub(crate) enum Removal {
    Missing,
    Emptied,
    Replaced(Child),
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum MapError {
    #[error("map value exceeds the configured record width")]
    ValueTooLarge,
    #[error("map update uses a different configuration")]
    ConfigMismatch,
    #[error("map key already exists")]
    DuplicateKey,
    #[error("map node content conflicts with its address")]
    NodeConflict,
    #[error("map node exceeds the configured encoding limit")]
    NodeTooLarge,
    #[error("map node encoding is malformed")]
    MalformedNode,
    #[error("map node hash does not match its content")]
    NodeHashMismatch,
    #[error("map branch has an empty child")]
    NonCanonicalBranch,
    #[error("map node appears at an invalid logical path")]
    PathMismatch,
    #[error("map proof is not valid for the requested root")]
    ProofMismatch,
    #[error("map repeats a content-addressed node")]
    RepeatedNode,
    #[error("map update applies to a different root")]
    StaleUpdate,
    #[error("map update exceeded its bounded staging budget")]
    UpdateLimit,
    #[error("map validation exceeded its node budget")]
    ValidationLimit,
    #[error("map subtotal overflows")]
    SubtotalOverflow,
    #[error("map node does not commit the subtotal its parent declares")]
    SubtotalMismatch,
    #[error("map stores a zero-length compact path")]
    ZeroLengthExtension,
    #[error("map chains one compact path directly onto another")]
    ExtensionChainsExtension,
    #[error("map compact path runs past the key width")]
    DepthOutOfRange,
    #[error("map node is missing")]
    MissingNode,
    #[error("map proof exceeds its declared bound")]
    ProofTooLarge,
    #[error("map proof ends mid-node")]
    ProofTruncated,
    #[error("map compact path carries bits outside its own span")]
    NonCanonicalPadding,
    #[error("map node kind is unknown")]
    UnknownNodeTag,
    #[error("map proof carries bytes past its last node")]
    TrailingProofBytes,
    #[error("map node reader failed: {0}")]
    Reader(String),
}

pub fn empty_root(domain: &[u8]) -> Hash384 {
    hash(domain, b"_EMPTY", &[])
}

pub fn leaf_hash(domain: &[u8], key: &Key, value: &[u8], subtotal: u128) -> Hash384 {
    hash(
        domain,
        b"_LEAF",
        &[
            key,
            &(value.len() as u64).to_be_bytes(),
            value,
            &subtotal.to_be_bytes(),
        ],
    )
}

pub fn branch_hash(domain: &[u8], depth: u16, left: Child, right: Child) -> Hash384 {
    hash(
        domain,
        b"_BRANCH",
        &[
            &depth.to_be_bytes(),
            left.hash.as_bytes(),
            &left.subtotal.to_be_bytes(),
            right.hash.as_bytes(),
            &right.subtotal.to_be_bytes(),
        ],
    )
}

pub fn masked_path(path: &Key, start: u16, length: u16) -> Key {
    let mut masked = [0_u8; KEY_BYTES];
    let end = start.saturating_add(length).min(KEY_BITS);
    if start < end {
        let first = usize::from(start / 8);
        let last = usize::from((end - 1) / 8);
        masked[first..=last].copy_from_slice(&path[first..=last]);
        masked[first] &= u8::MAX >> (start % 8);
        masked[last] &= u8::MAX << (7 - (end - 1) % 8);
    }
    masked
}

pub fn extension_hash(
    domain: &[u8],
    start: u16,
    length: u16,
    path: &Key,
    child: Child,
) -> Result<Hash384, MapError> {
    if length == 0 {
        return Err(MapError::ZeroLengthExtension);
    }
    if start.checked_add(length).is_none_or(|end| end > KEY_BITS) {
        return Err(MapError::DepthOutOfRange);
    }
    let masked = masked_path(path, start, length);
    Ok(hash(
        domain,
        b"_EXT",
        &[
            &start.to_be_bytes(),
            &length.to_be_bytes(),
            &masked,
            child.hash.as_bytes(),
            &child.subtotal.to_be_bytes(),
        ],
    ))
}

pub fn key_bit(key: &Key, bit: u16) -> bool {
    let byte = usize::from(bit / 8);
    (key[byte] & (0x80 >> (bit % 8))) != 0
}

pub fn set_key_bit(key: &mut Key, bit: u16, value: bool) {
    let byte = usize::from(bit / 8);
    let flag = 0x80 >> (bit % 8);
    if value {
        key[byte] |= flag;
    } else {
        key[byte] &= !flag;
    }
}

fn common_prefix_len(left: &Key, right: &Key, from: u16) -> u16 {
    let mut bit = from;
    while bit < KEY_BITS && key_bit(left, bit) == key_bit(right, bit) {
        bit += 1;
    }
    bit - from
}

#[cfg(test)]
mod tests;
