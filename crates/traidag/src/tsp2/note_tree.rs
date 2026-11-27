//! Append-only commitment tree of private notes. Leaf indexes and membership paths are private
//! circuit inputs, never wire fields or public source references.

#[cfg(test)]
use std::collections::BTreeMap;
use std::sync::OnceLock;

use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

mod frontier;
#[cfg(test)]
pub use frontier::Tsp2NoteTree;
pub(in crate::tsp2) use frontier::*;

/// The fixed binary depth of the TSP-2 append-only note tree.
pub const TSP2_NOTE_TREE_DEPTH: u8 = 64;

/// The number of canonical frontier nodes committed by the TSP-2 tree state.
pub const TSP2_NOTE_TREE_FRONTIER_NODES: u8 = TSP2_NOTE_TREE_DEPTH;

/// The number of leaves addressable by the fixed-depth tree.
pub const TSP2_NOTE_TREE_CAPACITY: u128 = 1_u128 << TSP2_NOTE_TREE_DEPTH;

/// Version of the note-leaf grammar.
pub const TSP2_NOTE_TREE_LEAF_VERSION: u16 = 2;

/// Version of the fixed TSP-2 note-tree state commitment grammar.
pub const TSP2_NOTE_TREE_STATE_VERSION: u16 = 2;

/// Domain for a nonempty TSP-2 note-tree leaf.
pub const TSP2_NOTE_TREE_LEAF_DOMAIN: &[u8] = b"TRAI_TSP2_NOTE_TREE_LEAF_V4_LINEAGE_V1";

/// Domain for the canonical empty TSP-2 note-tree leaf.
pub const TSP2_NOTE_TREE_EMPTY_LEAF_DOMAIN: &[u8] = b"TRAI_TSP2_NOTE_TREE_EMPTY_LEAF_V4_LINEAGE_V1";

/// Domain for one TSP-2 note-tree internal branch.
pub const TSP2_NOTE_TREE_BRANCH_DOMAIN: &[u8] = b"TRAI_TSP2_NOTE_TREE_BRANCH_V4_LINEAGE_V1";

/// Domain for the fixed TSP-2 note-tree layout descriptor.
pub const TSP2_NOTE_TREE_DESCRIPTOR_DOMAIN: &[u8] = b"TRAI_TSP2_NOTE_TREE_DESCRIPTOR_V4_LINEAGE_V1";

/// Domain for the complete TSP-2 note-tree state commitment.
pub const TSP2_NOTE_TREE_STATE_DOMAIN: &[u8] = b"TRAI_TSP2_NOTE_TREE_STATE_V4_LINEAGE_V1";

/// Fixed descriptor committed by every TSP-2 note-tree state root.
pub const TSP2_NOTE_TREE_DESCRIPTOR: &[u8] = b"TSP2-NOTE-TREE-DESCRIPTOR\x00\
descriptor_version:u16be=2\x00\
tree:append-only-binary-merkle\x00\
depth:u8be=64\x00\
leaf:version:u16be+index:u64be+note_commitment:hash384+capsule_digest:hash384+creation_lineage_commitment:hash384\x00\
empty_leaf:version:u16be\x00\
branch:version:u16be+height:u8be+left:hash384+right:hash384\x00\
state:version:u16be+descriptor_digest:hash384+depth:u8be+frontier_nodes:u8be+tree_root:hash384+next_leaf_index:u128be+frontier:[64]hash384\x00\
frontier:canonical-left-completed-subtrees;unused-levels=empty-subtree-hash\x00\
leaf_index:private-circuit-witness-not-wire-or-public-source-reference\x00";

pub(crate) const NOTE_TREE_LEVELS: usize = TSP2_NOTE_TREE_DEPTH as usize;
const NOTE_TREE_EMPTY_LEVELS: usize = NOTE_TREE_LEVELS + 1;
const NOTE_TREE_FRONTIER_BYTES: usize = NOTE_TREE_LEVELS * 48;
const NOTE_TREE_STATE_HEADER_BYTES: usize = 2 + 48 + 1 + 1 + 48 + 16;

/// Byte width of one canonical compact TSP-2 note-tree state.
pub const TSP2_NOTE_TREE_STATE_BYTES: usize =
    NOTE_TREE_STATE_HEADER_BYTES + NOTE_TREE_FRONTIER_BYTES;

/// Returns the stable fingerprint of the TSP-2 note-tree layout.
pub fn tsp2_note_tree_descriptor_digest() -> Hash384 {
    static DIGEST: OnceLock<Hash384> = OnceLock::new();
    *DIGEST.get_or_init(|| {
        sha384_domain_hash(
            TSP2_NOTE_TREE_DESCRIPTOR_DOMAIN,
            &[TSP2_NOTE_TREE_DESCRIPTOR],
        )
    })
}

/// Structural failure while constructing or checking the TSP-2 note tree.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum Tsp2NoteTreeError {
    #[error("a canonical TSP-2 note-tree state has the wrong length")]
    CanonicalStateWrongLength,
    #[error("unsupported canonical TSP-2 note-tree state version {received}")]
    UnsupportedCanonicalStateVersion { received: u16 },
    #[error("a canonical TSP-2 note-tree state uses another descriptor")]
    CanonicalStateDescriptorMismatch,
    #[error("a canonical TSP-2 note-tree state has depth {received}, not {expected}")]
    CanonicalStateDepthMismatch { received: u8, expected: u8 },
    #[error("a canonical TSP-2 note-tree state has {received} frontier nodes, not {expected}")]
    CanonicalStateFrontierCountMismatch { received: u8, expected: u8 },
    #[error("a TSP-2 note-tree note commitment must not be zero")]
    ZeroNoteCommitment,
    #[error("a TSP-2 note-tree capsule digest must not be zero")]
    ZeroCapsuleDigest,
    #[error("a TSP-2 note-tree creation-lineage commitment must not be zero")]
    ZeroCreationLineageCommitment,
    #[error("the TSP-2 note tree is at its fixed capacity")]
    CapacityExhausted,
    #[error("a TSP-2 note-tree state root must not be zero")]
    ZeroTreeRoot,
    #[error("the TSP-2 note-tree append cursor is outside its fixed capacity")]
    CursorOutOfRange,
    #[error("the requested TSP-2 note-tree leaf is not appended")]
    LeafNotAppended,
    #[error("the TSP-2 note tree has an inconsistent sparse node")]
    #[cfg(test)]
    InconsistentNode,
    #[error("the TSP-2 note tree has an inconsistent canonical frontier")]
    InconsistentFrontier,
    #[error("the TSP-2 note-tree root does not match its canonical frontier")]
    StateRootMismatch,
    #[error("the TSP-2 note-tree witness does not match the committed root")]
    WitnessRootMismatch,
    #[error("the TSP-2 note-tree witness does not match its committed leaf")]
    #[cfg(test)]
    WitnessLeafMismatch,
    #[error("the TSP-2 note-tree leaf is not tracked")]
    LeafNotTracked,
}

/// Failure while reading retained private-note history for a local witness.
///
/// Storage adapters collapse backend failures to this opaque result. A caller must fail closed
/// rather than expose a private leaf index or continue with a partial path.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[cfg(test)]
pub(crate) enum Tsp2NoteTreeHistoryReadError {
    #[error("TSP-2 private note-tree history is unavailable")]
    Unavailable,
}

/// Failure while rebuilding one private TSP-2 membership witness from retained hashes.
///
/// The error carries no leaf or node coordinate. Those values are private prover inputs and must
/// not become routine log or API fields.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[cfg(test)]
pub(crate) enum Tsp2NoteTreeWitnessHistoryError {
    #[error(transparent)]
    Tree(#[from] Tsp2NoteTreeError),
    #[error(transparent)]
    HistoryRead(#[from] Tsp2NoteTreeHistoryReadError),
    #[error("TSP-2 private note-tree history is missing the requested leaf")]
    MissingLeaf,
    #[error("TSP-2 private note-tree history leaf does not match the supplied note")]
    LeafMismatch,
    #[error("TSP-2 private note-tree history is missing a required branch")]
    MissingBranch,
    #[error("TSP-2 private note-tree history retains a noncanonical empty subtree")]
    UnexpectedEmptySubtree,
}

/// Read retained note-tree hashes at an authenticated cursor. `None` represents an
/// empty subtree. Versioned branches use the latest row at or before the cursor.
/// Keep requested coordinates inside the wallet.
#[cfg(test)]
pub(crate) trait Tsp2NoteTreeHistoryReader {
    fn retained_leaf_hash(
        &self,
        leaf_index: u64,
    ) -> Result<Option<Hash384>, Tsp2NoteTreeHistoryReadError>;

    fn retained_branch_hash(
        &self,
        effective_note_cursor: u128,
        height: u8,
        node_index: u64,
    ) -> Result<Option<Hash384>, Tsp2NoteTreeHistoryReadError>;
}

/// Compact append-only tree state for snapshots. At cursor `2^64` the frontier
/// is empty again, so restore the final root from the certified commitment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tsp2NoteTreeState {
    tree_root: Hash384,
    next_leaf_index: u128,
    frontier: [Hash384; NOTE_TREE_LEVELS],
}

impl Tsp2NoteTreeState {
    /// Returns the canonical empty TSP-2 note-tree state.
    pub fn empty() -> Self {
        let empty = empty_subtree_hashes();
        Self {
            tree_root: empty[NOTE_TREE_LEVELS],
            next_leaf_index: 0,
            frontier: std::array::from_fn(|level| empty[level]),
        }
    }

    /// Restores compact state only when its cursor, frontier, and root use the
    /// canonical TSP-2 representation.
    pub fn from_parts(
        tree_root: Hash384,
        next_leaf_index: u128,
        frontier: [Hash384; NOTE_TREE_LEVELS],
    ) -> Result<Self, Tsp2NoteTreeError> {
        let state = Self {
            tree_root,
            next_leaf_index,
            frontier,
        };
        state.validate()?;
        Ok(state)
    }

    /// Decodes the fixed-width compact-state representation.
    ///
    /// The descriptor, depth, and frontier count are serialized even though fixed today so a
    /// restored state cannot be silently reinterpreted by another tree layout.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, Tsp2NoteTreeError> {
        if bytes.len() != TSP2_NOTE_TREE_STATE_BYTES {
            return Err(Tsp2NoteTreeError::CanonicalStateWrongLength);
        }

        let version = u16::from_be_bytes([bytes[0], bytes[1]]);
        if version != TSP2_NOTE_TREE_STATE_VERSION {
            return Err(Tsp2NoteTreeError::UnsupportedCanonicalStateVersion { received: version });
        }
        if Hash384(copy_hash(&bytes[2..50])) != tsp2_note_tree_descriptor_digest() {
            return Err(Tsp2NoteTreeError::CanonicalStateDescriptorMismatch);
        }
        if bytes[50] != TSP2_NOTE_TREE_DEPTH {
            return Err(Tsp2NoteTreeError::CanonicalStateDepthMismatch {
                received: bytes[50],
                expected: TSP2_NOTE_TREE_DEPTH,
            });
        }
        if bytes[51] != TSP2_NOTE_TREE_FRONTIER_NODES {
            return Err(Tsp2NoteTreeError::CanonicalStateFrontierCountMismatch {
                received: bytes[51],
                expected: TSP2_NOTE_TREE_FRONTIER_NODES,
            });
        }

        let tree_root = Hash384(copy_hash(&bytes[52..100]));
        let next_leaf_index = u128::from_be_bytes(
            bytes[100..NOTE_TREE_STATE_HEADER_BYTES]
                .try_into()
                .expect("fixed TSP-2 note-tree state cursor width"),
        );
        let frontier = std::array::from_fn(|level| {
            let offset = NOTE_TREE_STATE_HEADER_BYTES + (level * 48);
            Hash384(copy_hash(&bytes[offset..offset + 48]))
        });
        Self::from_parts(tree_root, next_leaf_index, frontier)
    }

    /// Encodes the complete compact state in its fixed consensus order.
    pub fn canonical_bytes(&self) -> [u8; TSP2_NOTE_TREE_STATE_BYTES] {
        let mut bytes = [0; TSP2_NOTE_TREE_STATE_BYTES];
        bytes[0..2].copy_from_slice(&TSP2_NOTE_TREE_STATE_VERSION.to_be_bytes());
        bytes[2..50].copy_from_slice(tsp2_note_tree_descriptor_digest().as_bytes());
        bytes[50] = TSP2_NOTE_TREE_DEPTH;
        bytes[51] = TSP2_NOTE_TREE_FRONTIER_NODES;
        bytes[52..100].copy_from_slice(self.tree_root.as_bytes());
        bytes[100..NOTE_TREE_STATE_HEADER_BYTES]
            .copy_from_slice(&self.next_leaf_index.to_be_bytes());
        for (level, node) in self.frontier.iter().enumerate() {
            let offset = NOTE_TREE_STATE_HEADER_BYTES + (level * 48);
            bytes[offset..offset + 48].copy_from_slice(node.as_bytes());
        }
        bytes
    }

    /// Returns the authenticated append-only Merkle root.
    pub const fn tree_root(&self) -> Hash384 {
        self.tree_root
    }

    /// Returns the next private leaf position as a fixed-width integer.
    pub const fn next_leaf_index(&self) -> u128 {
        self.next_leaf_index
    }

    /// Returns the canonical left-subtree frontier in ascending tree height.
    pub const fn frontier(&self) -> &[Hash384; NOTE_TREE_LEVELS] {
        &self.frontier
    }

    /// Verifies the canonical compact representation before it is restored or
    /// advanced. The full-tree root is instead checked by the surrounding
    /// certified state commitment because no finite frontier retains all
    /// `2^64` leaves after it wraps.
    pub fn validate(&self) -> Result<(), Tsp2NoteTreeError> {
        if self.tree_root == Hash384::ZERO {
            return Err(Tsp2NoteTreeError::ZeroTreeRoot);
        }
        if self.next_leaf_index > TSP2_NOTE_TREE_CAPACITY {
            return Err(Tsp2NoteTreeError::CursorOutOfRange);
        }
        if self.next_leaf_index == TSP2_NOTE_TREE_CAPACITY {
            let empty = empty_subtree_hashes();
            if self
                .frontier
                .iter()
                .enumerate()
                .any(|(level, node)| *node != empty[level])
            {
                return Err(Tsp2NoteTreeError::InconsistentFrontier);
            }
            return Ok(());
        }
        if root_from_frontier(&self.frontier, self.next_leaf_index)? != self.tree_root {
            return Err(Tsp2NoteTreeError::StateRootMismatch);
        }
        Ok(())
    }

    /// Captures the root and append horizon for one locally authenticated TSP-2 note-tree state.
    ///
    /// This is an opaque, non-serializable carrier: a relation can bind a private membership
    /// witness to it without learning or publishing that witness's leaf index, path, or note
    /// commitment. Structural validation here is not finality validation. Callers must first obtain
    /// this state from the finality-bound TSP-2 private-note log.
    pub(crate) fn membership_anchor(
        &self,
    ) -> Result<Tsp2NoteTreeMembershipAnchor, Tsp2NoteTreeError> {
        self.validate()?;
        Ok(Tsp2NoteTreeMembershipAnchor {
            tree_root: self.tree_root,
            next_leaf_index: self.next_leaf_index,
        })
    }

    /// Commits the root, append cursor, fixed depth, and all 64 frontier nodes.
    pub fn state_commitment(&self) -> Hash384 {
        state_commitment(self.tree_root, self.next_leaf_index, &self.frontier)
    }

    /// Advances the compact append state without exposing the source index.
    pub(crate) fn append(
        &mut self,
        note_commitment: Hash384,
        capsule_digest: Hash384,
        creation_lineage_commitment: Hash384,
    ) -> Result<(), Tsp2NoteTreeError> {
        self.append_leaf(Tsp2NoteTreeLeaf::new(
            note_commitment,
            capsule_digest,
            creation_lineage_commitment,
        )?)
    }

    fn append_leaf(&mut self, leaf: Tsp2NoteTreeLeaf) -> Result<(), Tsp2NoteTreeError> {
        self.validate()?;
        if self.next_leaf_index >= TSP2_NOTE_TREE_CAPACITY {
            return Err(Tsp2NoteTreeError::CapacityExhausted);
        }
        let leaf_index = u64::try_from(self.next_leaf_index)
            .map_err(|_| Tsp2NoteTreeError::CapacityExhausted)?;
        let leaf_hash = leaf.hash(leaf_index);
        let mut frontier = self.frontier;
        let full_tree_root = append_to_frontier(&mut frontier, leaf_index, leaf_hash);
        let next_leaf_index = self
            .next_leaf_index
            .checked_add(1)
            .ok_or(Tsp2NoteTreeError::CapacityExhausted)?;
        let tree_root = if next_leaf_index == TSP2_NOTE_TREE_CAPACITY {
            full_tree_root.ok_or(Tsp2NoteTreeError::InconsistentFrontier)?
        } else {
            if full_tree_root.is_some() {
                return Err(Tsp2NoteTreeError::InconsistentFrontier);
            }
            root_from_frontier(&frontier, next_leaf_index)?
        };
        self.frontier = frontier;
        self.tree_root = tree_root;
        self.next_leaf_index = next_leaf_index;
        Ok(())
    }
}

fn copy_hash(bytes: &[u8]) -> [u8; 48] {
    let mut hash = [0; 48];
    hash.copy_from_slice(bytes);
    hash
}

#[cfg(test)]
impl Default for Tsp2NoteTreeState {
    fn default() -> Self {
        Self::empty()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Tsp2NoteTreeLeaf {
    note_commitment: Hash384,
    capsule_digest: Hash384,
    creation_lineage_commitment: Hash384,
}

impl Tsp2NoteTreeLeaf {
    fn new(
        note_commitment: Hash384,
        capsule_digest: Hash384,
        creation_lineage_commitment: Hash384,
    ) -> Result<Self, Tsp2NoteTreeError> {
        if note_commitment == Hash384::ZERO {
            return Err(Tsp2NoteTreeError::ZeroNoteCommitment);
        }
        if capsule_digest == Hash384::ZERO {
            return Err(Tsp2NoteTreeError::ZeroCapsuleDigest);
        }
        if creation_lineage_commitment == Hash384::ZERO {
            return Err(Tsp2NoteTreeError::ZeroCreationLineageCommitment);
        }
        Ok(Self {
            note_commitment,
            capsule_digest,
            creation_lineage_commitment,
        })
    }

    fn hash(self, leaf_index: u64) -> Hash384 {
        note_leaf_hash(
            leaf_index,
            self.note_commitment,
            self.capsule_digest,
            self.creation_lineage_commitment,
        )
    }
}

/// Opaque root-and-cursor binding for one authenticated TSP-2 note-tree state.
///
/// This has no encoding, formatting, root accessor, or cursor accessor. It exists solely so the
/// TSP-2 relation can prove membership against the tree state selected by finality without turning
/// private source data into a reusable public reference.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Tsp2NoteTreeMembershipAnchor {
    tree_root: Hash384,
    next_leaf_index: u128,
}

/// A private membership path for one appended note.
///
/// The leaf index is private to this crate. A proof relation may consume it as a private witness,
/// but it must never serialize it as a public TSP-2 source identity.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct Tsp2NoteTreeMembershipWitness {
    leaf_index: u64,
    note_commitment: Hash384,
    capsule_digest: Hash384,
    creation_lineage_commitment: Hash384,
    siblings: [Hash384; NOTE_TREE_LEVELS],
}

mod local_append;
mod tracker;
pub(crate) use tracker::Tsp2NoteTreeTracker;

#[cfg(test)]
mod tests;
