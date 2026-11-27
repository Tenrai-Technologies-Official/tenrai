//! Append-only recipient membership log. Its leaves bind the owner lock and
//! canonical record. The Patricia registry checks uniqueness.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use super::{TSP2_RECIPIENT_RECORD_BYTES, Tsp2RecipientRecord, Tsp2RecipientRegistryError};
use tenrai_primitives::{Hash384, SPEND_LOCK_BYTES, SpendLock, sha384_domain_hash};
use thiserror::Error;

/// Fixed binary depth of the TSP-2 recipient-record log.
pub(crate) const TSP2_RECIPIENT_RECORD_LOG_DEPTH: u8 = 64;
/// Number of frontier nodes committed by the compact log state.
pub(crate) const TSP2_RECIPIENT_RECORD_LOG_FRONTIER_NODES: u8 = TSP2_RECIPIENT_RECORD_LOG_DEPTH;
/// Number of records addressable by the fixed-depth log.
pub(crate) const TSP2_RECIPIENT_RECORD_LOG_CAPACITY: u128 =
    1_u128 << TSP2_RECIPIENT_RECORD_LOG_DEPTH;
/// Version of the recipient-record leaf grammar.
pub(crate) const TSP2_RECIPIENT_RECORD_LOG_LEAF_VERSION: u16 = 1;
/// Version of the compact recipient-record log state grammar.
pub(crate) const TSP2_RECIPIENT_RECORD_LOG_STATE_VERSION: u16 = 1;

/// Domain for one nonempty recipient-record leaf.
pub(crate) const TSP2_RECIPIENT_RECORD_LOG_LEAF_DOMAIN: &[u8] =
    b"TRAI_TSP2_RECIPIENT_RECORD_LOG_V4_LEAF_V1";
/// Domain for the canonical empty leaf.
pub(crate) const TSP2_RECIPIENT_RECORD_LOG_EMPTY_LEAF_DOMAIN: &[u8] =
    b"TRAI_TSP2_RECIPIENT_RECORD_LOG_V4_EMPTY_LEAF_V1";
/// Domain for one recipient-record log branch.
pub(crate) const TSP2_RECIPIENT_RECORD_LOG_BRANCH_DOMAIN: &[u8] =
    b"TRAI_TSP2_RECIPIENT_RECORD_LOG_V4_BRANCH_V1";
/// Domain for the fixed log-layout descriptor.
pub(crate) const TSP2_RECIPIENT_RECORD_LOG_DESCRIPTOR_DOMAIN: &[u8] =
    b"TRAI_TSP2_RECIPIENT_RECORD_LOG_V4_DESCRIPTOR_V1";
/// Domain for a compact log state commitment.
pub(crate) const TSP2_RECIPIENT_RECORD_LOG_STATE_DOMAIN: &[u8] =
    b"TRAI_TSP2_RECIPIENT_RECORD_LOG_V4_STATE_V1";

/// Fixed layout consumed by the recipient-membership circuit.
pub(crate) const TSP2_RECIPIENT_RECORD_LOG_DESCRIPTOR: &[u8] = b"TSP2-RECIPIENT-RECORD-LOG-DESCRIPTOR\x00\
descriptor_version:u16be=1\x00\
tree:append-only-binary-merkle\x00\
depth:u8be=64\x00\
leaf:version:u16be+record_index:u64be+owner_lock41+recipient_record_v1\x00\
recipient_record_v1:version:u16be+ml_kem_768_public_key+owner_auth_commitment_hash384\x00\
empty_leaf:version:u16be\x00\
branch:leaf_version:u16be+height:u8be+left:hash384+right:hash384\x00\
state:version:u16be+descriptor_digest:hash384+depth:u8be+frontier_nodes:u8be+tree_root:hash384+next_record_index:u128be+frontier:[64]hash384+full_cursor_frontier63_equals_tree_root\x00\
membership:private_record_index+owner_lock41+recipient_record_v1+siblings:[64]hash384\x00\
index:never_wire_or_public_source_reference\x00";

const LOG_LEVELS: usize = TSP2_RECIPIENT_RECORD_LOG_DEPTH as usize;
pub(crate) type Tsp2RecordBranchRows = [(u8, u64, Hash384); LOG_LEVELS];
const EMPTY_LEVELS: usize = LOG_LEVELS + 1;
const STATE_HEADER_BYTES: usize = 2 + 48 + 1 + 1 + 48 + 16;
/// Byte width of a compact recipient-record log state.
pub(crate) const TSP2_RECIPIENT_RECORD_LOG_STATE_BYTES: usize =
    STATE_HEADER_BYTES + (LOG_LEVELS * 48);

/// Returns the immutable fingerprint of the recipient-record log grammar.
/// The key of the row at `index` in a snapshot.
pub fn snapshot_record_row_key(index: u64) -> Hash384 {
    let mut key = [0; 48];
    key[..8].copy_from_slice(&index.to_be_bytes());
    Hash384(key)
}

/// The record log as a snapshot brings it, row by row in index order. It holds only the state of
/// the log, however long the log is, which at the end must be the one the snapshot's state commits.
#[derive(Clone, Debug)]
pub(crate) struct Tsp2RecordLogReplay {
    state: Tsp2RecipientRecordLogState,
}

impl Default for Tsp2RecordLogReplay {
    fn default() -> Self {
        Self::new()
    }
}

impl Tsp2RecordLogReplay {
    pub(crate) fn new() -> Self {
        Self {
            state: Tsp2RecipientRecordLogState::empty(),
        }
    }

    pub(crate) const fn state(&self) -> &Tsp2RecipientRecordLogState {
        &self.state
    }

    /// Takes the next row and returns its index; a row that is not the next, or not a row, is an
    /// error. Which record it holds is settled by the state of the log at the end.
    pub(crate) fn accept(
        &mut self,
        key: Hash384,
        row: &[u8],
    ) -> Result<u64, Tsp2RecipientRecordLogError> {
        if row.len() != SPEND_LOCK_BYTES + TSP2_RECIPIENT_RECORD_BYTES {
            return Err(Tsp2RecipientRecordLogError::InconsistentNode);
        }
        let (owner, record) = row.split_at(SPEND_LOCK_BYTES);
        let owner: [u8; SPEND_LOCK_BYTES] = owner
            .try_into()
            .map_err(|_| Tsp2RecipientRecordLogError::InconsistentNode)?;
        let owner = SpendLock::from_bytes(owner)
            .map_err(|_| Tsp2RecipientRecordLogError::InconsistentNode)?;
        let record = Tsp2RecipientRecord::from_bytes(record)
            .map_err(|_| Tsp2RecipientRecordLogError::InconsistentNode)?;
        let next = u64::try_from(self.state.next_record_index)
            .map_err(|_| Tsp2RecipientRecordLogError::InconsistentNode)?;
        if key != snapshot_record_row_key(next) {
            return Err(Tsp2RecipientRecordLogError::InconsistentNode);
        }
        let (index, _) = self.state.append_with_rows(owner, record)?;
        Ok(index)
    }
}

mod targets;
pub(crate) use targets::{MAX_TSP2_RECORD_TARGETS, Tsp2RecipientRecordTargets};

pub(crate) fn tsp2_recipient_record_log_descriptor_digest() -> Hash384 {
    static DIGEST: OnceLock<Hash384> = OnceLock::new();
    *DIGEST.get_or_init(|| {
        sha384_domain_hash(
            TSP2_RECIPIENT_RECORD_LOG_DESCRIPTOR_DOMAIN,
            &[TSP2_RECIPIENT_RECORD_LOG_DESCRIPTOR],
        )
    })
}

/// Compact, append-ready state of the fixed-depth recipient-record log.
///
/// A snapshot retains this state to continue appending. Historical leaves and
/// paths are wallet/prover material and are not serialized by this type.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Tsp2RecipientRecordLogState {
    tree_root: Hash384,
    next_record_index: u128,
    frontier: [Hash384; LOG_LEVELS],
}

impl Tsp2RecipientRecordLogState {
    /// Returns the canonical empty log state.
    pub(crate) fn empty() -> Self {
        let empty = empty_subtree_hashes();
        Self {
            tree_root: empty[LOG_LEVELS],
            next_record_index: 0,
            frontier: std::array::from_fn(|level| empty[level]),
        }
    }

    /// Restores only a canonical compact state.
    pub(crate) fn from_parts(
        tree_root: Hash384,
        next_record_index: u128,
        frontier: [Hash384; LOG_LEVELS],
    ) -> Result<Self, Tsp2RecipientRecordLogError> {
        let state = Self {
            tree_root,
            next_record_index,
            frontier,
        };
        state.validate()?;
        Ok(state)
    }

    /// Decodes the fixed compact state without caller-supplied bounds.
    pub(crate) fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, Tsp2RecipientRecordLogError> {
        if bytes.len() != TSP2_RECIPIENT_RECORD_LOG_STATE_BYTES {
            return Err(Tsp2RecipientRecordLogError::CanonicalStateWrongLength);
        }
        let version = u16::from_be_bytes([bytes[0], bytes[1]]);
        if version != TSP2_RECIPIENT_RECORD_LOG_STATE_VERSION {
            return Err(
                Tsp2RecipientRecordLogError::UnsupportedCanonicalStateVersion { received: version },
            );
        }
        if Hash384(copy_hash(&bytes[2..50])) != tsp2_recipient_record_log_descriptor_digest() {
            return Err(Tsp2RecipientRecordLogError::CanonicalStateDescriptorMismatch);
        }
        if bytes[50] != TSP2_RECIPIENT_RECORD_LOG_DEPTH {
            return Err(Tsp2RecipientRecordLogError::CanonicalStateDepthMismatch {
                received: bytes[50],
            });
        }
        if bytes[51] != TSP2_RECIPIENT_RECORD_LOG_FRONTIER_NODES {
            return Err(
                Tsp2RecipientRecordLogError::CanonicalStateFrontierCountMismatch {
                    received: bytes[51],
                },
            );
        }
        let tree_root = Hash384(copy_hash(&bytes[52..100]));
        let next_record_index = u128::from_be_bytes(
            bytes[100..STATE_HEADER_BYTES]
                .try_into()
                .expect("fixed recipient-record log cursor width"),
        );
        let frontier = std::array::from_fn(|level| {
            let offset = STATE_HEADER_BYTES + (level * 48);
            Hash384(copy_hash(&bytes[offset..offset + 48]))
        });
        Self::from_parts(tree_root, next_record_index, frontier)
    }

    /// Encodes every compact-state field in the descriptor's fixed order.
    pub(crate) fn canonical_bytes(&self) -> [u8; TSP2_RECIPIENT_RECORD_LOG_STATE_BYTES] {
        let mut bytes = [0; TSP2_RECIPIENT_RECORD_LOG_STATE_BYTES];
        bytes[..2].copy_from_slice(&TSP2_RECIPIENT_RECORD_LOG_STATE_VERSION.to_be_bytes());
        bytes[2..50].copy_from_slice(tsp2_recipient_record_log_descriptor_digest().as_bytes());
        bytes[50] = TSP2_RECIPIENT_RECORD_LOG_DEPTH;
        bytes[51] = TSP2_RECIPIENT_RECORD_LOG_FRONTIER_NODES;
        bytes[52..100].copy_from_slice(self.tree_root().as_bytes());
        bytes[100..STATE_HEADER_BYTES].copy_from_slice(&self.next_record_index.to_be_bytes());
        for (level, node) in self.frontier().iter().enumerate() {
            let offset = STATE_HEADER_BYTES + (level * 48);
            bytes[offset..offset + 48].copy_from_slice(node.as_bytes());
        }
        bytes
    }

    pub(crate) const fn tree_root(&self) -> Hash384 {
        self.tree_root
    }

    pub(crate) const fn next_record_index(&self) -> u128 {
        self.next_record_index
    }

    pub(crate) const fn frontier(&self) -> &[Hash384; LOG_LEVELS] {
        &self.frontier
    }

    /// Validates canonical cursor/frontier/root agreement before use.
    pub(crate) fn validate(&self) -> Result<(), Tsp2RecipientRecordLogError> {
        if self.tree_root == Hash384::ZERO {
            return Err(Tsp2RecipientRecordLogError::ZeroTreeRoot);
        }
        if self.next_record_index > TSP2_RECIPIENT_RECORD_LOG_CAPACITY {
            return Err(Tsp2RecipientRecordLogError::CursorOutOfRange);
        }
        if self.next_record_index == TSP2_RECIPIENT_RECORD_LOG_CAPACITY {
            let empty = empty_subtree_hashes();
            if self
                .frontier
                .iter()
                .take(LOG_LEVELS - 1)
                .enumerate()
                .any(|(level, node)| *node != empty[level])
                || self.frontier[LOG_LEVELS - 1] != self.tree_root
            {
                return Err(Tsp2RecipientRecordLogError::InconsistentFrontier);
            }
            return Ok(());
        }
        if root_from_frontier(&self.frontier, self.next_record_index)? != self.tree_root {
            return Err(Tsp2RecipientRecordLogError::StateRootMismatch);
        }
        Ok(())
    }

    /// Commits the full compact state under its independent domain.
    pub(crate) fn state_commitment(&self) -> Hash384 {
        let bytes = self.canonical_bytes();
        sha384_domain_hash(TSP2_RECIPIENT_RECORD_LOG_STATE_DOMAIN, &[&bytes])
    }

    /// Appends one record to the compact state and returns its index and the branch rows a node
    /// stores to serve paths: `(height, node index, hash)` from the parent of the leaf to the root.
    pub(crate) fn append_with_rows(
        &mut self,
        owner: SpendLock,
        record: Tsp2RecipientRecord,
    ) -> Result<(u64, Tsp2RecordBranchRows), Tsp2RecipientRecordLogError> {
        let leaf = Tsp2RecipientRecordLogLeaf::new(owner, record)?;
        let record_index = u64::try_from(self.next_record_index)
            .map_err(|_| Tsp2RecipientRecordLogError::CapacityExhausted)?;
        let empty = empty_subtree_hashes();
        let mut rows = [(0, 0, Hash384::ZERO); LOG_LEVELS];
        let mut current = leaf.hash(record_index);
        for parent_height in 1..=TSP2_RECIPIENT_RECORD_LOG_DEPTH {
            let child_height = parent_height - 1;
            current = if (record_index >> child_height) & 1 == 0 {
                branch_hash(parent_height, current, empty[usize::from(child_height)])
            } else {
                branch_hash(
                    parent_height,
                    self.frontier[usize::from(child_height)],
                    current,
                )
            };
            let node_index = if parent_height == TSP2_RECIPIENT_RECORD_LOG_DEPTH {
                0
            } else {
                record_index >> parent_height
            };
            rows[usize::from(child_height)] = (parent_height, node_index, current);
        }
        self.append_leaf(leaf)?;
        if self.tree_root != current {
            return Err(Tsp2RecipientRecordLogError::InconsistentFrontier);
        }
        Ok((record_index, rows))
    }

    fn append_leaf(
        &mut self,
        leaf: Tsp2RecipientRecordLogLeaf,
    ) -> Result<(), Tsp2RecipientRecordLogError> {
        self.validate()?;
        if self.next_record_index >= TSP2_RECIPIENT_RECORD_LOG_CAPACITY {
            return Err(Tsp2RecipientRecordLogError::CapacityExhausted);
        }
        let leaf_index = u64::try_from(self.next_record_index)
            .map_err(|_| Tsp2RecipientRecordLogError::CapacityExhausted)?;
        let leaf_hash = leaf.hash(leaf_index);
        let mut frontier = self.frontier;
        let full_tree_root = append_to_frontier(&mut frontier, leaf_index, leaf_hash);
        let next_record_index = self
            .next_record_index
            .checked_add(1)
            .ok_or(Tsp2RecipientRecordLogError::CapacityExhausted)?;
        let tree_root = if next_record_index == TSP2_RECIPIENT_RECORD_LOG_CAPACITY {
            let full_tree_root =
                full_tree_root.ok_or(Tsp2RecipientRecordLogError::InconsistentFrontier)?;
            // A full tree has no next append frontier.
            // Keep its root in the last slot so the compact state can still be verified.
            frontier[LOG_LEVELS - 1] = full_tree_root;
            full_tree_root
        } else {
            if full_tree_root.is_some() {
                return Err(Tsp2RecipientRecordLogError::InconsistentFrontier);
            }
            root_from_frontier(&frontier, next_record_index)?
        };
        self.frontier = frontier;
        self.tree_root = tree_root;
        self.next_record_index = next_record_index;
        Ok(())
    }
}

impl Default for Tsp2RecipientRecordLogState {
    fn default() -> Self {
        Self::empty()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Tsp2RecipientRecordLogLeaf {
    owner: SpendLock,
    record: Tsp2RecipientRecord,
}

impl Tsp2RecipientRecordLogLeaf {
    fn new(
        owner: SpendLock,
        record: Tsp2RecipientRecord,
    ) -> Result<Self, Tsp2RecipientRecordLogError> {
        let _ = record.digest_for_owner(owner)?;
        Ok(Self { owner, record })
    }

    fn hash(&self, record_index: u64) -> Hash384 {
        let record = self.record.encode();
        sha384_domain_hash(
            TSP2_RECIPIENT_RECORD_LOG_LEAF_DOMAIN,
            &[
                &TSP2_RECIPIENT_RECORD_LOG_LEAF_VERSION.to_be_bytes(),
                &record_index.to_be_bytes(),
                self.owner.as_bytes(),
                &record,
            ],
        )
    }
}

/// Private 64-level membership witness for one recipient record.
///
/// The leaf grammar remains explicit so a circuit can prove the canonical owner/record semantics
/// instead of a surrogate digest tree.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Tsp2RecipientRecordLogMembershipWitness {
    record_index: u64,
    owner: SpendLock,
    record: Tsp2RecipientRecord,
    siblings: [Hash384; LOG_LEVELS],
}

impl Tsp2RecipientRecordLogMembershipWitness {
    /// A path a node served; it counts only after [`Self::verify_against_state`].
    pub(crate) const fn from_parts(
        record_index: u64,
        owner: SpendLock,
        record: Tsp2RecipientRecord,
        siblings: [Hash384; LOG_LEVELS],
    ) -> Self {
        Self {
            record_index,
            owner,
            record,
            siblings,
        }
    }

    pub(crate) const fn record_index(&self) -> u64 {
        self.record_index
    }

    pub(crate) const fn siblings(&self) -> &[Hash384; LOG_LEVELS] {
        &self.siblings
    }

    /// Exposes only synthetic fixture paths to the cross-crate test.
    #[cfg(test)]
    pub(crate) fn fixture_path(&self) -> (u64, [Hash384; LOG_LEVELS]) {
        (self.record_index, self.siblings)
    }

    pub(crate) const fn owner(&self) -> SpendLock {
        self.owner
    }

    pub(crate) const fn record(&self) -> &Tsp2RecipientRecord {
        &self.record
    }

    #[cfg(test)]
    pub(crate) fn record_digest(&self) -> Result<Hash384, Tsp2RecipientRecordLogError> {
        Ok(self.record.digest_for_owner(self.owner)?)
    }

    /// Checks this witness at one compact log state.
    pub(crate) fn verify_against_state(
        &self,
        state: &Tsp2RecipientRecordLogState,
    ) -> Result<(), Tsp2RecipientRecordLogError> {
        state.validate()?;
        if u128::from(self.record_index) >= state.next_record_index {
            return Err(Tsp2RecipientRecordLogError::RecordNotAppended);
        }
        let leaf = Tsp2RecipientRecordLogLeaf::new(self.owner, self.record.clone())?;
        let mut index = self.record_index;
        let mut current = leaf.hash(self.record_index);
        for (level, sibling) in self.siblings.iter().enumerate() {
            let height =
                u8::try_from(level + 1).expect("fixed recipient-record log height fits u8");
            current = if index & 1 == 0 {
                branch_hash(height, current, *sibling)
            } else {
                branch_hash(height, *sibling, current)
            };
            index >>= 1;
        }
        if current != state.tree_root {
            return Err(Tsp2RecipientRecordLogError::WitnessRootMismatch);
        }
        Ok(())
    }
}

/// Sparse in-memory log used only to create local witnesses.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Tsp2RecipientRecordLog {
    leaves: BTreeMap<u64, Tsp2RecipientRecordLogLeaf>,
    branch_nodes: BTreeMap<(u8, u64), Hash384>,
    state: Tsp2RecipientRecordLogState,
}

impl Tsp2RecipientRecordLog {
    pub(crate) fn empty() -> Self {
        Self {
            leaves: BTreeMap::new(),
            branch_nodes: BTreeMap::new(),
            state: Tsp2RecipientRecordLogState::empty(),
        }
    }

    pub(crate) const fn state(&self) -> &Tsp2RecipientRecordLogState {
        &self.state
    }

    pub(crate) fn append(
        &mut self,
        owner: SpendLock,
        record: Tsp2RecipientRecord,
    ) -> Result<(), Tsp2RecipientRecordLogError> {
        self.state.validate()?;
        if self.state.next_record_index >= TSP2_RECIPIENT_RECORD_LOG_CAPACITY {
            return Err(Tsp2RecipientRecordLogError::CapacityExhausted);
        }
        let leaf = Tsp2RecipientRecordLogLeaf::new(owner, record)?;
        let record_index = u64::try_from(self.state.next_record_index)
            .map_err(|_| Tsp2RecipientRecordLogError::CapacityExhausted)?;
        if self.leaves.contains_key(&record_index) {
            return Err(Tsp2RecipientRecordLogError::InconsistentNode);
        }
        let mut current = leaf.hash(record_index);
        let mut branch_updates = Vec::with_capacity(LOG_LEVELS);
        for parent_height in 1..=TSP2_RECIPIENT_RECORD_LOG_DEPTH {
            let child_height = parent_height - 1;
            let child_index = record_index >> u32::from(child_height);
            let sibling = self.node_hash(child_height, child_index ^ 1)?;
            current = if child_index & 1 == 0 {
                branch_hash(parent_height, current, sibling)
            } else {
                branch_hash(parent_height, sibling, current)
            };
            let parent_index = if parent_height == TSP2_RECIPIENT_RECORD_LOG_DEPTH {
                0
            } else {
                record_index >> u32::from(parent_height)
            };
            branch_updates.push((parent_height, parent_index, current));
        }
        let mut next_state = self.state.clone();
        next_state.append_leaf(leaf.clone())?;
        if next_state.tree_root != current {
            return Err(Tsp2RecipientRecordLogError::InconsistentFrontier);
        }
        self.leaves.insert(record_index, leaf);
        for (height, index, hash) in branch_updates {
            self.branch_nodes.insert((height, index), hash);
        }
        self.state = next_state;
        Ok(())
    }

    pub(crate) fn membership_witness(
        &self,
        record_index: u64,
    ) -> Result<Tsp2RecipientRecordLogMembershipWitness, Tsp2RecipientRecordLogError> {
        if u128::from(record_index) >= self.state.next_record_index {
            return Err(Tsp2RecipientRecordLogError::RecordNotAppended);
        }
        let leaf = self
            .leaves
            .get(&record_index)
            .ok_or(Tsp2RecipientRecordLogError::InconsistentNode)?;
        let mut siblings = [Hash384::ZERO; LOG_LEVELS];
        for level in 0..TSP2_RECIPIENT_RECORD_LOG_DEPTH {
            let node_index = record_index >> u32::from(level);
            siblings[usize::from(level)] = self.node_hash(level, node_index ^ 1)?;
        }
        Ok(Tsp2RecipientRecordLogMembershipWitness {
            record_index,
            owner: leaf.owner,
            record: leaf.record.clone(),
            siblings,
        })
    }

    fn node_hash(&self, height: u8, index: u64) -> Result<Hash384, Tsp2RecipientRecordLogError> {
        let start = u128::from(index) << u32::from(height);
        if start >= self.state.next_record_index {
            return Ok(empty_subtree_hashes()[usize::from(height)]);
        }
        if height == 0 {
            return self
                .leaves
                .get(&index)
                .map(|leaf| leaf.hash(index))
                .ok_or(Tsp2RecipientRecordLogError::InconsistentNode);
        }
        self.branch_nodes
            .get(&(height, index))
            .copied()
            .ok_or(Tsp2RecipientRecordLogError::InconsistentNode)
    }
}

impl Default for Tsp2RecipientRecordLog {
    fn default() -> Self {
        Self::empty()
    }
}

fn copy_hash(bytes: &[u8]) -> [u8; 48] {
    let mut hash = [0; 48];
    hash.copy_from_slice(bytes);
    hash
}

fn empty_leaf_hash() -> Hash384 {
    sha384_domain_hash(
        TSP2_RECIPIENT_RECORD_LOG_EMPTY_LEAF_DOMAIN,
        &[&TSP2_RECIPIENT_RECORD_LOG_LEAF_VERSION.to_be_bytes()],
    )
}

fn branch_hash(height: u8, left: Hash384, right: Hash384) -> Hash384 {
    sha384_domain_hash(
        TSP2_RECIPIENT_RECORD_LOG_BRANCH_DOMAIN,
        &[
            &TSP2_RECIPIENT_RECORD_LOG_LEAF_VERSION.to_be_bytes(),
            &height.to_be_bytes(),
            left.as_bytes(),
            right.as_bytes(),
        ],
    )
}

fn empty_subtree_hashes() -> &'static [Hash384; EMPTY_LEVELS] {
    static EMPTY: OnceLock<[Hash384; EMPTY_LEVELS]> = OnceLock::new();
    EMPTY.get_or_init(|| {
        let mut hashes = [Hash384::ZERO; EMPTY_LEVELS];
        hashes[0] = empty_leaf_hash();
        let mut height = 1_u8;
        while height <= TSP2_RECIPIENT_RECORD_LOG_DEPTH {
            hashes[usize::from(height)] = branch_hash(
                height,
                hashes[usize::from(height - 1)],
                hashes[usize::from(height - 1)],
            );
            height += 1;
        }
        hashes
    })
}

fn append_to_frontier(
    frontier: &mut [Hash384; LOG_LEVELS],
    record_index: u64,
    leaf_hash: Hash384,
) -> Option<Hash384> {
    let empty = empty_subtree_hashes();
    let mut carry = leaf_hash;
    for level in 0..TSP2_RECIPIENT_RECORD_LOG_DEPTH {
        if (record_index >> u32::from(level)) & 1 == 0 {
            frontier[usize::from(level)] = carry;
            return None;
        }
        carry = branch_hash(level + 1, frontier[usize::from(level)], carry);
        frontier[usize::from(level)] = empty[usize::from(level)];
    }
    Some(carry)
}

fn root_from_frontier(
    frontier: &[Hash384; LOG_LEVELS],
    next_record_index: u128,
) -> Result<Hash384, Tsp2RecipientRecordLogError> {
    if next_record_index >= TSP2_RECIPIENT_RECORD_LOG_CAPACITY {
        return Err(Tsp2RecipientRecordLogError::InconsistentFrontier);
    }
    let empty = empty_subtree_hashes();
    let mut cursor = next_record_index;
    let mut current = empty[0];
    for level in 0..TSP2_RECIPIENT_RECORD_LOG_DEPTH {
        let frontier_node = frontier[usize::from(level)];
        if cursor & 1 == 0 {
            if frontier_node != empty[usize::from(level)] {
                return Err(Tsp2RecipientRecordLogError::InconsistentFrontier);
            }
            current = branch_hash(level + 1, current, empty[usize::from(level)]);
        } else {
            current = branch_hash(level + 1, frontier_node, current);
        }
        cursor >>= 1;
    }
    if cursor != 0 {
        return Err(Tsp2RecipientRecordLogError::InconsistentFrontier);
    }
    Ok(current)
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum Tsp2RecipientRecordLogError {
    #[error("TSP-2 recipient-record log state has the wrong canonical length")]
    CanonicalStateWrongLength,
    #[error("unsupported TSP-2 recipient-record log state version {received}")]
    UnsupportedCanonicalStateVersion { received: u16 },
    #[error("TSP-2 recipient-record log state has another descriptor")]
    CanonicalStateDescriptorMismatch,
    #[error("TSP-2 recipient-record log state has another depth {received}")]
    CanonicalStateDepthMismatch { received: u8 },
    #[error("TSP-2 recipient-record log state has another frontier count {received}")]
    CanonicalStateFrontierCountMismatch { received: u8 },
    #[error("TSP-2 recipient-record log root must not be zero")]
    ZeroTreeRoot,
    #[error("TSP-2 recipient-record log cursor is out of range")]
    CursorOutOfRange,
    #[error("TSP-2 recipient-record log frontier is inconsistent")]
    InconsistentFrontier,
    #[error("TSP-2 recipient-record log state root does not match its frontier")]
    StateRootMismatch,
    #[error("TSP-2 recipient-record log is full")]
    CapacityExhausted,
    #[error("TSP-2 recipient record was not appended at this log state")]
    RecordNotAppended,
    #[error("TSP-2 recipient-record log witness does not match its tree root")]
    WitnessRootMismatch,
    #[error("TSP-2 recipient-record log has an inconsistent retained node")]
    InconsistentNode,
    #[error(transparent)]
    Registry(#[from] Tsp2RecipientRegistryError),
}

#[cfg(test)]
mod tests;
