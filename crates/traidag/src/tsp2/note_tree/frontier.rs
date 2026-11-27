use super::*;

impl Tsp2NoteTreeMembershipWitness {
    /// Exposes only synthetic fixture paths to the cross-crate test.
    #[cfg(test)]
    pub(crate) fn fixture_path(&self) -> (u64, [Hash384; NOTE_TREE_LEVELS]) {
        (self.leaf_index, self.siblings)
    }

    /// The sibling path, for the local prover input only.
    pub(crate) const fn siblings(&self) -> &[Hash384; NOTE_TREE_LEVELS] {
        &self.siblings
    }

    /// Rebuild a private membership path from retained hashes and a certified frontier.
    /// Check the retained leaf against its commitments and keep the path local.
    #[cfg(test)]
    pub(crate) fn from_history<R: Tsp2NoteTreeHistoryReader>(
        state: &Tsp2NoteTreeState,
        leaf_index: u64,
        note_commitment: Hash384,
        capsule_digest: Hash384,
        creation_lineage_commitment: Hash384,
        reader: &R,
    ) -> Result<Self, Tsp2NoteTreeWitnessHistoryError> {
        state.validate()?;
        if u128::from(leaf_index) >= state.next_leaf_index {
            return Err(Tsp2NoteTreeError::LeafNotAppended.into());
        }

        let expected_leaf_hash = note_leaf_hash(
            leaf_index,
            note_commitment,
            capsule_digest,
            creation_lineage_commitment,
        );
        match reader.retained_leaf_hash(leaf_index)? {
            Some(actual) if actual == expected_leaf_hash => {}
            Some(_) => return Err(Tsp2NoteTreeWitnessHistoryError::LeafMismatch),
            None => return Err(Tsp2NoteTreeWitnessHistoryError::MissingLeaf),
        }

        let empty = empty_subtree_hashes();
        let mut siblings = [Hash384::ZERO; NOTE_TREE_LEVELS];
        for (level, sibling_hash) in siblings.iter_mut().enumerate() {
            let height = u8::try_from(level).expect("fixed TSP-2 note-tree height fits u8");
            let node_index = (leaf_index >> u32::from(height)) ^ 1;
            let start = u128::from(node_index) << u32::from(height);
            let stored = if height == 0 {
                reader.retained_leaf_hash(node_index)
            } else {
                reader.retained_branch_hash(state.next_leaf_index(), height, node_index)
            };

            *sibling_hash = match (start >= state.next_leaf_index, stored) {
                (true, Ok(None)) => empty[usize::from(height)],
                (true, Ok(Some(_))) => {
                    return Err(Tsp2NoteTreeWitnessHistoryError::UnexpectedEmptySubtree);
                }
                (true, Err(error)) => return Err(error.into()),
                (false, Ok(Some(hash))) => hash,
                (false, Ok(None)) => return Err(Tsp2NoteTreeWitnessHistoryError::MissingBranch),
                (false, Err(error)) => return Err(error.into()),
            };
        }

        let witness = Self {
            leaf_index,
            note_commitment,
            capsule_digest,
            creation_lineage_commitment,
            siblings,
        };
        witness.verify_against_state(state)?;
        Ok(witness)
    }

    pub(super) fn root(&self) -> Hash384 {
        let mut index = self.leaf_index;
        let mut current = note_leaf_hash(
            self.leaf_index,
            self.note_commitment,
            self.capsule_digest,
            self.creation_lineage_commitment,
        );
        for (level, sibling) in self.siblings.iter().enumerate() {
            let height = u8::try_from(level + 1).expect("fixed TSP-2 note-tree height fits u8");
            current = if index & 1 == 0 {
                note_branch_hash(height, current, *sibling)
            } else {
                note_branch_hash(height, *sibling, current)
            };
            index >>= 1;
        }
        current
    }

    #[cfg(test)]
    pub(super) fn verify_against(&self, tree: &Tsp2NoteTree) -> Result<(), Tsp2NoteTreeError> {
        if u128::from(self.leaf_index) >= tree.next_leaf_index {
            return Err(Tsp2NoteTreeError::LeafNotAppended);
        }
        let leaf = tree
            .leaves
            .get(&self.leaf_index)
            .ok_or(Tsp2NoteTreeError::InconsistentNode)?;
        if leaf.note_commitment != self.note_commitment
            || leaf.capsule_digest != self.capsule_digest
            || leaf.creation_lineage_commitment != self.creation_lineage_commitment
        {
            return Err(Tsp2NoteTreeError::WitnessLeafMismatch);
        }
        self.verify_against_state(&tree.state())
    }

    /// Verifies this private path against one compact, certified TSP-2 tree state.
    ///
    /// The leaf index and path remain crate-private witness material. This does not reconstruct
    /// historical paths from a compact state; it only checks a path the wallet has already retained
    /// against its root and append cursor.
    pub(crate) fn verify_against_state(
        &self,
        state: &Tsp2NoteTreeState,
    ) -> Result<(), Tsp2NoteTreeError> {
        self.require_membership_at(state.membership_anchor()?)
    }

    /// Requires this opaque path to carry the public leaf commitments supplied by a locally
    /// recovered note and capsule.
    ///
    /// The leaf index and sibling path remain private witness data. This method returns neither; it
    /// only prevents a valid path from being combined with another note opening or capsule digest.
    #[cfg(test)]
    pub(crate) fn require_leaf_binding(
        &self,
        note_commitment: Hash384,
        capsule_digest: Hash384,
        creation_lineage_commitment: Hash384,
    ) -> Result<(), Tsp2NoteTreeError> {
        Tsp2NoteTreeLeaf::new(note_commitment, capsule_digest, creation_lineage_commitment)?;
        if self.note_commitment != note_commitment
            || self.capsule_digest != capsule_digest
            || self.creation_lineage_commitment != creation_lineage_commitment
        {
            return Err(Tsp2NoteTreeError::WitnessLeafMismatch);
        }
        Ok(())
    }

    /// Produces a nullifier binding without exposing this witness's source coordinate. The note
    /// opening validates its commitment first.
    #[cfg(test)]
    pub(crate) fn nullifier_binding(
        &self,
        opening: &super::super::note_opening::Tsp2NoteOpening,
    ) -> Result<super::super::nullifier::Tsp2NoteNullifierBinding, super::super::Tsp2NoteOpeningError>
    {
        opening.nullifier_binding(self.leaf_index, self.note_commitment)
    }

    /// Requires this private witness to belong to the opaque TSP-2 root-and-cursor binding selected
    /// by finalized state.
    ///
    /// The caller obtains the anchor only from a structurally valid compact state and is
    /// responsible for obtaining that state through the finality-bound TSP-2 private-note-log path.
    /// No source coordinate, path, note commitment, or capsule digest leaves this method.
    pub(crate) fn require_membership_at(
        &self,
        anchor: Tsp2NoteTreeMembershipAnchor,
    ) -> Result<(), Tsp2NoteTreeError> {
        if u128::from(self.leaf_index) >= anchor.next_leaf_index {
            return Err(Tsp2NoteTreeError::LeafNotAppended);
        }
        Tsp2NoteTreeLeaf::new(
            self.note_commitment,
            self.capsule_digest,
            self.creation_lineage_commitment,
        )?;
        if self.root() != anchor.tree_root {
            return Err(Tsp2NoteTreeError::WitnessRootMismatch);
        }
        Ok(())
    }
}

/// Sparse, append-only TSP-2 private-note state.
///
/// `leaves` and `branch_nodes` exist solely to produce bounded local membership paths in this
/// model. Neither is a persistence format. The committed state consists only of the tree root,
/// append cursor, and the fixed-width frontier below.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg(test)]
pub struct Tsp2NoteTree {
    pub(super) leaves: BTreeMap<u64, Tsp2NoteTreeLeaf>,
    pub(super) branch_nodes: BTreeMap<(u8, u64), Hash384>,
    pub(super) frontier: [Hash384; NOTE_TREE_LEVELS],
    pub(super) tree_root: Hash384,
    pub(super) next_leaf_index: u128,
}

#[cfg(test)]
impl Tsp2NoteTree {
    /// Builds the canonical empty, fixed-depth note tree without preallocating leaves.
    pub fn empty() -> Self {
        let state = Tsp2NoteTreeState::empty();
        Self {
            leaves: BTreeMap::new(),
            branch_nodes: BTreeMap::new(),
            frontier: state.frontier,
            tree_root: state.tree_root,
            next_leaf_index: state.next_leaf_index,
        }
    }

    /// Returns the authenticated append-only Merkle root.
    pub const fn tree_root(&self) -> Hash384 {
        self.tree_root
    }

    /// Returns the number of appended leaves as a fixed-width consensus integer.
    pub const fn next_leaf_index(&self) -> u128 {
        self.next_leaf_index
    }

    /// Returns the compact state needed to restore and append this tree without
    /// retaining every historical note locally.
    pub fn state(&self) -> Tsp2NoteTreeState {
        Tsp2NoteTreeState {
            tree_root: self.tree_root,
            next_leaf_index: self.next_leaf_index,
            frontier: self.frontier,
        }
    }

    /// Commits the root, append cursor, fixed depth, and all 64 frontier nodes.
    pub fn state_commitment(&self) -> Hash384 {
        self.state().state_commitment()
    }

    /// Appends one note commitment and its recovery-capsule digest.
    ///
    /// The canonical index is private state-transition data. This method does not return it, so no
    /// caller can accidentally turn it into a public transaction source reference.
    pub(crate) fn append(
        &mut self,
        note_commitment: Hash384,
        capsule_digest: Hash384,
        creation_lineage_commitment: Hash384,
    ) -> Result<(), Tsp2NoteTreeError> {
        let leaf =
            Tsp2NoteTreeLeaf::new(note_commitment, capsule_digest, creation_lineage_commitment)?;
        let mut next_state = self.state();
        next_state.validate()?;
        let leaf_index = u64::try_from(next_state.next_leaf_index)
            .map_err(|_| Tsp2NoteTreeError::CapacityExhausted)?;
        if self.leaves.contains_key(&leaf_index) {
            return Err(Tsp2NoteTreeError::InconsistentNode);
        }

        let leaf_hash = leaf.hash(leaf_index);
        let mut branch_updates = Vec::with_capacity(NOTE_TREE_LEVELS);
        let mut current = leaf_hash;
        for parent_height in 1..=TSP2_NOTE_TREE_DEPTH {
            let child_height = parent_height - 1;
            let child_index = leaf_index >> u32::from(child_height);
            let sibling = self.node_hash(child_height, child_index ^ 1)?;
            current = if child_index & 1 == 0 {
                note_branch_hash(parent_height, current, sibling)
            } else {
                note_branch_hash(parent_height, sibling, current)
            };
            let parent_index = if parent_height == TSP2_NOTE_TREE_DEPTH {
                0
            } else {
                leaf_index >> u32::from(parent_height)
            };
            branch_updates.push((parent_height, parent_index, current));
        }

        next_state.append_leaf(leaf)?;
        if next_state.tree_root != current {
            return Err(Tsp2NoteTreeError::InconsistentFrontier);
        }

        self.leaves.insert(leaf_index, leaf);
        for (height, index, hash) in branch_updates {
            self.branch_nodes.insert((height, index), hash);
        }
        self.frontier = next_state.frontier;
        self.tree_root = next_state.tree_root;
        self.next_leaf_index = next_state.next_leaf_index;
        Ok(())
    }

    /// Builds a bounded local membership witness. The index remains private
    /// circuit material and is not part of any TSP-2 wire surface.
    pub(crate) fn membership_witness(
        &self,
        leaf_index: u64,
    ) -> Result<Tsp2NoteTreeMembershipWitness, Tsp2NoteTreeError> {
        if u128::from(leaf_index) >= self.next_leaf_index {
            return Err(Tsp2NoteTreeError::LeafNotAppended);
        }
        let leaf = *self
            .leaves
            .get(&leaf_index)
            .ok_or(Tsp2NoteTreeError::InconsistentNode)?;
        let mut siblings = [Hash384::ZERO; NOTE_TREE_LEVELS];
        for level in 0..TSP2_NOTE_TREE_DEPTH {
            let node_index = leaf_index >> u32::from(level);
            siblings[usize::from(level)] = self.node_hash(level, node_index ^ 1)?;
        }
        Ok(Tsp2NoteTreeMembershipWitness {
            leaf_index,
            note_commitment: leaf.note_commitment,
            capsule_digest: leaf.capsule_digest,
            creation_lineage_commitment: leaf.creation_lineage_commitment,
            siblings,
        })
    }

    pub(super) fn node_hash(&self, height: u8, index: u64) -> Result<Hash384, Tsp2NoteTreeError> {
        let start = u128::from(index) << u32::from(height);
        if start >= self.next_leaf_index {
            return Ok(empty_subtree_hashes()[usize::from(height)]);
        }

        if height == 0 {
            return self
                .leaves
                .get(&index)
                .copied()
                .map(|leaf| leaf.hash(index))
                .ok_or(Tsp2NoteTreeError::InconsistentNode);
        }

        self.branch_nodes
            .get(&(height, index))
            .copied()
            .ok_or(Tsp2NoteTreeError::InconsistentNode)
    }
}

#[cfg(test)]
impl Default for Tsp2NoteTree {
    fn default() -> Self {
        Self::empty()
    }
}

#[cfg(test)]
impl Tsp2NoteTreeHistoryReader for Tsp2NoteTree {
    fn retained_leaf_hash(
        &self,
        leaf_index: u64,
    ) -> Result<Option<Hash384>, Tsp2NoteTreeHistoryReadError> {
        Ok(self
            .leaves
            .get(&leaf_index)
            .copied()
            .map(|leaf| leaf.hash(leaf_index)))
    }

    fn retained_branch_hash(
        &self,
        effective_note_cursor: u128,
        height: u8,
        node_index: u64,
    ) -> Result<Option<Hash384>, Tsp2NoteTreeHistoryReadError> {
        if effective_note_cursor != self.next_leaf_index {
            return Err(Tsp2NoteTreeHistoryReadError::Unavailable);
        }
        Ok(self.branch_nodes.get(&(height, node_index)).copied())
    }
}

pub(super) fn state_commitment(
    tree_root: Hash384,
    next_leaf_index: u128,
    frontier: &[Hash384; NOTE_TREE_LEVELS],
) -> Hash384 {
    let mut frontier_bytes = [0; NOTE_TREE_FRONTIER_BYTES];
    for (index, node) in frontier.iter().enumerate() {
        let offset = index * 48;
        frontier_bytes[offset..offset + 48].copy_from_slice(node.as_bytes());
    }
    sha384_domain_hash(
        TSP2_NOTE_TREE_STATE_DOMAIN,
        &[
            &TSP2_NOTE_TREE_STATE_VERSION.to_be_bytes(),
            tsp2_note_tree_descriptor_digest().as_bytes(),
            &TSP2_NOTE_TREE_DEPTH.to_be_bytes(),
            &TSP2_NOTE_TREE_FRONTIER_NODES.to_be_bytes(),
            tree_root.as_bytes(),
            &next_leaf_index.to_be_bytes(),
            &frontier_bytes,
        ],
    )
}

pub(super) fn note_leaf_hash(
    leaf_index: u64,
    note_commitment: Hash384,
    capsule_digest: Hash384,
    creation_lineage_commitment: Hash384,
) -> Hash384 {
    sha384_domain_hash(
        TSP2_NOTE_TREE_LEAF_DOMAIN,
        &[
            &TSP2_NOTE_TREE_LEAF_VERSION.to_be_bytes(),
            &leaf_index.to_be_bytes(),
            note_commitment.as_bytes(),
            capsule_digest.as_bytes(),
            creation_lineage_commitment.as_bytes(),
        ],
    )
}

pub(super) fn empty_leaf_hash() -> Hash384 {
    sha384_domain_hash(
        TSP2_NOTE_TREE_EMPTY_LEAF_DOMAIN,
        &[&TSP2_NOTE_TREE_LEAF_VERSION.to_be_bytes()],
    )
}

pub(super) fn note_branch_hash(height: u8, left: Hash384, right: Hash384) -> Hash384 {
    sha384_domain_hash(
        TSP2_NOTE_TREE_BRANCH_DOMAIN,
        &[
            &TSP2_NOTE_TREE_LEAF_VERSION.to_be_bytes(),
            &height.to_be_bytes(),
            left.as_bytes(),
            right.as_bytes(),
        ],
    )
}

pub(super) fn empty_subtree_hashes() -> &'static [Hash384; NOTE_TREE_EMPTY_LEVELS] {
    static EMPTY: OnceLock<[Hash384; NOTE_TREE_EMPTY_LEVELS]> = OnceLock::new();
    EMPTY.get_or_init(|| {
        let mut hashes = [Hash384::ZERO; NOTE_TREE_EMPTY_LEVELS];
        hashes[0] = empty_leaf_hash();
        let mut height = 1_u8;
        while height <= TSP2_NOTE_TREE_DEPTH {
            hashes[usize::from(height)] = note_branch_hash(
                height,
                hashes[usize::from(height - 1)],
                hashes[usize::from(height - 1)],
            );
            height += 1;
        }
        hashes
    })
}

/// Extends the canonical frontier and returns the root only when that append
/// fills all `2^64` leaves. In that full state the 64-node frontier resets to
/// canonical empty nodes while the separately committed tree root remains.
pub(super) fn append_to_frontier(
    frontier: &mut [Hash384; NOTE_TREE_LEVELS],
    leaf_index: u64,
    leaf_hash: Hash384,
) -> Option<Hash384> {
    let empty = empty_subtree_hashes();
    let mut carry = leaf_hash;
    for level in 0..TSP2_NOTE_TREE_DEPTH {
        if (leaf_index >> u32::from(level)) & 1 == 0 {
            frontier[usize::from(level)] = carry;
            return None;
        }
        carry = note_branch_hash(level + 1, frontier[usize::from(level)], carry);
        frontier[usize::from(level)] = empty[usize::from(level)];
    }
    Some(carry)
}

/// One private append reconstructed from a dense, finalized TSP-2 note-history stream.
pub(in crate::tsp2) struct Tsp2NoteTreeSnapshotAppend {
    pub(super) leaf_index: u64,
}

impl Tsp2NoteTreeSnapshotAppend {
    pub(in crate::tsp2) const fn leaf_index(&self) -> u64 {
        self.leaf_index
    }
}

/// Constant-memory accumulator shared by authenticated history rebuilding and core-derived TSP-2
/// storage staging.
///
/// It accepts already authenticated raw leaf hashes because a snapshot cannot recover the private
/// note opening that created them. The dedicated `prepare_next_note` entry point keeps live staging
/// on the same canonical leaf and branch calculation without exposing it outside the core.
pub(in crate::tsp2) struct Tsp2NoteTreeSnapshotAccumulator {
    pub(super) state: Tsp2NoteTreeState,
}

impl Tsp2NoteTreeSnapshotAccumulator {
    /// Restores one already authenticated compact state before deriving its
    /// next append. This validates the state before any leaf index is used.
    pub(in crate::tsp2) fn from_state(
        state: &Tsp2NoteTreeState,
    ) -> Result<Self, Tsp2NoteTreeError> {
        state.validate()?;
        Ok(Self {
            state: state.clone(),
        })
    }

    pub(in crate::tsp2) const fn state(&self) -> &Tsp2NoteTreeState {
        &self.state
    }

    /// Derives the next leaf and all required branch writes from public output
    /// commitments. The implicit ordinal is always the authenticated cursor;
    /// callers cannot provide or override it.
    pub(in crate::tsp2) fn prepare_next_note(
        &self,
        note_commitment: Hash384,
        capsule_digest: Hash384,
        creation_lineage_commitment: Hash384,
    ) -> Result<(Self, Tsp2NoteTreeSnapshotAppend), Tsp2NoteTreeError> {
        self.state.validate()?;
        let leaf =
            Tsp2NoteTreeLeaf::new(note_commitment, capsule_digest, creation_lineage_commitment)?;
        let leaf_index = u64::try_from(self.state.next_leaf_index)
            .map_err(|_| Tsp2NoteTreeError::CapacityExhausted)?;
        self.prepare_next_leaf_hash(leaf.hash(leaf_index))
    }

    /// Adds the next leaf in implicit ordinal order and materializes every
    /// nonempty parent hash needed by later bounded witness recovery.
    pub(in crate::tsp2) fn prepare_next_leaf_hash(
        &self,
        leaf_hash: Hash384,
    ) -> Result<(Self, Tsp2NoteTreeSnapshotAppend), Tsp2NoteTreeError> {
        self.state.validate()?;
        if self.state.next_leaf_index >= TSP2_NOTE_TREE_CAPACITY {
            return Err(Tsp2NoteTreeError::CapacityExhausted);
        }

        let leaf_index = u64::try_from(self.state.next_leaf_index)
            .map_err(|_| Tsp2NoteTreeError::CapacityExhausted)?;
        let empty = empty_subtree_hashes();
        let mut current = leaf_hash;
        for parent_height in 1..=TSP2_NOTE_TREE_DEPTH {
            let child_height = parent_height - 1;
            let child_index = leaf_index >> u32::from(child_height);
            let sibling = if child_index & 1 == 0 {
                empty[usize::from(child_height)]
            } else {
                self.state.frontier[usize::from(child_height)]
            };
            current = if child_index & 1 == 0 {
                note_branch_hash(parent_height, current, sibling)
            } else {
                note_branch_hash(parent_height, sibling, current)
            };
        }

        let mut frontier = self.state.frontier;
        let full_tree_root = append_to_frontier(&mut frontier, leaf_index, leaf_hash);
        let next_leaf_index = self
            .state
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
        if tree_root != current {
            return Err(Tsp2NoteTreeError::InconsistentFrontier);
        }

        let next_state = Tsp2NoteTreeState {
            tree_root,
            next_leaf_index,
            frontier,
        };
        next_state.validate()?;
        Ok((
            Self { state: next_state },
            Tsp2NoteTreeSnapshotAppend { leaf_index },
        ))
    }
}

pub(super) fn root_from_frontier(
    frontier: &[Hash384; NOTE_TREE_LEVELS],
    next_leaf_index: u128,
) -> Result<Hash384, Tsp2NoteTreeError> {
    if next_leaf_index >= TSP2_NOTE_TREE_CAPACITY {
        return Err(Tsp2NoteTreeError::InconsistentFrontier);
    }

    let empty = empty_subtree_hashes();
    let mut cursor = next_leaf_index;
    let mut current = empty[0];
    for level in 0..TSP2_NOTE_TREE_DEPTH {
        let frontier_node = frontier[usize::from(level)];
        if cursor & 1 == 0 {
            if frontier_node != empty[usize::from(level)] {
                return Err(Tsp2NoteTreeError::InconsistentFrontier);
            }
            current = note_branch_hash(level + 1, current, empty[usize::from(level)]);
        } else {
            current = note_branch_hash(level + 1, frontier_node, current);
        }
        cursor >>= 1;
    }
    if cursor != 0 {
        return Err(Tsp2NoteTreeError::InconsistentFrontier);
    }
    Ok(current)
}
