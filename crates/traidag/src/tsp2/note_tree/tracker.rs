//! Track the compact note tree and the wallet's own membership paths during a
//! finalized log scan. Derive spend paths locally.

use std::collections::BTreeMap;

use tenrai_primitives::Hash384;

use super::{
    NOTE_TREE_LEVELS, TSP2_NOTE_TREE_DEPTH, Tsp2NoteTreeError, Tsp2NoteTreeLeaf,
    Tsp2NoteTreeMembershipWitness, Tsp2NoteTreeState, empty_subtree_hashes, note_branch_hash,
};

/// The compact note-tree state and the paths of the leaves a wallet tracks. It has no `Debug`:
/// which leaves it tracks is private.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct Tsp2NoteTreeTracker {
    state: Tsp2NoteTreeState,
    paths: BTreeMap<u64, TrackedPath>,
}

#[derive(Clone, Eq, PartialEq)]
struct TrackedPath {
    leaf: Tsp2NoteTreeLeaf,
    siblings: [Hash384; NOTE_TREE_LEVELS],
}

impl Tsp2NoteTreeTracker {
    /// Starts at the compact state of one finalized cut. Leaves before it cannot be tracked.
    pub(crate) fn from_state(state: Tsp2NoteTreeState) -> Result<Self, Tsp2NoteTreeError> {
        state.validate()?;
        Ok(Self {
            state,
            paths: BTreeMap::new(),
        })
    }

    pub(crate) const fn state(&self) -> &Tsp2NoteTreeState {
        &self.state
    }

    /// The tracked leaves, in log order.
    #[cfg(test)]
    pub(crate) fn tracked(&self) -> impl Iterator<Item = u64> + '_ {
        self.paths.keys().copied()
    }

    /// Appends the next leaf of the log and returns its index; with `track`, keeps its path.
    pub(crate) fn append(
        &mut self,
        note_commitment: Hash384,
        capsule_digest: Hash384,
        creation_lineage_commitment: Hash384,
        track: bool,
    ) -> Result<u64, Tsp2NoteTreeError> {
        let leaf =
            Tsp2NoteTreeLeaf::new(note_commitment, capsule_digest, creation_lineage_commitment)?;
        let leaf_index = u64::try_from(self.state.next_leaf_index)
            .map_err(|_| Tsp2NoteTreeError::CapacityExhausted)?;
        let empty = empty_subtree_hashes();
        let frontier = self.state.frontier;
        // `partial[h]` is the height-h subtree root after inserting the new leaf.
        // For a tracked leaf to its left, this is the sibling where
        // the two leaf indices first diverge when read from the root.
        let mut partial = [Hash384::ZERO; NOTE_TREE_LEVELS];
        let mut current = leaf.hash(leaf_index);
        for level in 0..TSP2_NOTE_TREE_DEPTH {
            partial[usize::from(level)] = current;
            current = if (leaf_index >> level) & 1 == 1 {
                note_branch_hash(level + 1, frontier[usize::from(level)], current)
            } else {
                note_branch_hash(level + 1, current, empty[usize::from(level)])
            };
        }
        self.state.append_leaf(leaf)?;
        for (&tracked, path) in &mut self.paths {
            let level = 63 - (tracked ^ leaf_index).leading_zeros();
            path.siblings[level as usize] = partial[level as usize];
        }
        if track {
            let siblings = std::array::from_fn(|level| {
                if (leaf_index >> level) & 1 == 1 {
                    frontier[level]
                } else {
                    empty[level]
                }
            });
            self.paths
                .insert(leaf_index, TrackedPath { leaf, siblings });
        }
        Ok(leaf_index)
    }

    /// The siblings of a tracked leaf, for a wallet that saves its state.
    pub(crate) fn siblings(&self, leaf_index: u64) -> Option<&[Hash384; NOTE_TREE_LEVELS]> {
        self.paths.get(&leaf_index).map(|path| &path.siblings)
    }

    /// Tracks a leaf again from its saved path, which must verify at the current state.
    pub(crate) fn restore_path(
        &mut self,
        leaf_index: u64,
        note_commitment: Hash384,
        capsule_digest: Hash384,
        creation_lineage_commitment: Hash384,
        siblings: [Hash384; NOTE_TREE_LEVELS],
    ) -> Result<(), Tsp2NoteTreeError> {
        let leaf =
            Tsp2NoteTreeLeaf::new(note_commitment, capsule_digest, creation_lineage_commitment)?;
        Tsp2NoteTreeMembershipWitness {
            leaf_index,
            note_commitment,
            capsule_digest,
            creation_lineage_commitment,
            siblings,
        }
        .verify_against_state(&self.state)?;
        self.paths
            .insert(leaf_index, TrackedPath { leaf, siblings });
        Ok(())
    }

    /// Stops tracking a leaf, once its note is spent.
    pub(crate) fn forget(&mut self, leaf_index: u64) {
        self.paths.remove(&leaf_index);
    }

    /// The membership witness of a tracked leaf at the current state.
    pub(crate) fn membership_witness(
        &self,
        leaf_index: u64,
    ) -> Result<Tsp2NoteTreeMembershipWitness, Tsp2NoteTreeError> {
        let path = self
            .paths
            .get(&leaf_index)
            .ok_or(Tsp2NoteTreeError::LeafNotTracked)?;
        let witness = Tsp2NoteTreeMembershipWitness {
            leaf_index,
            note_commitment: path.leaf.note_commitment,
            capsule_digest: path.leaf.capsule_digest,
            creation_lineage_commitment: path.leaf.creation_lineage_commitment,
            siblings: path.siblings,
        };
        witness.verify_against_state(&self.state)?;
        Ok(witness)
    }
}

#[cfg(test)]
mod tests;
