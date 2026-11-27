//! Bounded local sibling updates for the encrypted wallet inventory.
use super::*;

pub(crate) struct Tsp2NoteTreeLocalAppend {
    pub state: Tsp2NoteTreeState,
    pub leaf_index: u64,
    pub partial: [Hash384; NOTE_TREE_LEVELS],
    pub siblings: [Hash384; NOTE_TREE_LEVELS],
}

impl Tsp2NoteTreeState {
    pub(crate) fn local_append(
        &self,
        note_commitment: Hash384,
        capsule_digest: Hash384,
        creation_lineage_commitment: Hash384,
    ) -> Result<Tsp2NoteTreeLocalAppend, Tsp2NoteTreeError> {
        self.validate()?;
        let index = u64::try_from(self.next_leaf_index)
            .map_err(|_| Tsp2NoteTreeError::CapacityExhausted)?;
        let leaf =
            Tsp2NoteTreeLeaf::new(note_commitment, capsule_digest, creation_lineage_commitment)?;
        let empty = empty_subtree_hashes();
        let mut partial = [Hash384::ZERO; NOTE_TREE_LEVELS];
        let mut siblings = [Hash384::ZERO; NOTE_TREE_LEVELS];
        let mut current = leaf.hash(index);
        for level in 0..TSP2_NOTE_TREE_DEPTH {
            let at = usize::from(level);
            partial[at] = current;
            siblings[at] = if (index >> level) & 1 == 1 {
                self.frontier[at]
            } else {
                empty[at]
            };
            current = if (index >> level) & 1 == 1 {
                note_branch_hash(level + 1, self.frontier[at], current)
            } else {
                note_branch_hash(level + 1, current, empty[at])
            };
        }
        let mut state = self.clone();
        state.append_leaf(leaf)?;
        if current != state.tree_root {
            return Err(Tsp2NoteTreeError::StateRootMismatch);
        }
        Ok(Tsp2NoteTreeLocalAppend {
            state,
            leaf_index: index,
            partial,
            siblings,
        })
    }
}
