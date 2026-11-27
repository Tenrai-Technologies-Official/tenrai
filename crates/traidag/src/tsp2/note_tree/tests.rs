use super::*;
use std::collections::BTreeMap;

mod frontier;
use frontier::*;
mod retained;

fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

#[derive(Default)]
struct RetainedHistory {
    leaves: BTreeMap<u64, Hash384>,
    branches: BTreeMap<(u8, u64), Hash384>,
    cursor: u128,
    unavailable: bool,
}

impl RetainedHistory {
    fn from_tree(tree: &Tsp2NoteTree) -> Self {
        Self {
            leaves: tree
                .leaves
                .iter()
                .map(|(index, leaf)| (*index, leaf.hash(*index)))
                .collect(),
            branches: tree.branch_nodes.clone(),
            cursor: tree.next_leaf_index(),
            unavailable: false,
        }
    }
}

impl Tsp2NoteTreeHistoryReader for RetainedHistory {
    fn retained_leaf_hash(
        &self,
        leaf_index: u64,
    ) -> Result<Option<Hash384>, Tsp2NoteTreeHistoryReadError> {
        if self.unavailable {
            return Err(Tsp2NoteTreeHistoryReadError::Unavailable);
        }
        Ok(self.leaves.get(&leaf_index).copied())
    }

    fn retained_branch_hash(
        &self,
        effective_note_cursor: u128,
        height: u8,
        node_index: u64,
    ) -> Result<Option<Hash384>, Tsp2NoteTreeHistoryReadError> {
        if self.unavailable || effective_note_cursor != self.cursor {
            return Err(Tsp2NoteTreeHistoryReadError::Unavailable);
        }
        Ok(self.branches.get(&(height, node_index)).copied())
    }
}

#[derive(Default)]
struct VersionedRetainedHistory {
    leaves: BTreeMap<u64, Hash384>,
    branches: BTreeMap<(u8, u64), BTreeMap<u128, Hash384>>,
}

impl VersionedRetainedHistory {
    fn retain_tree(&mut self, tree: &Tsp2NoteTree) {
        self.leaves.extend(
            tree.leaves
                .iter()
                .map(|(index, leaf)| (*index, leaf.hash(*index))),
        );
        let cursor = tree.next_leaf_index();
        for (&coordinate, &hash) in &tree.branch_nodes {
            let versions = self.branches.entry(coordinate).or_default();
            if versions.last_key_value().map(|(_, latest)| *latest) != Some(hash) {
                versions.insert(cursor, hash);
            }
        }
    }
}

impl Tsp2NoteTreeHistoryReader for VersionedRetainedHistory {
    fn retained_leaf_hash(
        &self,
        leaf_index: u64,
    ) -> Result<Option<Hash384>, Tsp2NoteTreeHistoryReadError> {
        Ok(self.leaves.get(&leaf_index).copied())
    }

    fn retained_branch_hash(
        &self,
        effective_note_cursor: u128,
        height: u8,
        node_index: u64,
    ) -> Result<Option<Hash384>, Tsp2NoteTreeHistoryReadError> {
        Ok(self
            .branches
            .get(&(height, node_index))
            .and_then(|versions| versions.range(..=effective_note_cursor).next_back())
            .map(|(_, hash)| *hash))
    }
}
