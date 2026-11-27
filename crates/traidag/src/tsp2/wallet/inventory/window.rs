//! Reopens at most two local source notes and verifies their paths at the certified root.
use super::inventory_change::watch_value;
use super::inventory_io::{
    Tsp2InventoryCommand as Command, Tsp2InventoryOperation as Operation, Tsp2InventoryRequest,
};
use super::inventory_pages::Tsp2InventoryTree;
use super::inventory_state::{self, Tsp2PagedInventory};
use super::{Tsp2OwnedNote, Tsp2WalletAccount, Tsp2WalletAnchor, Tsp2WalletError, Tsp2WalletNotes};
use rand_core::{CryptoRng, RngCore};
use std::collections::VecDeque;
use tenrai_primitives::Hash384;

pub struct Tsp2InventorySourceWindow {
    state: Tsp2PagedInventory,
    leaves: VecDeque<u64>,
    notes: Tsp2WalletNotes,
    opened: Option<Tsp2OwnedNote>,
    siblings: [Hash384; 64],
    level: u8,
    operation: Option<Operation>,
    done: bool,
    allow_missing: bool,
}
impl Tsp2InventorySourceWindow {
    pub fn new(
        state: &Tsp2PagedInventory,
        anchor: &Tsp2WalletAnchor,
        leaves: &[u64],
    ) -> Result<Self, Tsp2WalletError> {
        if state.verified_height != anchor.height()
            || &state.tree != anchor.note_tree_state()
            || state.nullifier_root != anchor.permanent_nullifier_root()
            || leaves.is_empty()
            || leaves.len() > 2
            || (leaves.len() == 2 && leaves[0] == leaves[1])
        {
            return Err(Tsp2WalletError::AnchorMismatch);
        }
        Ok(Self {
            state: state.clone(),
            leaves: leaves.iter().copied().collect(),
            notes: Tsp2WalletNotes::from_tree_state(state.tree.clone())?,
            opened: None,
            siblings: [Hash384::ZERO; 64],
            level: 0,
            operation: None,
            done: false,
            allow_missing: false,
        })
    }
    pub fn checking(
        state: &Tsp2PagedInventory,
        anchor: &Tsp2WalletAnchor,
        leaves: &[u64],
    ) -> Result<Self, Tsp2WalletError> {
        let mut window = Self::new(state, anchor, leaves)?;
        window.allow_missing = true;
        Ok(window)
    }
    pub fn next(
        &mut self,
        account: &Tsp2WalletAccount,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Option<Tsp2InventoryRequest>, Tsp2WalletError> {
        if self.done {
            return Ok(None);
        }
        loop {
            if let Some(operation) = &mut self.operation {
                if let Some(request) = operation.next(account, rng)? {
                    return Ok(Some(request));
                }
                let operation = self
                    .operation
                    .take()
                    .ok_or(Tsp2WalletError::MalformedState)?;
                let mut cells = operation.finish()?.cells;
                if cells.is_empty() && self.opened.is_none() && self.allow_missing {
                    self.leaves.pop_front();
                    continue;
                }
                if cells.len() != 1 {
                    return Err(Tsp2WalletError::SealedState);
                }
                let cell = cells.pop().ok_or(Tsp2WalletError::SealedState)?;
                if self.opened.is_none() {
                    let note = inventory_state::open_note(account, &cell)?;
                    if self.leaves.front() != Some(&note.leaf_index()) {
                        return Err(Tsp2WalletError::SealedState);
                    }
                    self.opened = Some(note);
                    self.level = 0;
                } else {
                    let (hash, _) = watch_value(&cell)?;
                    self.siblings[usize::from(self.level)] = hash;
                    self.level += 1;
                }
            }
            if self.opened.is_some() && self.level == 64 {
                let note = self.opened.take().ok_or(Tsp2WalletError::MalformedState)?;
                let entry = note.entry().entry();
                self.notes
                    .tracker
                    .restore_path(
                        note.leaf_index(),
                        entry.note_commitment(),
                        entry.capsule_digest(),
                        entry.creation_lineage().commitment(),
                        self.siblings,
                    )
                    .map_err(|error| Tsp2WalletError::NoteTree(error.to_string()))?;
                self.leaves.pop_front();
                self.notes.notes.insert(note.leaf_index(), note);
            }
            let Some(leaf) = self.leaves.front().copied() else {
                self.done = true;
                return Ok(None);
            };
            let (tree, key) = if self.opened.is_some() {
                (
                    Tsp2InventoryTree::Witnesses,
                    inventory_state::watch_key(self.level, (leaf >> self.level) ^ 1),
                )
            } else {
                (Tsp2InventoryTree::Notes, leaf.to_be_bytes().to_vec())
            };
            self.operation = Some(Operation::new(
                self.state.binding,
                tree,
                self.state.root(tree),
                Command::Get { key },
            )?);
        }
    }
    pub fn take_read(
        &mut self,
        account: &Tsp2WalletAccount,
        id: Hash384,
        sealed: &[u8],
    ) -> Result<(), Tsp2WalletError> {
        self.operation
            .as_mut()
            .ok_or(Tsp2WalletError::MalformedState)?
            .take_read(account, id, sealed)
    }
    pub fn finish(self) -> Result<Tsp2WalletNotes, Tsp2WalletError> {
        if !self.done
            || self.operation.is_some()
            || self.opened.is_some()
            || !self.leaves.is_empty()
            || self.notes.notes.len() > 2
        {
            return Err(Tsp2WalletError::MalformedState);
        }
        Ok(self.notes)
    }
}
