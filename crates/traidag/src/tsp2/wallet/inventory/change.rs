//! Provisional root changes for one public append or one spent nullifier.
use super::inventory_io::{
    Tsp2InventoryCommand as Command, Tsp2InventoryOperation as Operation, Tsp2InventoryRequest,
    Tsp2InventoryResult,
};
use super::inventory_pages::{Tsp2InventoryCell, Tsp2InventoryTree};
use super::inventory_state::{self, Tsp2PagedInventory};
use super::{Tsp2OwnedNote, Tsp2ServedNote, Tsp2WalletAccount, Tsp2WalletError};
use crate::tsp2::{Tsp2NullifierKeyRootCheck, Tsp2PrivateNoteLogEntryBytes};
use rand_core::{CryptoRng, RngCore};
use std::collections::{BTreeMap, VecDeque};
use tenrai_primitives::Hash384;

enum Follow {
    None,
    UpdateWatch {
        hash: Hash384,
    },
    RefWatch {
        key: Vec<u8>,
        hash: Option<Hash384>,
        delta: i64,
    },
    SpentNullifier {
        key: Hash384,
    },
    SpentNote {
        key: Hash384,
    },
}
struct Job {
    tree: Tsp2InventoryTree,
    command: Command,
    follow: Follow,
}
pub struct Tsp2InventoryChange {
    state: Tsp2PagedInventory,
    jobs: VecDeque<Job>,
    active: Option<(Tsp2InventoryTree, Follow, Operation)>,
    failed: bool,
}

impl Tsp2InventoryChange {
    /// Whole public pages are the checkpoint boundary; ownership never changes a remote cursor.
    pub fn append_page(
        state: &Tsp2PagedInventory,
        account: &Tsp2WalletAccount,
        rows: &[Tsp2ServedNote],
        retained: Option<&[u64]>,
    ) -> Result<Self, Tsp2WalletError> {
        if rows.is_empty()
            || rows.len() > 512
            || retained.is_some_and(|leaves| {
                leaves.len() > 512 || leaves.windows(2).any(|pair| pair[0] >= pair[1])
            })
        {
            return Err(Tsp2WalletError::MalformedState);
        }
        let mut change = Self {
            state: state.clone(),
            jobs: VecDeque::new(),
            active: None,
            failed: false,
        };
        let mut partials = BTreeMap::new();
        let mut added = BTreeMap::<Vec<u8>, (Hash384, u64)>::new();
        for row in rows {
            if u128::from(row.leaf_index) != change.state.tree.next_leaf_index()
                || row.capsule.len() != 1_420
            {
                return Err(Tsp2WalletError::AnchorMismatch);
            }
            let entry = Tsp2PrivateNoteLogEntryBytes::from_canonical_bytes(&row.entry)
                .map_err(|_| Tsp2WalletError::MalformedEntry)?;
            let entry_body = entry.entry();
            let appended = change
                .state
                .tree
                .local_append(
                    entry_body.note_commitment(),
                    entry_body.capsule_digest(),
                    entry_body.creation_lineage().commitment(),
                )
                .map_err(|error| Tsp2WalletError::NoteTree(error.to_string()))?;
            if appended.leaf_index != row.leaf_index {
                return Err(Tsp2WalletError::AnchorMismatch);
            }
            for level in 0_u8..64 {
                partials.insert(
                    inventory_state::watch_key(level, row.leaf_index >> level),
                    appended.partial[usize::from(level)],
                );
            }
            if partials.len() > 2 * 512 + 2 * 64 {
                return Err(Tsp2WalletError::MalformedState);
            }
            change.state.tree = appended.state;
            let keep = retained.is_none_or(|leaves| leaves.binary_search(&row.leaf_index).is_ok());
            let owned = if keep {
                account.open_note(row.leaf_index, &entry, &row.capsule)?
            } else {
                capsule_binding(account, &entry, &row.capsule)?;
                None
            };
            if retained.is_some() && keep && owned.is_none() {
                return Err(Tsp2WalletError::SealedState);
            }
            if keep && let Some(note) = owned {
                for level in 0_u8..64 {
                    let key = inventory_state::watch_key(level, (row.leaf_index >> level) ^ 1);
                    let item = added
                        .entry(key)
                        .or_insert((appended.siblings[usize::from(level)], 0));
                    item.1 = item
                        .1
                        .checked_add(1)
                        .ok_or(Tsp2WalletError::MalformedState)?;
                }
                change.add_note(note)?;
            }
        }
        if added.len() > 2 * 512 + 2 * 64 {
            return Err(Tsp2WalletError::MalformedState);
        }
        // Existing watched subtrees change once per public page, even if 512 leaves touch them.
        if state.notes > 0 {
            for (key, hash) in &partials {
                change.get_watch(key.clone(), Follow::UpdateWatch { hash: *hash });
            }
        }
        for (key, (initial, refs)) in added {
            let hash = partials.get(&key).copied().unwrap_or(initial);
            change.get_watch(
                key.clone(),
                Follow::RefWatch {
                    key,
                    hash: Some(hash),
                    delta: i64::try_from(refs).map_err(|_| Tsp2WalletError::MalformedState)?,
                },
            );
        }
        Ok(change)
    }
    pub fn spend_key(state: &Tsp2PagedInventory, key: Hash384) -> Self {
        let job = Job {
            tree: Tsp2InventoryTree::Nullifiers,
            command: Command::Get {
                key: key.as_bytes().to_vec(),
            },
            follow: Follow::SpentNullifier { key },
        };
        Self {
            state: state.clone(),
            jobs: VecDeque::from([job]),
            active: None,
            failed: false,
        }
    }
    fn get_watch(&mut self, key: Vec<u8>, follow: Follow) {
        self.jobs.push_back(Job {
            tree: Tsp2InventoryTree::Witnesses,
            command: Command::Get { key },
            follow,
        });
    }
    fn put(&mut self, tree: Tsp2InventoryTree, cell: Tsp2InventoryCell) {
        self.jobs.push_front(Job {
            tree,
            command: Command::Put { cell },
            follow: Follow::None,
        });
    }
    fn delete(&mut self, tree: Tsp2InventoryTree, key: Vec<u8>) {
        self.jobs.push_front(Job {
            tree,
            command: Command::Delete { key },
            follow: Follow::None,
        });
    }
    fn add_note(&mut self, note: Tsp2OwnedNote) -> Result<(), Tsp2WalletError> {
        let leaf = note.leaf_index();
        self.state.notes = self
            .state
            .notes
            .checked_add(1)
            .ok_or(Tsp2WalletError::MalformedState)?;
        self.state.balance = self
            .state
            .balance
            .checked_add(note.value_atoms())
            .ok_or(Tsp2WalletError::Amount("the private balance overflows"))?;
        self.put(Tsp2InventoryTree::Notes, inventory_state::note_cell(&note)?);
        self.put(
            Tsp2InventoryTree::Nullifiers,
            Tsp2InventoryCell::new(
                Tsp2NullifierKeyRootCheck::key_of(note.nullifier())
                    .as_bytes()
                    .to_vec(),
                leaf.to_be_bytes().to_vec(),
            ),
        );
        self.put(
            Tsp2InventoryTree::Values,
            Tsp2InventoryCell::new(
                inventory_state::value_key(note.value_atoms(), leaf),
                Vec::new(),
            ),
        );
        Ok(())
    }
    pub fn next(
        &mut self,
        account: &Tsp2WalletAccount,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Option<Tsp2InventoryRequest>, Tsp2WalletError> {
        if self.failed {
            return Err(Tsp2WalletError::SealedState);
        }
        let result = self.poll(account, rng);
        if result.is_err() {
            self.failed = true;
        }
        result
    }
    fn poll(
        &mut self,
        account: &Tsp2WalletAccount,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Option<Tsp2InventoryRequest>, Tsp2WalletError> {
        loop {
            if let Some((_, _, operation)) = &mut self.active {
                if let Some(request) = operation.next(account, rng)? {
                    return Ok(Some(request));
                }
                let (tree, follow, operation) =
                    self.active.take().ok_or(Tsp2WalletError::MalformedState)?;
                let result = operation.finish()?;
                self.state.roots[tree as usize - 1] = result.root;
                self.follow(follow, result)?;
            }
            let Some(job) = self.jobs.pop_front() else {
                return Ok(None);
            };
            let operation = Operation::new(
                self.state.binding,
                job.tree,
                self.state.root(job.tree),
                job.command,
            )?;
            self.active = Some((job.tree, job.follow, operation));
        }
    }
    fn follow(
        &mut self,
        follow: Follow,
        mut result: Tsp2InventoryResult,
    ) -> Result<(), Tsp2WalletError> {
        match follow {
            Follow::None => {
                if !result.cells.is_empty() {
                    return Err(Tsp2WalletError::MalformedState);
                }
            }
            Follow::UpdateWatch { hash } => {
                if let Some(cell) = single(&mut result)? {
                    let (_, refs) = watch_value(&cell)?;
                    self.put(
                        Tsp2InventoryTree::Witnesses,
                        watch_cell(cell.key.clone(), hash, refs),
                    );
                }
            }
            Follow::RefWatch {
                key: requested,
                hash,
                delta,
            } => {
                let cell = single(&mut result)?;
                if cell.as_ref().is_some_and(|cell| cell.key != requested) {
                    return Err(Tsp2WalletError::SealedState);
                }
                if delta > 0 {
                    let expected = hash.ok_or(Tsp2WalletError::MalformedState)?;
                    let (key, refs) = match cell {
                        Some(cell) => {
                            let (actual, refs) = watch_value(&cell)?;
                            if actual != expected {
                                return Err(Tsp2WalletError::SealedState);
                            }
                            (
                                cell.key.clone(),
                                refs.checked_add(delta as u64)
                                    .ok_or(Tsp2WalletError::MalformedState)?,
                            )
                        }
                        None => (requested, delta as u64),
                    };
                    self.put(
                        Tsp2InventoryTree::Witnesses,
                        watch_cell(key, expected, refs),
                    );
                } else {
                    if delta != -1 {
                        return Err(Tsp2WalletError::MalformedState);
                    }
                    let cell = cell.ok_or(Tsp2WalletError::SealedState)?;
                    let (hash, refs) = watch_value(&cell)?;
                    if refs == 1 {
                        self.delete(Tsp2InventoryTree::Witnesses, cell.key.clone());
                    } else {
                        self.put(
                            Tsp2InventoryTree::Witnesses,
                            watch_cell(cell.key.clone(), hash, refs - 1),
                        );
                    }
                }
            }
            Follow::SpentNullifier { key } => {
                if let Some(cell) = single(&mut result)? {
                    if cell.value.len() != 8 || cell.key.as_slice() != key.as_bytes().as_slice() {
                        return Err(Tsp2WalletError::SealedState);
                    }
                    self.jobs.push_back(Job {
                        tree: Tsp2InventoryTree::Notes,
                        command: Command::Get {
                            key: cell.value.clone(),
                        },
                        follow: Follow::SpentNote { key },
                    });
                }
            }
            Follow::SpentNote { key } => {
                let cell = single(&mut result)?.ok_or(Tsp2WalletError::SealedState)?;
                let (leaf, value, nullifier) = inventory_state::note_fields(&cell)?;
                if Tsp2NullifierKeyRootCheck::key_of(nullifier) != key {
                    return Err(Tsp2WalletError::SealedState);
                }
                self.state.notes = self
                    .state
                    .notes
                    .checked_sub(1)
                    .ok_or(Tsp2WalletError::SealedState)?;
                self.state.balance = self
                    .state
                    .balance
                    .checked_sub(value)
                    .ok_or(Tsp2WalletError::SealedState)?;
                self.delete(Tsp2InventoryTree::Notes, cell.key.clone());
                self.delete(Tsp2InventoryTree::Nullifiers, key.as_bytes().to_vec());
                self.delete(
                    Tsp2InventoryTree::Values,
                    inventory_state::value_key(value, leaf),
                );
                for level in 0_u8..64 {
                    self.get_watch(
                        inventory_state::watch_key(level, (leaf >> level) ^ 1),
                        Follow::RefWatch {
                            key: inventory_state::watch_key(level, (leaf >> level) ^ 1),
                            hash: None,
                            delta: -1,
                        },
                    );
                }
            }
        }
        Ok(())
    }
    pub fn take_read(
        &mut self,
        account: &Tsp2WalletAccount,
        id: Hash384,
        sealed: &[u8],
    ) -> Result<(), Tsp2WalletError> {
        self.active
            .as_mut()
            .ok_or(Tsp2WalletError::MalformedState)?
            .2
            .take_read(account, id, sealed)
    }
    pub fn write_bytes(&self, id: Hash384) -> Result<&[u8], Tsp2WalletError> {
        self.active
            .as_ref()
            .ok_or(Tsp2WalletError::MalformedState)?
            .2
            .write_bytes(id)
    }
    pub fn written(&mut self, id: Hash384) -> Result<(), Tsp2WalletError> {
        self.active
            .as_mut()
            .ok_or(Tsp2WalletError::MalformedState)?
            .2
            .written(id)
    }
    pub fn finish(self) -> Result<Tsp2PagedInventory, Tsp2WalletError> {
        if self.failed || self.active.is_some() || !self.jobs.is_empty() {
            return Err(Tsp2WalletError::MalformedState);
        }
        Ok(self.state)
    }
}
fn single(result: &mut Tsp2InventoryResult) -> Result<Option<Tsp2InventoryCell>, Tsp2WalletError> {
    if result.cells.len() > 1 {
        return Err(Tsp2WalletError::SealedState);
    }
    Ok(result.cells.pop())
}
pub(super) fn watch_value(cell: &Tsp2InventoryCell) -> Result<(Hash384, u64), Tsp2WalletError> {
    if cell.key.len() != 9 || cell.key[0] >= 64 || cell.value.len() != 56 {
        return Err(Tsp2WalletError::SealedState);
    }
    let hash = Hash384(
        cell.value[..48]
            .try_into()
            .map_err(|_| Tsp2WalletError::SealedState)?,
    );
    let refs = u64::from_be_bytes(
        cell.value[48..]
            .try_into()
            .map_err(|_| Tsp2WalletError::SealedState)?,
    );
    if refs == 0 {
        return Err(Tsp2WalletError::SealedState);
    }
    Ok((hash, refs))
}
fn watch_cell(key: Vec<u8>, hash: Hash384, refs: u64) -> Tsp2InventoryCell {
    Tsp2InventoryCell::new(
        key,
        [hash.as_bytes().as_slice(), refs.to_be_bytes().as_slice()].concat(),
    )
}

#[cfg(test)]
#[path = "tests/change.rs"]
pub(crate) mod tests;

fn capsule_binding(
    account: &Tsp2WalletAccount,
    entry: &Tsp2PrivateNoteLogEntryBytes,
    bytes: &[u8],
) -> Result<(), Tsp2WalletError> {
    use crate::tsp2::{
        Tsp2NoteCommitmentContext,
        capsule::{Tsp2Capsule, Tsp2CapsuleContext},
    };
    let capsule =
        Tsp2Capsule::from_canonical_bytes(bytes).map_err(|_| Tsp2WalletError::MalformedCapsule)?;
    let suite = capsule
        .creation_suite_binding_digest()
        .map_err(|_| Tsp2WalletError::MalformedCapsule)?;
    let creation = Tsp2NoteCommitmentContext::from_captured_namespace(account.chain_id(), suite)
        .map_err(|_| Tsp2WalletError::MalformedCapsule)?;
    let context = Tsp2CapsuleContext::new(creation, entry.entry().note_commitment())
        .map_err(|_| Tsp2WalletError::MalformedEntry)?;
    if capsule
        .digest(context)
        .map_err(|_| Tsp2WalletError::CapsuleMismatch)?
        != entry.entry().capsule_digest()
    {
        return Err(Tsp2WalletError::CapsuleMismatch);
    }
    Ok(())
}
