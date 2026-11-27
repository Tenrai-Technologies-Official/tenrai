use super::super::inventory_io::{Tsp2InventoryCommand, Tsp2InventoryOperation};
use super::super::inventory_pages::Tsp2InventoryBinding;
use super::*;
use crate::tsp2::{
    Tsp2NoteCommitmentContext, Tsp2NullifierSet, Tsp2PrivateNoteLogEntryBytes,
    capsule::{Tsp2Capsule, Tsp2CapsuleContext},
    note_opening::{Tsp2NoteBlinding, Tsp2NoteOpening},
    note_tree::{Tsp2NoteTreeState, Tsp2NoteTreeTracker},
    private_note_log::Tsp2PrivateNoteLogEntry,
    tsp2_test_creation_lineage,
};
use rand_core::OsRng;
use std::collections::BTreeMap;

pub(crate) fn account(entropy: u8) -> Tsp2WalletAccount {
    let root = tenrai_auth::WalletRoot::new(&[entropy; 32], "").unwrap();
    Tsp2WalletAccount::new(tenrai_auth::derive_tsp2_account_keys(&root, &[7; 48], 0).unwrap())
        .unwrap()
}
pub(crate) fn row(to: &Tsp2WalletAccount, leaf: u64, value: u128) -> Tsp2ServedNote {
    let creation = Tsp2NoteCommitmentContext::for_test(to.chain_id(), Hash384([44; 48])).unwrap();
    let opening = Tsp2NoteOpening::new(
        creation,
        Hash384([61; 48]),
        value,
        to.recipient_record().digest_for_owner(to.owner()).unwrap(),
        to.recipient_record().owner_auth_commitment(),
        Tsp2NoteBlinding::from_rng(&mut OsRng),
    )
    .unwrap();
    let commitment = opening.commitment().unwrap().as_hash384();
    let context = Tsp2CapsuleContext::new(creation, commitment).unwrap();
    let capsule = Tsp2Capsule::seal(
        context,
        &opening,
        to.owner(),
        to.recipient_record(),
        &mut OsRng,
    )
    .unwrap();
    let entry = Tsp2PrivateNoteLogEntry::new(
        commitment,
        capsule.digest(context).unwrap(),
        tsp2_test_creation_lineage((leaf % 251 + 1) as u8),
    )
    .unwrap();
    Tsp2ServedNote {
        leaf_index: leaf,
        entry: Tsp2PrivateNoteLogEntryBytes::from_entry(entry)
            .canonical_bytes()
            .to_vec(),
        capsule: capsule.canonical_bytes().to_vec(),
    }
}
pub(crate) struct Store {
    pub(crate) pages: BTreeMap<Hash384, Vec<u8>>,
    writes: usize,
}
impl Store {
    pub(crate) fn new() -> Self {
        Self {
            pages: BTreeMap::new(),
            writes: 0,
        }
    }
    pub(crate) fn change(
        &mut self,
        owner: &Tsp2WalletAccount,
        mut change: Tsp2InventoryChange,
    ) -> Tsp2PagedInventory {
        loop {
            match change.next(owner, &mut OsRng).unwrap() {
                None => return change.finish().unwrap(),
                Some(Tsp2InventoryRequest::Read { id }) => {
                    change.take_read(owner, id, &self.pages[&id]).unwrap()
                }
                Some(Tsp2InventoryRequest::Write { id }) => {
                    let bytes = change.write_bytes(id).unwrap().to_vec();
                    if let Some(old) = self.pages.insert(id, bytes.clone()) {
                        assert_eq!(old, bytes);
                    }
                    self.writes += 1;
                    change.written(id).unwrap();
                }
            }
        }
    }
    pub(crate) fn get(
        &mut self,
        owner: &Tsp2WalletAccount,
        state: &Tsp2PagedInventory,
        tree: Tsp2InventoryTree,
        key: Vec<u8>,
    ) -> Tsp2InventoryCell {
        let mut operation = Tsp2InventoryOperation::new(
            state.binding,
            tree,
            state.root(tree),
            Tsp2InventoryCommand::Get { key },
        )
        .unwrap();
        loop {
            match operation.next(owner, &mut OsRng).unwrap() {
                None => return operation.finish().unwrap().cells.pop().unwrap(),
                Some(Tsp2InventoryRequest::Read { id }) => {
                    operation.take_read(owner, id, &self.pages[&id]).unwrap()
                }
                Some(Tsp2InventoryRequest::Write { .. }) => panic!("read-only lookup wrote data"),
            }
        }
    }
    pub(crate) fn path(
        &mut self,
        owner: &Tsp2WalletAccount,
        state: &Tsp2PagedInventory,
        leaf: u64,
    ) {
        let cell = self.get(
            owner,
            state,
            Tsp2InventoryTree::Notes,
            leaf.to_be_bytes().to_vec(),
        );
        let note = inventory_state::open_note(owner, &cell).unwrap();
        let mut siblings = [Hash384::ZERO; 64];
        for level in 0_u8..64 {
            let cell = self.get(
                owner,
                state,
                Tsp2InventoryTree::Witnesses,
                inventory_state::watch_key(level, (leaf >> level) ^ 1),
            );
            siblings[usize::from(level)] = watch_value(&cell).unwrap().0;
        }
        let entry = note.entry().entry();
        let mut tracker = Tsp2NoteTreeTracker::from_state(state.tree.clone()).unwrap();
        tracker
            .restore_path(
                leaf,
                entry.note_commitment(),
                entry.capsule_digest(),
                entry.creation_lineage().commitment(),
                siblings,
            )
            .unwrap();
    }
}

#[test]
fn page_coalesced_watched_siblings_remain_exact_after_growth_spends_reopen_and_gc_roots() {
    let owner = account(5);
    let other = account(6);
    let mut store = Store::new();
    let mut state = Tsp2PagedInventory::empty(&mut OsRng);
    let mut model = Tsp2NoteTreeState::empty();
    let mut leaves = Vec::new();
    let mut nullifiers = BTreeMap::new();
    let mut expected = 0;
    for start in [0_u64, 128, 256] {
        let rows: Vec<_> = (start..start + 128)
            .map(|leaf| {
                row(
                    if leaf % 11 == 0 { &owner } else { &other },
                    leaf,
                    10_000 + u128::from(leaf),
                )
            })
            .collect();
        for served in &rows {
            let entry = Tsp2PrivateNoteLogEntryBytes::from_canonical_bytes(&served.entry).unwrap();
            let parsed = entry.entry();
            model
                .append(
                    parsed.note_commitment(),
                    parsed.capsule_digest(),
                    parsed.creation_lineage().commitment(),
                )
                .unwrap();
            if let Some(note) = owner
                .open_note(served.leaf_index, &entry, &served.capsule)
                .unwrap()
            {
                leaves.push(note.leaf_index());
                expected += note.value_atoms();
                nullifiers.insert(note.leaf_index(), note.nullifier());
            }
        }
        state = store.change(
            &owner,
            Tsp2InventoryChange::append_page(&state, &owner, &rows, None).unwrap(),
        );
        assert_eq!(state.tree, model);
        assert_eq!(state.balance_atoms(), expected);
        assert_eq!(state.note_count() as usize, leaves.len());
        for leaf in leaves.iter().step_by(5) {
            store.path(&owner, &state, *leaf);
        }
        let sealed = state.seal(&owner, &mut OsRng).unwrap();
        state = Tsp2PagedInventory::unseal(&owner, &sealed).unwrap();
        assert!(Tsp2PagedInventory::unseal(&other, &sealed).is_err());
    }
    let saved = state.clone();
    for leaf in leaves.iter().step_by(2) {
        let value = 10_000 + u128::from(*leaf);
        state = store.change(
            &owner,
            Tsp2InventoryChange::spend_key(
                &state,
                Tsp2NullifierKeyRootCheck::key_of(nullifiers[leaf]),
            ),
        );
        expected -= value;
    }
    for leaf in leaves.iter().skip(1).step_by(2) {
        store.path(&owner, &state, *leaf);
    }
    assert_eq!(state.balance_atoms(), expected);
    for leaf in leaves.iter().step_by(5) {
        store.path(&owner, &saved, *leaf);
    }
    let writes = store.writes;
    state = store.change(
        &owner,
        Tsp2InventoryChange::spend_key(&state, Hash384([99; 48])),
    );
    assert_eq!(writes, store.writes);
    assert_eq!(state.balance_atoms(), expected);
}

#[test]
fn dropping_unacknowledged_cow_work_preserves_the_last_committed_inventory() {
    let owner = account(5);
    let mut store = Store::new();
    let state = Tsp2PagedInventory::empty(&mut OsRng);
    let rows = vec![row(&owner, 0, 50_000)];
    let mut change = Tsp2InventoryChange::append_page(&state, &owner, &rows, None).unwrap();
    let Some(Tsp2InventoryRequest::Write { id }) = change.next(&owner, &mut OsRng).unwrap() else {
        panic!("expected first immutable write");
    };
    store
        .pages
        .insert(id, change.write_bytes(id).unwrap().to_vec());
    drop(change);
    assert_eq!(state.note_count(), 0);
    assert_eq!(state.balance_atoms(), 0);
    let applied = store.change(
        &owner,
        Tsp2InventoryChange::append_page(&state, &owner, &rows, None).unwrap(),
    );
    store.path(&owner, &applied, 0);
}

#[test]
fn malformed_public_pages_and_wrong_retained_ownership_fail_without_a_new_state() {
    let owner = account(5);
    let other = account(6);
    let state = Tsp2PagedInventory::empty(&mut OsRng);
    assert!(Tsp2InventoryChange::append_page(&state, &owner, &[], None).is_err());
    let wrong = vec![row(&other, 0, 50_000)];
    assert!(Tsp2InventoryChange::append_page(&state, &owner, &wrong, Some(&[0])).is_err());
    let mut rows = vec![row(&owner, 0, 50_000), row(&owner, 2, 50_000)];
    assert!(Tsp2InventoryChange::append_page(&state, &owner, &rows, None).is_err());
    rows[1].leaf_index = 1;
    rows[0].capsule[80] ^= 1;
    assert!(Tsp2InventoryChange::append_page(&state, &owner, &rows, None).is_err());
}

#[test]
fn empty_inventory_seals_only_small_metadata_after_arbitrarily_long_public_history() {
    let owner = account(5);
    let mut state = Tsp2PagedInventory::empty(&mut OsRng);
    state.nullifier_root = Tsp2NullifierSet::empty().root();
    assert!(state.seal(&owner, &mut OsRng).unwrap().len() < 8_192);
    assert!(state.binding == Tsp2InventoryBinding::from_generation(state.binding.generation()));
}

#[path = "change_full_page.rs"]
mod full_page;
