use super::*;
use crate::tsp2::wallet::tsp2_inventory_page_children;

/// The provider may collect unreachable immutable versions after publishing a checkpoint. Keep
/// only the current roots here so deleting hundreds of notes does not retain every test version.
fn collect(store: &mut Store, owner: &Tsp2WalletAccount, state: &Tsp2PagedInventory) {
    let mut marked = std::collections::BTreeSet::new();
    for (tree, root) in state.object_roots() {
        let mut pending = vec![root];
        while let Some(id) = pending.pop() {
            if !marked.insert(id) {
                continue;
            }
            pending.extend(
                tsp2_inventory_page_children(state.binding(), owner, tree, id, &store.pages[&id])
                    .unwrap(),
            );
        }
    }
    store.pages.retain(|id, _| marked.contains(id));
}

fn append_model(model: &mut Tsp2NoteTreeState, rows: &[Tsp2ServedNote]) {
    for served in rows {
        let entry = Tsp2PrivateNoteLogEntryBytes::from_canonical_bytes(&served.entry).unwrap();
        let entry = entry.entry();
        assert_eq!(model.next_leaf_index(), u128::from(served.leaf_index));
        model
            .append(
                entry.note_commitment(),
                entry.capsule_digest(),
                entry.creation_lineage().commitment(),
            )
            .unwrap();
    }
}

#[test]
fn one_unaligned_full_owned_page_crosses_subtree_boundaries_and_all_spends_reopen_empty() {
    let owner = account(5);
    let other = account(6);
    let mut store = Store::new();
    let mut state = Tsp2PagedInventory::empty(&mut OsRng);
    let mut model = Tsp2NoteTreeState::empty();
    // Start at 257 so the 512-item page crosses the boundary at 512
    // and shares sibling coordinates with adjacent pages.
    let prefix: Vec<_> = (0..257).map(|leaf| row(&other, leaf, 20_000)).collect();
    append_model(&mut model, &prefix);
    state = store.change(
        &owner,
        Tsp2InventoryChange::append_page(&state, &owner, &prefix, None).unwrap(),
    );
    assert_eq!(state.note_count(), 0);
    assert_eq!(state.balance_atoms(), 0);
    assert_eq!(state.tree, model);
    assert_eq!(state.object_roots().count(), 0);
    let rows: Vec<_> = (257..769)
        .map(|leaf| row(&owner, leaf, 50_000 + u128::from(leaf)))
        .collect();
    assert_eq!(rows.len(), 512);
    append_model(&mut model, &rows);
    state = store.change(
        &owner,
        Tsp2InventoryChange::append_page(&state, &owner, &rows, None).unwrap(),
    );
    let mut expected: u128 = (257..769).map(|leaf| 50_000 + leaf as u128).sum();
    assert_eq!(state.note_count(), 512);
    assert_eq!(state.balance_atoms(), expected);
    assert_eq!(state.tree, model);
    for leaf in [257, 258, 511, 512, 513, 767, 768] {
        store.path(&owner, &state, leaf);
    }
    let sealed = state.seal(&owner, &mut OsRng).unwrap();
    state = Tsp2PagedInventory::unseal(&owner, &sealed).unwrap();
    collect(&mut store, &owner, &state);
    assert_eq!(state.balance_atoms(), expected);
    assert_eq!(state.tree, model);
    // Delete from both ends to force B-tree borrow/merge paths and shared sibling refcounts.
    let order: Vec<_> = (0_u64..512)
        .map(|index| {
            if index % 2 == 0 {
                257 + index / 2
            } else {
                769 - index.div_ceil(2)
            }
        })
        .collect();
    for (at, leaf) in order.into_iter().enumerate() {
        let cell = store.get(
            &owner,
            &state,
            Tsp2InventoryTree::Notes,
            leaf.to_be_bytes().to_vec(),
        );
        let (actual_leaf, value, nullifier) = inventory_state::note_fields(&cell).unwrap();
        assert_eq!(actual_leaf, leaf);
        assert_eq!(value, 50_000 + u128::from(leaf));
        let key = Tsp2NullifierKeyRootCheck::key_of(nullifier);
        state = store.change(&owner, Tsp2InventoryChange::spend_key(&state, key));
        expected = expected.checked_sub(value).unwrap();
        assert_eq!(state.balance_atoms(), expected);
        assert_eq!(state.note_count(), 511 - at as u64);
        assert_eq!(state.tree, model, "spending cannot reset the public tree");
        let writes = store.writes;
        state = store.change(&owner, Tsp2InventoryChange::spend_key(&state, key));
        assert_eq!(
            store.writes, writes,
            "a repeated spend key is an exact no-op"
        );
        assert_eq!(state.balance_atoms(), expected);
        if at % 64 == 63 {
            collect(&mut store, &owner, &state);
            let sealed = state.seal(&owner, &mut OsRng).unwrap();
            state = Tsp2PagedInventory::unseal(&owner, &sealed).unwrap();
        }
    }
    assert_eq!(state.note_count(), 0);
    assert_eq!(state.balance_atoms(), 0);
    assert_eq!(
        state.object_roots().count(),
        0,
        "all four live indexes must empty"
    );
    let sealed = state.seal(&owner, &mut OsRng).unwrap();
    assert!(sealed.len() < 8_192);
    state = Tsp2PagedInventory::unseal(&owner, &sealed).unwrap();
    assert_eq!(state.next_leaf_index(), 769);
    // Subsequent public history must append after the preserved tree even with no owned note.
    let suffix: Vec<_> = (769..1281).map(|leaf| row(&other, leaf, 30_000)).collect();
    append_model(&mut model, &suffix);
    state = store.change(
        &owner,
        Tsp2InventoryChange::append_page(&state, &owner, &suffix, None).unwrap(),
    );
    assert_eq!(state.tree, model);
    assert_eq!(state.next_leaf_index(), 1281);
    assert_eq!(state.note_count(), 0);
    assert_eq!(state.balance_atoms(), 0);
    assert_eq!(state.object_roots().count(), 0);
}

#[test]
fn reordered_duplicated_skipped_and_oversized_public_pages_leave_the_original_state_untouched() {
    let owner = account(5);
    let state = Tsp2PagedInventory::empty(&mut OsRng);
    let mut rows = vec![row(&owner, 0, 50_000), row(&owner, 1, 60_000)];
    rows.swap(0, 1);
    assert!(Tsp2InventoryChange::append_page(&state, &owner, &rows, None).is_err());
    rows.swap(0, 1);
    rows[1].leaf_index = 0;
    assert!(Tsp2InventoryChange::append_page(&state, &owner, &rows, None).is_err());
    rows[1].leaf_index = 2;
    assert!(Tsp2InventoryChange::append_page(&state, &owner, &rows, None).is_err());
    let oversized: Vec<_> = (0..513)
        .map(|leaf| Tsp2ServedNote {
            leaf_index: leaf,
            entry: Vec::new(),
            capsule: Vec::new(),
        })
        .collect();
    assert!(Tsp2InventoryChange::append_page(&state, &owner, &oversized, None).is_err());
    assert_eq!(state.note_count(), 0);
    assert_eq!(state.balance_atoms(), 0);
    assert_eq!(state.next_leaf_index(), 0);
    assert_eq!(state.object_roots().count(), 0);
}
