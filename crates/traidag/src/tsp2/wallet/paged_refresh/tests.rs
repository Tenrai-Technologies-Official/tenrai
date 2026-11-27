use super::super::inventory_change::tests::{Store, account, row};
use super::super::inventory_spends::tests::anchor;
use super::*;
use crate::tsp2::Tsp2NullifierSet;
use rand_core::OsRng;
use std::collections::BTreeMap;

type Scratch = BTreeMap<(Hash384, u8, u16, u64), Vec<u8>>;
fn run(
    owner: &Tsp2WalletAccount,
    refresh: &mut Tsp2PagedRefresh,
    rows: &[Tsp2ServedNote],
    store: &mut Store,
    scratch: &mut Scratch,
) {
    let mut steps = 0;
    loop {
        steps += 1;
        assert!(steps < 500_000);
        match refresh.next(owner, &mut OsRng).unwrap() {
            None => return,
            Some(Tsp2PagedRequest::Notes { from }) => {
                // The remote cursor follows the entire public stream, never an owned-note index.
                assert_eq!(from % 512, 0);
                let end = (from as usize + 512).min(rows.len());
                refresh
                    .take_notes(owner, &rows[from as usize..end])
                    .unwrap();
            }
            Some(Tsp2PagedRequest::Keys { at_height, .. }) => {
                refresh.take_keys(at_height, &[], None).unwrap()
            }
            Some(Tsp2PagedRequest::Proof { .. }) => refresh.proof_unavailable().unwrap(),
            Some(Tsp2PagedRequest::Checkpoint) => {
                assert!(refresh.take_keys(0, &[], None).is_err());
                refresh.checkpoint_written().unwrap();
            }
            Some(Tsp2PagedRequest::ScratchWrite { generation, page }) => {
                scratch.insert(
                    (generation, page.order as u8, page.pass, page.index),
                    refresh
                        .scratch_write_bytes(owner, &mut OsRng)
                        .unwrap()
                        .to_vec(),
                );
                refresh.scratch_written().unwrap();
                if page.pass > 0 {
                    assert!(
                        refresh.next(owner, &mut OsRng).unwrap()
                            == Some(Tsp2PagedRequest::Checkpoint),
                        "durable sort output must checkpoint before obsolete input pages can be reclaimed"
                    );
                    refresh.checkpoint_written().unwrap();
                }
            }
            Some(Tsp2PagedRequest::ScratchRead { generation, page }) => {
                refresh
                    .take_scratch_read(
                        owner,
                        &scratch[&(generation, page.order as u8, page.pass, page.index)],
                    )
                    .unwrap();
            }
            Some(Tsp2PagedRequest::Local(Tsp2InventoryRequest::Read { id })) => {
                refresh.take_read(owner, id, &store.pages[&id]).unwrap();
            }
            Some(Tsp2PagedRequest::Local(Tsp2InventoryRequest::Write { id })) => {
                let sealed = refresh.write_bytes(id).unwrap().to_vec();
                if let Some(old) = store.pages.insert(id, sealed.clone()) {
                    assert_eq!(old, sealed);
                }
                refresh.written(id).unwrap();
            }
        }
    }
}
#[test]
fn cold_and_live_controller_keep_all_owned_notes_in_pages() {
    let owner = account(2);
    let other = account(3);
    let root = Tsp2NullifierSet::empty().root();
    let mut rows: Vec<_> = (0..512)
        .map(|leaf| {
            row(
                if leaf % 3 == 0 { &owner } else { &other },
                leaf,
                50_000 + u128::from(leaf),
            )
        })
        .collect();
    let target = anchor(&rows, root, 10, owner.chain_id(), 2, Hash384([90; 48])).0;
    let empty = Tsp2PagedInventory::empty(&mut OsRng);
    let mut store = Store::new();
    let mut scratch = Scratch::new();
    let mut scan = Tsp2PagedRefresh::start(target, &empty, false, &mut OsRng).unwrap();
    run(&owner, &mut scan, &rows, &mut store, &mut scratch);
    let (_, state) = scan.finish().unwrap();
    assert_eq!(state.note_count(), 171);
    let old_roots = state.object_roots().collect::<Vec<_>>();
    // More than one complete public page arrived since the last visit. This is an append,
    // not a historical all-live opening rebuild.
    rows.extend((512..1025).map(|leaf| row(&owner, leaf, 100_000 + u128::from(leaf))));
    let target = anchor(&rows, root, 20, owner.chain_id(), 2, Hash384([90; 48])).0;
    let mut scan = Tsp2PagedRefresh::start(target.clone(), &state, false, &mut OsRng).unwrap();
    assert!(!matches!(scan.phase, Phase::Historical(_)));
    run(&owner, &mut scan, &rows, &mut store, &mut scratch);
    let (_, state) = scan.finish().unwrap();
    assert_eq!(state.note_count(), 684);
    assert!(state.matches(&target));
    assert!(old_roots.iter().all(|(_, id)| store.pages.contains_key(id)));
}
#[test]
fn omitted_or_changed_public_history_cannot_publish_inventory() {
    let owner = account(4);
    let root = Tsp2NullifierSet::empty().root();
    let rows = vec![row(&owner, 0, 50_000), row(&owner, 1, 50_001)];
    let target = anchor(&rows, root, 10, owner.chain_id(), 2, Hash384([90; 48])).0;
    let empty = Tsp2PagedInventory::empty(&mut OsRng);
    let mut scan = Tsp2PagedRefresh::start(target, &empty, false, &mut OsRng).unwrap();
    assert!(scan.finish().is_err());
    let target = anchor(&rows, root, 10, owner.chain_id(), 2, Hash384([90; 48])).0;
    scan = Tsp2PagedRefresh::start(target, &empty, false, &mut OsRng).unwrap();
    while scan.next(&owner, &mut OsRng).unwrap() == Some(Tsp2PagedRequest::Checkpoint) {
        scan.checkpoint_written().unwrap();
    }
    // The recomputable public request remains at zero until a complete authenticated page is taken.
    assert!(matches!(
        scan.next(&owner, &mut OsRng).unwrap(),
        Some(Tsp2PagedRequest::Notes { from: 0 })
    ));
    assert!(scan.take_notes(&owner, &rows[1..]).is_err());
}
