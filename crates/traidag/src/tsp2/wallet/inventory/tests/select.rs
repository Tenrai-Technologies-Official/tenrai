use super::super::inventory_pages::Tsp2InventoryCell;
use super::super::inventory_state::value_key;
use super::*;
use rand_core::OsRng;
use std::collections::BTreeMap;

fn account() -> Tsp2WalletAccount {
    let root = tenrai_auth::WalletRoot::new(&[8; 32], "").unwrap();
    Tsp2WalletAccount::new(tenrai_auth::derive_tsp2_account_keys(&root, &[7; 48], 0).unwrap())
        .unwrap()
}
fn put(
    account: &Tsp2WalletAccount,
    state: &mut Tsp2PagedInventory,
    pages: &mut BTreeMap<Hash384, Vec<u8>>,
    value: u128,
    leaf: u64,
) {
    let tree = Tsp2InventoryTree::Values;
    let mut operation = Operation::new(
        state.binding,
        tree,
        state.root(tree),
        Command::Put {
            cell: Tsp2InventoryCell::new(value_key(value, leaf), Vec::new()),
        },
    )
    .unwrap();
    loop {
        match operation.next(account, &mut OsRng).unwrap() {
            None => {
                state.roots[tree as usize - 1] = operation.finish().unwrap().root;
                return;
            }
            Some(Tsp2InventoryRequest::Read { id }) => {
                operation.take_read(account, id, &pages[&id]).unwrap()
            }
            Some(Tsp2InventoryRequest::Write { id }) => {
                pages.insert(id, operation.write_bytes(id).unwrap().to_vec());
                operation.written(id).unwrap();
            }
        }
    }
}
fn select(
    account: &Tsp2WalletAccount,
    state: &Tsp2PagedInventory,
    pages: &BTreeMap<Hash384, Vec<u8>>,
    needed: u128,
    reserved: &[u64],
) -> Result<([u64; 2], u128), Tsp2SelectionProblem> {
    let mut selection = Tsp2InventorySelection::new(state, needed, reserved).unwrap();
    loop {
        match selection.next(account, &mut OsRng).unwrap() {
            None => return selection.finish().unwrap(),
            Some(Tsp2InventoryRequest::Read { id }) => {
                selection.take_read(account, id, &pages[&id]).unwrap()
            }
            Some(Tsp2InventoryRequest::Write { .. }) => panic!("selection changed the inventory"),
        }
    }
}
fn brute(
    values: &[u128],
    needed: u128,
    reserved: &[u64],
) -> Result<([u64; 2], u128), Tsp2SelectionProblem> {
    let mut free: Vec<_> = values
        .iter()
        .enumerate()
        .filter(|(leaf, _)| !reserved.contains(&(*leaf as u64)))
        .map(|(leaf, value)| (*value, leaf as u64))
        .collect();
    if free.len() < 2 {
        return Err(Tsp2SelectionProblem::TooFewNotes);
    }
    free.sort_unstable();
    let mut best = None;
    for (at, first) in free.iter().enumerate() {
        for second in &free[at + 1..] {
            let sum = first.0.checked_add(second.0).unwrap();
            if sum >= needed + TSP2_MINIMUM_NOTE_VALUE_ATOMS
                && best.is_none_or(|(old, _)| sum < old)
            {
                best = Some((sum, [first.1, second.1]));
            }
        }
    }
    best.map(|(sum, sources)| (sources, sum - needed))
        .ok_or_else(|| {
            if free[free.len() - 1].0 + free[free.len() - 2].0 < needed {
                Tsp2SelectionProblem::NotEnough
            } else {
                Tsp2SelectionProblem::NoPair
            }
        })
}
#[test]
fn paged_two_pointer_matches_independent_brute_force_with_ties_reservations_and_missing_pairs() {
    let account = account();
    let mut state = Tsp2PagedInventory::empty(&mut OsRng);
    let mut pages = BTreeMap::new();
    let values: Vec<_> = (0_u64..271)
        .map(|i| 10_000 + u128::from((i * 71) % 113) * 10_000)
        .collect();
    for (leaf, value) in values.iter().enumerate() {
        put(&account, &mut state, &mut pages, *value, leaf as u64);
    }
    for needed in [
        1, 10_000, 55_000, 1_000_000, 2_000_000, 2_500_000, 10_000_000,
    ] {
        for reserved in [
            Vec::new(),
            (0..200).collect(),
            (0..270).collect(),
            (0..271).filter(|n| n % 3 == 0).collect(),
        ] {
            assert_eq!(
                select(&account, &state, &pages, needed, &reserved),
                brute(&values, needed, &reserved)
            );
        }
    }
    assert!(Tsp2InventorySelection::new(&state, u128::MAX, &[]).is_err());
    assert!(Tsp2InventorySelection::new(&state, 1, &vec![0; 513]).is_err());
}
