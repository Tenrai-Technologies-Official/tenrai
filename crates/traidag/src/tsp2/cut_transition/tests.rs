use super::*;
use crate::tsp2::nullifier_set::Tsp2NullifierSetMemoryNodeStore;

fn nullifier(marker: u8) -> Tsp2NoteNullifier {
    Tsp2NoteNullifier::from_hash384(Hash384([marker; 48])).unwrap()
}

#[test]
fn an_exit_cannot_spend_what_a_final_cut_spent() {
    let mut store = Tsp2NullifierSetMemoryNodeStore::default();
    let spent = nullifier(3);
    let empty = Tsp2NullifierSet::empty();
    let update = empty.insert(&store, spent).unwrap();
    let set = empty.apply_to_memory_store(&mut store, &update).unwrap();

    let refused = insert_exit_nullifiers(&store, None, set.root(), &[spent]);
    assert!(matches!(
        refused,
        Err(Tsp2CutTransitionError::Nullifiers(_))
    ));
    let refused = insert_exit_nullifiers(&store, None, set.root(), &[nullifier(4), spent]);
    assert!(matches!(
        refused,
        Err(Tsp2CutTransitionError::Nullifiers(_))
    ));
    let (next, _) = insert_exit_nullifiers(&store, None, set.root(), &[nullifier(4)]).unwrap();
    assert_eq!(next.expect("the new note goes in").base_root(), set.root());
}

#[test]
fn an_exit_cannot_spend_what_the_transfers_of_its_cut_spent() {
    let store = Tsp2NullifierSetMemoryNodeStore::default();
    let spent = nullifier(5);
    let update = Tsp2NullifierSet::empty().insert(&store, spent).unwrap();
    let refused = insert_exit_nullifiers(
        &store,
        Some(&update),
        Tsp2NullifierSet::empty().root(),
        &[spent],
    );
    assert!(matches!(
        refused,
        Err(Tsp2CutTransitionError::Nullifiers(_))
    ));
}
