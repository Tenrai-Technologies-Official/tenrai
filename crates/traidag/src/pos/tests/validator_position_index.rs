use super::*;
use crate::patricia::MemoryNodeStore;

#[test]
fn index_membership_is_rooted_and_canonical() {
    let validator = Hash384([9; 48]);
    let index = ValidatorPositionIndex::empty(validator);
    let mut store = MemoryNodeStore::default();
    let first = Hash384([1; 48]);
    let second = Hash384([2; 48]);
    let first_update = index.insert(&store, first, 2).unwrap();
    let first_root = first_update.root();
    store.apply(&index.map, first_update).unwrap();
    // Reconstruct from the committed root rather than trusting an in-memory list.
    let index = ValidatorPositionIndex::from_root(validator, first_root);
    let second_update = index.insert(&store, second, 2).unwrap();
    let next = ValidatorPositionIndex::from_root(validator, second_update.root());
    store.apply(&index.map, second_update).unwrap();
    assert_eq!(
        next.position_ids(&store, walk_limits(2).unwrap()).unwrap(),
        vec![first, second]
    );
    assert!(next.contains(&store, first).unwrap());
    assert!(!next.contains(&store, Hash384([3; 48])).unwrap());
}
