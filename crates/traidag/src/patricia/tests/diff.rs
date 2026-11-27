use crate::patricia::*;
use std::collections::{BTreeMap, BTreeSet};
use tenrai_primitives::sha384_domain_hash;

const DOMAIN: &[u8] = b"TRAI_PATRICIA_DIFF_TEST";
const CONFIG: PatriciaConfig = PatriciaConfig::new(DOMAIN, 64);

fn key(index: u64) -> Key {
    *sha384_domain_hash(DOMAIN, &[&index.to_be_bytes()]).as_bytes()
}

fn value(index: u64, version: u8) -> MapValue {
    MapValue::new(vec![version; 16], u128::from(index) + 1)
}

struct Versioned {
    map: StateMap,
    store: MemoryNodeStore,
    model: BTreeMap<Key, MapValue>,
}

impl Versioned {
    fn new() -> Self {
        Self {
            map: StateMap::new(CONFIG),
            store: MemoryNodeStore::default(),
            model: BTreeMap::new(),
        }
    }

    fn change(&mut self, insert: &[(u64, u8)], remove: &[u64]) -> Hash {
        let before = self.map.root();
        let mut overlay = self.map.overlay(&self.store);
        for index in remove {
            overlay.remove(key(*index)).unwrap();
            self.model.remove(&key(*index));
        }
        for (index, version) in insert {
            overlay.put(key(*index), value(*index, *version)).unwrap();
            self.model.insert(key(*index), value(*index, *version));
        }
        let update = overlay.finish().unwrap();
        self.map = self.map.apply(&update).unwrap();
        self.store.apply(&self.map, update).unwrap();
        before
    }
}

type Hash = tenrai_primitives::Hash384;
type Leaves = BTreeSet<(Key, Vec<u8>)>;
type Round = (Vec<(u64, u8)>, Vec<u64>);

fn split(changes: Vec<LeafChange>) -> (Leaves, Leaves) {
    let mut removed = BTreeSet::new();
    let mut inserted = BTreeSet::new();
    for change in changes {
        match change {
            LeafChange::Removed(key, value) => removed.insert((key, value.into_bytes())),
            LeafChange::Inserted(key, value) => inserted.insert((key, value.into_bytes())),
        };
    }
    (removed, inserted)
}

fn expected(before: &BTreeMap<Key, MapValue>, after: &BTreeMap<Key, MapValue>) -> (Leaves, Leaves) {
    let removed = before
        .iter()
        .filter(|(key, value)| after.get(*key) != Some(*value))
        .map(|(key, value)| (*key, value.bytes().to_vec()))
        .collect();
    let inserted = after
        .iter()
        .filter(|(key, value)| before.get(*key) != Some(*value))
        .map(|(key, value)| (*key, value.bytes().to_vec()))
        .collect();
    (removed, inserted)
}

#[test]
fn identical_roots_have_no_changes() {
    let mut versioned = Versioned::new();
    versioned.change(&(0..50).map(|index| (index, 1)).collect::<Vec<_>>(), &[]);
    let root = versioned.map.root();
    assert!(
        diff_leaves(CONFIG, &versioned.store, root, root, 16)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_map_diffed_against_empty_lists_every_leaf() {
    let mut versioned = Versioned::new();
    let empty = versioned.change(&(0..40).map(|index| (index, 1)).collect::<Vec<_>>(), &[]);
    let full = versioned.map.root();

    let (removed, inserted) =
        split(diff_leaves(CONFIG, &versioned.store, empty, full, 10_000).unwrap());
    assert!(removed.is_empty());
    assert_eq!(inserted.len(), 40);

    let (removed, inserted) =
        split(diff_leaves(CONFIG, &versioned.store, full, empty, 10_000).unwrap());
    assert_eq!(removed.len(), 40);
    assert!(inserted.is_empty());
}

#[test]
fn successive_versions_match_the_model_difference() {
    let mut versioned = Versioned::new();
    versioned.change(&(0..300).map(|index| (index, 1)).collect::<Vec<_>>(), &[]);
    let rounds: [Round; 5] = [
        (
            (300..310).map(|index| (index, 1)).collect(),
            (0..7).collect(),
        ),
        (vec![(20, 2), (21, 2), (400, 1)], vec![305, 22]),
        (Vec::new(), (100..200).collect()),
        ((100..150).map(|index| (index, 3)).collect(), vec![400]),
        (vec![(1, 4)], Vec::new()),
    ];
    for (insert, remove) in rounds {
        let model_before = versioned.model.clone();
        let root_before = versioned.change(&insert, &remove);
        let actual = split(
            diff_leaves(
                CONFIG,
                &versioned.store,
                root_before,
                versioned.map.root(),
                100_000,
            )
            .unwrap(),
        );
        assert_eq!(actual, expected(&model_before, &versioned.model));
    }
}

#[test]
fn the_node_budget_bounds_the_walk() {
    let mut versioned = Versioned::new();
    let empty = versioned.change(&(0..64).map(|index| (index, 1)).collect::<Vec<_>>(), &[]);
    assert_eq!(
        diff_leaves(CONFIG, &versioned.store, empty, versioned.map.root(), 3),
        Err(MapError::ValidationLimit)
    );
}
