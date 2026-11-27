use crate::patricia::*;
use std::collections::{BTreeMap, BTreeSet};
use tenrai_primitives::{Hash384, sha384_domain_hash};

const DOMAIN: &[u8] = b"TRAI_PATRICIA_RELEASE_TEST";
const CONFIG: PatriciaConfig = PatriciaConfig::new(DOMAIN, 64);
const BUDGET: usize = 1_000_000;

fn key(index: u64) -> Key {
    *sha384_domain_hash(DOMAIN, &[&index.to_be_bytes()]).as_bytes()
}

/// Keys that share all but a few deep bits, so the map stores long compact paths.
fn deep_key(index: u64) -> Key {
    let mut key = key(0);
    set_key_bit(&mut key, 300 + (index % 80) as u16, true);
    set_key_bit(&mut key, 381, index.is_multiple_of(3));
    set_key_bit(&mut key, 383, index.is_multiple_of(2));
    key
}

fn value(index: u64, version: u8) -> MapValue {
    MapValue::new(vec![version; 16], u128::from(index) + 1)
}

fn draw(seed: u64, step: u64) -> u64 {
    let hash = sha384_domain_hash(DOMAIN, &[&seed.to_be_bytes(), &step.to_be_bytes()]);
    u64::from_be_bytes(hash.as_bytes()[..8].try_into().unwrap())
}

/// Every version of one map in a store that never forgets a node.
struct History {
    map: StateMap,
    store: MemoryNodeStore,
    roots: Vec<Hash384>,
    live: BTreeMap<Key, MapValue>,
}

impl History {
    fn new() -> Self {
        let map = StateMap::new(CONFIG);
        Self {
            roots: vec![map.root()],
            map,
            store: MemoryNodeStore::default(),
            live: BTreeMap::new(),
        }
    }

    fn change(&mut self, insert: &[(Key, MapValue)], remove: &[Key]) -> Hash384 {
        let mut overlay = self.map.overlay(&self.store);
        for key in remove {
            overlay.remove(*key).unwrap();
            self.live.remove(key);
        }
        for (key, value) in insert {
            overlay.put(*key, value.clone()).unwrap();
            self.live.insert(*key, value.clone());
        }
        let update = overlay.finish().unwrap();
        self.map = self.map.apply(&update).unwrap();
        self.store.apply(&self.map, update).unwrap();
        self.roots.push(self.map.root());
        self.map.root()
    }

    fn reachable(&self, root: Hash384) -> BTreeSet<Hash384> {
        let mut seen = BTreeSet::new();
        let mut pending = vec![root];
        while let Some(id) = pending.pop() {
            if id == CONFIG.empty_root() || !seen.insert(id) {
                continue;
            }
            let bytes = self.store.read_node(id).unwrap().unwrap();
            match Node::decode(CONFIG, id, &bytes).unwrap() {
                Node::Leaf { .. } => {}
                Node::Branch { left, right, .. } => {
                    pending.push(left.hash);
                    pending.push(right.hash);
                }
                Node::Extension { child, .. } => pending.push(child.hash),
            }
        }
        seen
    }

    fn assert_releases(&self, before: Hash384, after: Hash384) -> BTreeSet<Hash384> {
        let released = released_nodes(CONFIG, &self.store, before, after, BUDGET).unwrap();
        let unique = released.iter().copied().collect::<BTreeSet<_>>();
        assert_eq!(unique.len(), released.len(), "a node was released twice");
        let expected = self
            .reachable(before)
            .difference(&self.reachable(after))
            .copied()
            .collect::<BTreeSet<_>>();
        assert_eq!(unique, expected);
        unique
    }
}

type Round = (Vec<(Key, MapValue)>, Vec<Key>);

fn entries(keys: impl IntoIterator<Item = u64>, version: u8) -> Vec<(Key, MapValue)> {
    keys.into_iter()
        .map(|index| (key(index), value(index, version)))
        .collect()
}

#[test]
fn identical_roots_release_nothing() {
    let mut history = History::new();
    let root = history.change(&entries(0..50, 1), &[]);
    assert!(
        released_nodes(CONFIG, &history.store, root, root, 16)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn emptying_a_map_releases_every_node_and_filling_one_releases_none() {
    let mut history = History::new();
    let empty = history.map.root();
    let full = history.change(&entries(0..40, 1), &[]);

    assert!(history.assert_releases(empty, full).is_empty());
    let released = history.assert_releases(full, empty);
    assert_eq!(released, history.reachable(full));
}

#[test]
fn every_version_releases_exactly_the_nodes_the_next_one_drops() {
    let mut history = History::new();
    history.change(&entries(0..300, 1), &[]);
    let mut removed = Vec::new();
    for round in 0..40_u64 {
        let live = history.live.keys().copied().collect::<Vec<_>>();
        let mut remove = BTreeSet::new();
        for step in 0..draw(round, 0) % 12 {
            remove.insert(live[(draw(round, step + 1) % live.len() as u64) as usize]);
        }
        let mut insert = entries(
            (0..draw(round, 100) % 9).map(|step| 1_000 + round * 16 + step),
            1,
        );
        for step in 0..draw(round, 200) % 4 {
            let index = draw(round, 201 + step) % 300;
            insert.push((key(index), value(index, 2 + (round % 5) as u8)));
        }
        // Reinsert the removed keys to restore the old subtree shape.
        if round % 3 == 2
            && let Some(entry) = removed.pop()
        {
            insert.push(entry);
        }
        insert.retain(|(key, _)| !remove.contains(key));
        for key in &remove {
            removed.push((*key, history.live[key].clone()));
        }

        let before = history.map.root();
        let after = history.change(&insert, &remove.into_iter().collect::<Vec<_>>());
        history.assert_releases(before, after);
    }

    let roots = history.roots.clone();
    for (index, before) in roots.iter().enumerate().step_by(7) {
        for after in roots.iter().skip(index).step_by(5) {
            history.assert_releases(*before, *after);
        }
    }
}

#[test]
fn deep_compact_paths_release_exactly_what_changed() {
    let mut history = History::new();
    let deep = |indexes: &[u64], version: u8| {
        indexes
            .iter()
            .map(|index| (deep_key(*index), value(*index, version)))
            .collect::<Vec<_>>()
    };
    history.change(&entries(0..8, 1), &[]);
    let rounds: [Round; 6] = [
        (deep(&[0, 1, 2, 3, 40, 41], 1), Vec::new()),
        (deep(&[5, 79], 1), vec![deep_key(1)]),
        (deep(&[1], 1), vec![deep_key(40), deep_key(41)]),
        (deep(&[2], 7), vec![deep_key(5), key(4)]),
        (Vec::new(), vec![deep_key(0), deep_key(2), deep_key(3)]),
        (deep(&[0, 2, 3, 40, 41], 1), Vec::new()),
    ];
    for (insert, remove) in rounds {
        let before = history.map.root();
        let after = history.change(&insert, &remove);
        history.assert_releases(before, after);
    }
}

#[test]
fn a_subtree_that_comes_back_is_released_again_when_it_goes() {
    let mut history = History::new();
    let base = history.change(&entries(0..64, 1), &[]);
    let grown = history.change(&entries([500], 1), &[]);
    let back = history.change(&[], &[key(500)]);
    assert_eq!(back, base);

    let dropped = history.assert_releases(base, grown);
    let returned = history.reachable(back);
    assert!(!dropped.is_empty() && dropped.is_subset(&returned));
    assert_eq!(
        history.assert_releases(grown, back),
        history
            .reachable(grown)
            .difference(&history.reachable(base))
            .copied()
            .collect()
    );
}

#[test]
fn a_changed_value_releases_its_old_leaf() {
    let mut history = History::new();
    let before = history.change(&entries(0..32, 1), &[]);
    let old_leaf = leaf_hash(DOMAIN, &key(7), &[1; 16], 8);
    assert!(history.reachable(before).contains(&old_leaf));
    let after = history.change(&entries([7], 2), &[]);
    assert!(history.assert_releases(before, after).contains(&old_leaf));
}

#[test]
fn the_node_budget_bounds_the_walk() {
    let mut history = History::new();
    let full = history.change(&entries(0..64, 1), &[]);
    let empty = history.change(&[], &(0..64).map(key).collect::<Vec<_>>());
    assert_eq!(
        released_nodes(CONFIG, &history.store, full, empty, 3),
        Err(MapError::ValidationLimit)
    );
}

struct Without<'a> {
    store: &'a MemoryNodeStore,
    missing: Hash384,
}

impl NodeReader for Without<'_> {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        if id == self.missing {
            return Ok(None);
        }
        self.store.read_node(id)
    }
}

#[test]
fn a_missing_node_fails_the_walk() {
    let mut history = History::new();
    let before = history.change(&entries(0..64, 1), &[]);
    let after = history.change(&entries([900], 1), &[key(3)]);
    let reader = Without {
        store: &history.store,
        missing: before,
    };
    assert_eq!(
        released_nodes(CONFIG, &reader, before, after, BUDGET),
        Err(MapError::MissingNode)
    );
}
