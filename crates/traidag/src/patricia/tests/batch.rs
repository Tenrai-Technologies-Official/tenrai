use crate::patricia::*;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use tenrai_primitives::{Hash384, sha384_domain_hash};

const DOMAIN: &[u8] = b"TRAI_PATRICIA_BATCH_TEST";
const CONFIG: PatriciaConfig = PatriciaConfig::new(DOMAIN, 128);

fn key(index: u64) -> Key {
    *sha384_domain_hash(DOMAIN, &[&index.to_be_bytes()]).as_bytes()
}

/// Keys that share all but their last bits, so their paths split deep in the map.
fn close_key(index: u64) -> Key {
    let mut bytes = [0xaa_u8; KEY_BYTES];
    bytes[KEY_BYTES - 8..].copy_from_slice(&index.to_be_bytes());
    bytes
}

fn value(index: u64) -> MapValue {
    MapValue::new(vec![index as u8; 32], u128::from(index) + 1)
}

fn seeded(keys: impl IntoIterator<Item = (Key, MapValue)>) -> (StateMap, MemoryNodeStore) {
    let mut store = MemoryNodeStore::default();
    let mut map = StateMap::new(CONFIG);
    let mut overlay = map.overlay(&store);
    for (key, value) in keys {
        overlay.insert(key, value).unwrap();
    }
    let update = overlay.finish().unwrap();
    map = map.apply(&update).unwrap();
    store.apply(&map, update).unwrap();
    (map, store)
}

fn uniform(count: u64) -> (StateMap, MemoryNodeStore) {
    seeded((0..count).map(|index| (key(index), value(index))))
}

fn next(random: &mut u64) -> u64 {
    *random = random
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    *random >> 33
}

/// Counts what is read from the store beneath it.
struct Counting<'a> {
    store: &'a MemoryNodeStore,
    reads: RefCell<BTreeMap<Hash384, u32>>,
}

impl NodeReader for Counting<'_> {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        *self.reads.borrow_mut().entry(id).or_default() += 1;
        self.store.read_node(id)
    }
}

/// Holds the one node it was given.
struct OneNode(Hash384, Vec<u8>);

impl NodeReader for OneNode {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        Ok((id == self.0).then(|| self.1.clone()))
    }
}

/// Runs the same changes through a batch and through an overlay and checks every answer.
fn compare(map: &StateMap, store: &MemoryNodeStore, keys: &[Key], steps: u64, seed: u64) {
    let mut batch = map.batch(store);
    let mut overlay = map.overlay(store);
    let mut random = seed;
    for step in 0..steps {
        let key = keys[(next(&mut random) % keys.len() as u64) as usize];
        match next(&mut random) % 4 {
            0 => assert_eq!(batch.get(key), overlay.get(key)),
            1 => assert_eq!(batch.remove(key), overlay.remove(key)),
            _ => assert_eq!(
                batch.insert(key, value(step)),
                overlay.insert(key, value(step))
            ),
        }
        if step % 97 == 0 {
            assert_eq!(batch.root(), overlay.root());
            assert_eq!(batch.total(), overlay.total());
        }
    }
    assert_eq!(batch.finish(), overlay.finish());
}

#[test]
fn a_batch_answers_and_ends_as_an_overlay_does() {
    let (map, store) = uniform(300);
    let keys: Vec<_> = (0..600).map(key).collect();
    for seed in 1..=6 {
        compare(&map, &store, &keys, 1_500, seed);
    }
}

#[test]
fn a_batch_agrees_with_an_overlay_where_paths_split_deep() {
    let (map, store) = seeded(
        (0..40)
            .map(|index| (close_key(index * 3), value(index)))
            .chain((0..40).map(|index| (key(index), value(index)))),
    );
    let keys: Vec<_> = (0..160).map(close_key).chain((0..80).map(key)).collect();
    for seed in 1..=6 {
        compare(&map, &store, &keys, 1_200, seed);
    }
}

#[test]
fn a_batch_agrees_with_an_overlay_from_an_empty_map_and_back_to_it() {
    let store = MemoryNodeStore::default();
    let map = StateMap::new(CONFIG);
    let keys: Vec<_> = (0..12).map(key).chain((0..12).map(close_key)).collect();
    for seed in 1..=8 {
        compare(&map, &store, &keys, 400, seed);
    }

    let (map, store) = uniform(48);
    let mut batch = map.batch(&store);
    for index in 0..48 {
        assert_eq!(batch.remove(key(index)).unwrap(), Some(value(index)));
    }
    assert_eq!(batch.root(), CONFIG.empty_root());
    let update = batch.finish().unwrap();
    assert_eq!(update.root(), CONFIG.empty_root());
    assert_eq!(update.total(), 0);
    assert_eq!(update.node_count(), 0);
}

#[test]
fn a_batch_ends_at_the_root_of_the_in_memory_reference() {
    let mut reference = PatriciaMap::new(CONFIG);
    for index in 0..200_u64 {
        reference
            .put(key(index), vec![index as u8; 32], u128::from(index) + 1)
            .unwrap();
    }
    for index in 0..60_u64 {
        assert!(reference.remove(key(index)).unwrap());
    }
    for index in 200..260_u64 {
        reference
            .put(key(index), vec![index as u8; 32], u128::from(index) + 1)
            .unwrap();
    }

    let (mut map, mut store) = uniform(200);
    let mut batch = map.batch(&store);
    for index in 0..60 {
        batch.remove(key(index)).unwrap();
    }
    for index in 200..260 {
        batch.insert(key(index), value(index)).unwrap();
    }
    let update = batch.finish().unwrap();
    assert_eq!(update.root(), reference.root());
    assert_eq!(update.total(), reference.total());

    map = map.apply(&update).unwrap();
    store.apply(&map, update).unwrap();
    map.validate(&store, ValidationLimits::default()).unwrap();
    for index in 60..260 {
        assert_eq!(map.get(&store, key(index)).unwrap(), Some(value(index)));
    }
}

#[test]
fn a_batch_reads_a_stored_node_once() {
    let (map, store) = uniform(256);
    let counting = Counting {
        store: &store,
        reads: RefCell::new(BTreeMap::new()),
    };
    let mut batch = map.batch(&counting);
    for round in 0..3 {
        for index in 0..64 {
            batch.get(key(index)).unwrap();
            if round == 1 {
                batch.remove(key(index)).unwrap();
            }
            if round == 2 {
                batch.insert(key(index), value(index + 1_000)).unwrap();
            }
        }
    }
    batch.finish().unwrap();
    assert!(counting.reads.borrow().values().all(|&count| count == 1));
}

#[test]
fn an_untouched_batch_ends_where_it_began() {
    let (map, store) = uniform(32);
    let batch = map.batch(&store);
    assert!(!batch.changed());
    assert_eq!(batch.root(), map.root());
    let update = batch.finish().unwrap();
    assert_eq!(update.root(), map.root());
    assert_eq!(update.total(), map.total(&store).unwrap());
    assert_eq!(update.node_count(), 0);
    assert!(update.delta().changes().is_empty());
}

#[test]
fn rolling_back_leaves_what_came_before_the_mark() {
    let (map, store) = uniform(128);
    let mut kept = map.batch(&store);
    let mut batch = map.batch(&store);
    for index in 0..20 {
        kept.remove(key(index)).unwrap();
        batch.remove(key(index)).unwrap();
    }

    let mark = batch.begin();
    let before = batch.root();
    for index in 20..60 {
        batch.remove(key(index)).unwrap();
        batch.insert(key(index + 500), value(index)).unwrap();
    }
    assert_ne!(batch.root(), before);
    batch.rollback(mark);
    assert_eq!(batch.root(), before);
    assert_eq!(batch.get(key(20)).unwrap(), Some(value(20)));
    assert_eq!(batch.get(key(520)).unwrap(), None);

    for index in 200..220 {
        kept.insert(key(index), value(index)).unwrap();
        batch.insert(key(index), value(index)).unwrap();
    }
    assert_eq!(batch.finish(), kept.finish());
}

#[test]
fn the_limits_bound_one_step() {
    let (map, store) = uniform(8);
    let mut batch = map
        .batch_with_limits(
            &store,
            OverlayLimits {
                max_nodes: 65_536,
                max_changes: 2,
            },
        )
        .unwrap();
    batch.insert(key(100), value(100)).unwrap();
    batch.insert(key(101), value(101)).unwrap();
    let held = batch.root();
    assert_eq!(
        batch.insert(key(102), value(102)),
        Err(MapError::UpdateLimit)
    );
    assert_eq!(batch.remove(key(1)), Err(MapError::UpdateLimit));
    assert_eq!(batch.root(), held);
    batch.begin();
    batch.insert(key(102), value(102)).unwrap();

    let mut narrow = map
        .batch_with_limits(
            &store,
            OverlayLimits {
                max_nodes: 2,
                max_changes: 8,
            },
        )
        .unwrap();
    assert_eq!(
        narrow.insert(key(100), value(100)),
        Err(MapError::UpdateLimit)
    );
    assert_eq!(narrow.root(), map.root());
    assert!(!narrow.changed());

    assert_eq!(
        map.batch_with_limits(
            &store,
            OverlayLimits {
                max_nodes: 0,
                max_changes: 1
            }
        )
        .err(),
        Some(MapError::UpdateLimit)
    );
}

#[test]
fn a_change_that_cannot_read_its_path_changes_nothing() {
    let (map, store) = uniform(64);
    let reader = OneNode(map.root(), store.node_bytes(map.root()).unwrap().to_vec());
    let mut batch = map.batch(&reader);
    assert_eq!(batch.get(key(3)), Err(MapError::MissingNode));
    assert_eq!(batch.remove(key(3)), Err(MapError::MissingNode));
    assert_eq!(
        batch.insert(key(900), value(900)),
        Err(MapError::MissingNode)
    );
    assert!(!batch.changed());
    assert_eq!(batch.root(), map.root());
}

#[test]
fn a_record_wider_than_the_map_or_already_there_is_refused() {
    let (map, store) = uniform(4);
    let mut batch = map.batch(&store);
    assert_eq!(
        batch.insert(key(10), MapValue::new(vec![0; 129], 1)),
        Err(MapError::ValueTooLarge)
    );
    assert_eq!(batch.insert(key(3), value(99)), Err(MapError::DuplicateKey));
    assert_eq!(batch.remove(key(77)).unwrap(), None);
    assert!(!batch.changed());
}

#[test]
fn a_delta_reports_the_net_change_of_each_key() {
    let (map, store) = uniform(16);
    let mut batch = map.batch(&store);
    batch.remove(key(1)).unwrap();
    batch.insert(key(1), value(100)).unwrap();
    batch.remove(key(2)).unwrap();
    batch.insert(key(900), value(900)).unwrap();
    batch.insert(key(901), value(901)).unwrap();
    batch.remove(key(901)).unwrap();
    batch.remove(key(3)).unwrap();
    batch.insert(key(3), value(3)).unwrap();
    let update = batch.finish().unwrap();

    let changes = update.delta().changes();
    assert_eq!(changes.len(), 3);
    let find = |wanted: Key| {
        changes
            .iter()
            .find(|change| change.key() == wanted)
            .unwrap()
    };
    assert_eq!(find(key(1)).before(), Some(&value(1)));
    assert_eq!(find(key(1)).after(), Some(&value(100)));
    assert_eq!(find(key(2)).after(), None);
    assert_eq!(find(key(900)).before(), None);
}

/// Holds only the nodes it was given; any other read finds nothing.
struct Only<'a> {
    store: &'a MemoryNodeStore,
    ids: BTreeSet<Hash384>,
}

impl NodeReader for Only<'_> {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        if self.ids.contains(&id) {
            self.store.read_node(id)
        } else {
            Ok(None)
        }
    }
}

/// The nodes `read` reads of `store`, as a reader that holds only them.
fn read_by<'a>(store: &'a MemoryNodeStore, read: impl FnOnce(&Counting<'_>)) -> Only<'a> {
    let counting = Counting {
        store,
        reads: RefCell::new(BTreeMap::new()),
    };
    read(&counting);
    Only {
        store,
        ids: counting.reads.into_inner().into_keys().collect(),
    }
}

/// Spends `key` when the map holds it and creates it otherwise; the new root.
fn change<R: NodeReader>(map: &StateMap, reader: &R, key: Key) -> Result<Hash384, MapError> {
    let mut batch = map.batch(reader);
    if batch.get(key)?.is_some() {
        batch.remove(key)?;
    } else {
        batch.insert(key, value(7))?;
    }
    Ok(batch.finish()?.root())
}

#[test]
fn a_change_path_holds_every_node_its_change_reads() {
    let (map, store) = seeded(
        (0..200)
            .map(|index| (key(index), value(index)))
            .chain((0..40).map(|index| (close_key(index * 3), value(index)))),
    );
    let keys: Vec<Key> = (0..400).map(key).chain((0..120).map(close_key)).collect();
    let prefetched = Counting {
        store: &store,
        reads: RefCell::new(BTreeMap::new()),
    };
    map.prefetch_change_paths(&prefetched, keys.iter().copied());
    let individual = Counting {
        store: &store,
        reads: RefCell::new(BTreeMap::new()),
    };
    for key in keys.iter().copied() {
        map.read_change_path(&individual, key).unwrap();
    }
    let prefetched = prefetched.reads.into_inner();
    let individual = individual.reads.into_inner();
    assert!(prefetched.keys().eq(individual.keys()));
    let batched_reads = prefetched.values().sum::<u32>();
    let individual_reads = individual.values().sum::<u32>();
    assert!(batched_reads < individual_reads);
    let mut short = 0;
    for key in keys {
        let expected = change(&map, &store, key).unwrap();
        let path = read_by(&store, |reader| map.read_change_path(reader, key).unwrap());
        assert_eq!(change(&map, &path, key).unwrap(), expected);
        let lookup = read_by(&store, |reader| {
            map.get(reader, key).unwrap();
        });
        if change(&map, &lookup, key).is_err() {
            short += 1;
        }
    }
    // A lookup leaves the replacement subtree available to the next spend.
    assert!(short >= 240, "{short} changes read past their lookup");
}
