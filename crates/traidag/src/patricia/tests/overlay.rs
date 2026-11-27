use crate::patricia::*;
use tenrai_primitives::sha384_domain_hash;

const DOMAIN: &[u8] = b"TRAI_PATRICIA_OVERLAY_TEST";
const CONFIG: PatriciaConfig = PatriciaConfig::new(DOMAIN, 128);

fn key(index: u64) -> Key {
    *sha384_domain_hash(DOMAIN, &[&index.to_be_bytes()]).as_bytes()
}

fn value(index: u64) -> MapValue {
    MapValue::new(vec![index as u8; 32], u128::from(index) + 1)
}

fn seeded(count: u64) -> (StateMap, MemoryNodeStore) {
    let mut store = MemoryNodeStore::default();
    let mut map = StateMap::new(CONFIG);
    let mut overlay = map.overlay(&store);
    for index in 0..count {
        overlay.insert(key(index), value(index)).unwrap();
    }
    let update = overlay.finish().unwrap();
    map = map.apply(&update).unwrap();
    store.apply(&map, update).unwrap();
    (map, store)
}

#[test]
fn a_reader_backed_map_agrees_with_the_in_memory_reference() {
    let mut reference = PatriciaMap::new(CONFIG);
    for index in 0..200_u64 {
        reference
            .put(key(index), vec![index as u8; 32], u128::from(index) + 1)
            .unwrap();
    }
    for index in 0..60_u64 {
        assert!(reference.remove(key(index)).unwrap());
    }

    let (mut map, mut store) = seeded(200);
    let mut overlay = map.overlay(&store);
    for index in 0..60_u64 {
        assert_eq!(overlay.remove(key(index)).unwrap(), Some(value(index)));
    }
    let update = overlay.finish().unwrap();
    map = map.apply(&update).unwrap();
    store.apply(&map, update).unwrap();

    assert_eq!(map.root(), reference.root());
    assert_eq!(map.total(&store).unwrap(), reference.total());
}

#[test]
fn records_survive_a_round_trip_through_the_node_store() {
    let (map, store) = seeded(128);
    for index in 0..128_u64 {
        assert_eq!(map.get(&store, key(index)).unwrap(), Some(value(index)));
    }
    assert_eq!(map.get(&store, key(1_000)).unwrap(), None);
    assert_eq!(map.total(&store).unwrap(), (1..=128_u128).sum());
}

#[test]
fn an_empty_map_has_no_nodes_and_no_total() {
    let map = StateMap::new(CONFIG);
    let store = MemoryNodeStore::default();
    assert!(map.is_empty());
    assert_eq!(map.total(&store).unwrap(), 0);
    assert_eq!(map.get(&store, key(1)).unwrap(), None);
    assert_eq!(store.node_count(), 0);
}

#[test]
fn inserting_over_an_existing_key_is_refused_but_replacing_is_not() {
    let (map, store) = seeded(8);
    let mut overlay = map.overlay(&store);
    assert_eq!(
        overlay.insert(key(3), value(99)),
        Err(MapError::DuplicateKey)
    );
    assert_eq!(overlay.put(key(3), value(99)).unwrap(), Some(value(3)));
    assert_eq!(overlay.get(key(3)).unwrap(), Some(value(99)));
}

#[test]
fn removing_everything_returns_to_the_canonical_empty_root() {
    let (mut map, mut store) = seeded(64);
    let mut overlay = map.overlay(&store);
    for index in 0..64_u64 {
        assert!(overlay.remove(key(index)).unwrap().is_some());
    }
    let update = overlay.finish().unwrap();
    assert_eq!(update.root(), CONFIG.empty_root());
    assert_eq!(update.total(), 0);
    map = map.apply(&update).unwrap();
    store.apply(&map, update).unwrap();
    assert!(map.is_empty());
    assert_eq!(map.total(&store).unwrap(), 0);
}

#[test]
fn an_update_only_carries_nodes_the_new_root_still_reaches() {
    let (map, store) = seeded(64);
    let mut overlay = map.overlay(&store);
    overlay.put(key(5), value(500)).unwrap();
    overlay.put(key(5), value(501)).unwrap();
    overlay.put(key(5), value(5)).unwrap();
    let update = overlay.finish().unwrap();

    assert_eq!(update.root(), map.root());
    assert_eq!(update.node_count(), 0);
    assert!(update.delta().changes().is_empty());
}

#[test]
fn a_delta_reports_the_net_change_per_key() {
    let (map, store) = seeded(16);
    let mut overlay = map.overlay(&store);
    overlay.put(key(1), value(100)).unwrap();
    overlay.remove(key(2)).unwrap();
    overlay.insert(key(900), value(900)).unwrap();
    let update = overlay.finish().unwrap();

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

#[test]
fn a_stale_or_foreign_update_is_refused() {
    let (map, store) = seeded(8);
    let mut overlay = map.overlay(&store);
    overlay.put(key(0), value(77)).unwrap();
    let update = overlay.finish().unwrap();

    let next = map.apply(&update).unwrap();
    assert_eq!(next.apply(&update), Err(MapError::StaleUpdate));

    const OTHER: PatriciaConfig = PatriciaConfig::new(b"TRAI_PATRICIA_OVERLAY_OTHER", 128);
    assert_eq!(
        StateMap::new(OTHER).apply(&update),
        Err(MapError::ConfigMismatch)
    );
}

#[test]
fn validation_walks_every_leaf_and_checks_the_committed_total() {
    let (map, store) = seeded(300);
    map.validate(&store, ValidationLimits::default()).unwrap();
    assert_eq!(
        map.validate(&store, ValidationLimits { max_nodes: 4 }),
        Err(MapError::ValidationLimit)
    );
}

#[test]
fn a_missing_node_fails_closed_rather_than_reading_as_absent() {
    let (map, _) = seeded(32);
    let empty = MemoryNodeStore::default();
    assert_eq!(map.get(&empty, key(3)), Err(MapError::MissingNode));
    assert_eq!(map.total(&empty), Err(MapError::MissingNode));
}

#[test]
fn proofs_built_from_the_store_verify_and_carry_the_total() {
    let (map, store) = seeded(256);
    let present = map.prove(&store, key(77)).unwrap();
    assert_eq!(
        map.verify(key(77), Some(value(77).bytes()), &present)
            .unwrap(),
        map.total(&store).unwrap()
    );

    let absent = map.prove(&store, key(9_999)).unwrap();
    assert_eq!(
        map.verify(key(9_999), None, &absent).unwrap(),
        map.total(&store).unwrap()
    );

    assert_eq!(
        map.verify(key(77), Some(value(78).bytes()), &present),
        Err(MapError::ProofMismatch)
    );
}

#[test]
fn overlay_limits_stop_a_runaway_batch() {
    let (map, store) = seeded(8);
    let mut overlay = map
        .overlay_with_limits(
            &store,
            OverlayLimits {
                max_nodes: 65_536,
                max_changes: 2,
            },
        )
        .unwrap();
    overlay.put(key(100), value(100)).unwrap();
    overlay.put(key(101), value(101)).unwrap();
    assert_eq!(
        overlay.put(key(102), value(102)),
        Err(MapError::UpdateLimit)
    );
    assert!(overlay.put(key(100), value(150)).is_ok());

    assert_eq!(
        map.overlay_with_limits(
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
fn a_node_store_refuses_an_update_it_cannot_resolve() {
    let (map, _) = seeded(16);
    let mut store = MemoryNodeStore::default();
    let mut overlay = map.overlay(&store);
    assert_eq!(overlay.put(key(0), value(0)), Err(MapError::MissingNode));

    let fresh = StateMap::new(CONFIG);
    let mut overlay = fresh.overlay(&store);
    overlay.insert(key(1), value(1)).unwrap();
    let update = overlay.finish().unwrap();
    let applied = fresh.apply(&update).unwrap();
    store.apply(&applied, update.clone()).unwrap();
    store.apply(&applied, update).unwrap();

    const OTHER: PatriciaConfig = PatriciaConfig::new(b"TRAI_PATRICIA_OVERLAY_FOREIGN", 128);
    let foreign = StateMap::new(OTHER);
    let mut overlay = foreign.overlay(&store);
    overlay.insert(key(2), value(2)).unwrap();
    let foreign_update = overlay.finish().unwrap();
    assert_eq!(
        store.apply(&fresh, foreign_update),
        Err(MapError::ConfigMismatch)
    );
}

#[test]
fn a_record_wider_than_the_map_never_reaches_the_store() {
    let (map, store) = seeded(4);
    let mut overlay = map.overlay(&store);
    assert_eq!(
        overlay.put(key(10), MapValue::new(vec![0; 129], 1)),
        Err(MapError::ValueTooLarge)
    );
    assert!(overlay.put(key(10), MapValue::new(vec![0; 128], 1)).is_ok());
}
