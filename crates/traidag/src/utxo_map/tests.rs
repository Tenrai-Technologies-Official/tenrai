use super::*;
use crate::UtxoSource;
use tenrai_primitives::{Hash384, SpendLock};

fn outpoint(marker: u8, index: u32) -> OutPoint {
    OutPoint {
        transaction_id: Hash384([marker; 48]),
        output_index: index,
    }
}

fn record(marker: u8, index: u32, amount: u128) -> UtxoRecord {
    UtxoRecord::new(
        outpoint(marker, index),
        amount,
        SpendLock::key_mldsa65([marker; 40]).unwrap(),
        7,
        UtxoSource::Regular,
    )
    .unwrap()
}

fn apply(map: &UtxoMap, store: &mut UtxoMemoryNodeStore, update: UtxoUpdate) -> UtxoMap {
    let next = map.apply(&update).unwrap();
    store.apply(&map.map, update.inner).unwrap();
    next
}

#[test]
fn records_are_bound_to_their_outpoints_and_subtotals() {
    let mut store = UtxoMemoryNodeStore::default();
    let first = record(1, 0, 11);
    let second = record(2, 1, 13);
    let initial = UtxoMap::empty();
    let update = initial.insert(&store, first).unwrap();
    let map = apply(&initial, &mut store, update);
    let update = map.insert(&store, second).unwrap();
    let map = apply(&map, &mut store, update);

    assert_eq!(map.get(&store, first.outpoint()), Ok(Some(first)));
    assert_eq!(map.get(&store, second.outpoint()), Ok(Some(second)));
    assert_eq!(map.total(&store), Ok(24));
    assert_eq!(map.commitment(&store), Ok(ValueRoot::new(map.root(), 24)));
    map.validate_structure(&store, Default::default()).unwrap();
    map.validate_records(&store, Default::default()).unwrap();
}

#[test]
fn updates_are_root_bound_and_deletion_restores_the_empty_root() {
    let mut store = UtxoMemoryNodeStore::default();
    let initial = UtxoMap::empty();
    let entry = record(3, 5, 17);
    let update = initial.insert(&store, entry).unwrap();
    assert_eq!(
        initial.apply(&update).unwrap().apply(&update),
        Err(UtxoMapError::StateMap(MapError::StaleUpdate))
    );
    let map = apply(&initial, &mut store, update);
    let update = map.remove(&store, entry.outpoint()).unwrap();
    let map = apply(&map, &mut store, update);
    assert_eq!(map.root(), UtxoMap::empty().root());
    assert_eq!(map.total(&store), Ok(0));
}

#[test]
fn mismatched_record_under_a_valid_map_key_is_not_spendable() {
    let mut store = UtxoMemoryNodeStore::default();
    let expected = record(4, 1, 19);
    let substituted = record(5, 1, 19);
    let raw = UtxoMap::empty();
    let key = map_key(expected.outpoint());
    let update = raw
        .map
        .insert(&store, key, record_value(substituted))
        .unwrap();
    let corrupt = raw.map.apply(&update).unwrap();
    store.apply(&raw.map, update).unwrap();
    let map = UtxoMap { map: corrupt };

    assert_eq!(
        map.get(&store, expected.outpoint()),
        Err(UtxoMapError::KeyCollision)
    );
    assert_eq!(
        map.validate_records(&store, Default::default()),
        Err(UtxoMapError::KeyCollision)
    );
}

#[test]
fn reachable_node_stream_preserves_typed_errors() {
    let mut store = UtxoMemoryNodeStore::default();
    let initial = UtxoMap::empty();
    let first = record(7, 0, 11);
    let second = record(8, 1, 13);
    let update = initial.insert(&store, first).unwrap();
    let map = apply(&initial, &mut store, update);
    let update = map.insert(&store, second).unwrap();
    let map = apply(&map, &mut store, update);

    let expected = map
        .map
        .reachable_nodes(&store, WalkLimits::new(64, 64))
        .unwrap();
    let mut streamed = Vec::new();
    let stats = map
        .visit_reachable_nodes(&store, WalkLimits::new(64, 64), |id, bytes| {
            streamed.push((id, bytes));
            Ok::<(), ()>(())
        })
        .unwrap();
    streamed.sort_unstable_by_key(|(id, _)| *id);
    assert_eq!(streamed, expected);
    assert_eq!(stats.node_count(), streamed.len());

    assert!(matches!(
        map.visit_reachable_nodes(&store, WalkLimits::new(64, 64), |_, _| {
            Err::<(), _>("stop")
        }),
        Err(UtxoMapWalkError::Visitor("stop"))
    ));
    assert!(matches!(
        map.visit_reachable_nodes(&store, WalkLimits::new(1, 64), |_, _| Ok::<(), ()>(())),
        Err(UtxoMapWalkError::Utxo(UtxoMapError::StateMap(
            MapError::ValidationLimit
        )))
    ));
}
