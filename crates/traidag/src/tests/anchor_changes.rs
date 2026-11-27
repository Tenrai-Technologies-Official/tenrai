use super::*;
use crate::patricia::{WalkLimits, maps::KEY_REGISTRY_MAP};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::convert::Infallible;

#[derive(Default)]
struct Store(RefCell<BTreeMap<Hash384, Vec<u8>>>);

impl NodeReader for Store {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        Ok(self.0.borrow().get(&id).cloned())
    }
}

impl AnchorNodeStore for Store {
    type WriteError = Infallible;

    fn write_anchor_nodes(&self, _height: u64, update: &StateUpdate) -> Result<(), Infallible> {
        self.0
            .borrow_mut()
            .extend(update.nodes().map(|(id, bytes)| (id, bytes.to_vec())));
        Ok(())
    }
}

fn key(byte: u8) -> Key {
    [byte; 48]
}

fn value(byte: u8) -> MapValue {
    MapValue::new(vec![byte; 32], u128::from(byte))
}

fn apply(store: &Store, root: Hash384, changes: &[(Key, Option<MapValue>)]) -> Hash384 {
    let mut batch = StateMap::from_root(UTXO_MAP, root).batch(store);
    for (key, value) in changes {
        if batch.get(*key).unwrap().is_some() {
            batch.remove(*key).unwrap();
        }
        if let Some(value) = value {
            batch.insert(*key, value.clone()).unwrap();
        }
    }
    let update = batch.finish().unwrap();
    store.write_anchor_nodes(0, &update).unwrap();
    update.root()
}

/// Outputs at heights 5, 6 and 7; a node that starts from 7 holds only what 7 reaches.
struct Chain {
    roots: BTreeMap<u64, Hash384>,
    snapshot: Store,
}

fn chain() -> Chain {
    let full = Store::default();
    let empty = UTXO_MAP.empty_root();
    let five = apply(
        &full,
        empty,
        &[
            (key(1), Some(value(1))),
            (key(2), Some(value(2))),
            (key(3), Some(value(3))),
        ],
    );
    let six = apply(&full, five, &[(key(1), None), (key(4), Some(value(4)))]);
    let seven = apply(
        &full,
        six,
        &[(key(2), Some(value(5))), (key(6), Some(value(6)))],
    );
    let snapshot = Store::default();
    StateMap::from_root(UTXO_MAP, seven)
        .visit_reachable_nodes(&full, WalkLimits::new(1024, 1024), |id, bytes| {
            snapshot.0.borrow_mut().insert(id, bytes);
            Ok::<_, Infallible>(())
        })
        .unwrap();
    Chain {
        roots: BTreeMap::from([(5, five), (6, six), (7, seven)]),
        snapshot,
    }
}

fn utxo(height: u64, byte: u8, value: Option<MapValue>) -> AnchorChange {
    AnchorChange::new(height, AnchorChangeMap::Utxo, key(byte), value)
}

/// What leads from 7 down to 5, each key with its value one height lower.
fn changes() -> Vec<AnchorChange> {
    vec![
        utxo(6, 2, Some(value(2))),
        utxo(6, 6, None),
        utxo(5, 1, Some(value(1))),
        utxo(5, 4, None),
    ]
}

fn rebuild(
    chain: &Chain,
    changes: Vec<AnchorChange>,
) -> Result<AnchorRebuildStats, AnchorChangeError> {
    let registry = KEY_REGISTRY_MAP.empty_root();
    let roots_at = |height: u64| chain.roots.get(&height).map(|root| [*root, registry]);
    let mut rebuild =
        AnchorStateRebuild::new(7, roots_at(7).unwrap(), 5, &chain.snapshot, roots_at);
    for change in changes {
        rebuild.accept(change)?;
    }
    rebuild.finish()
}

#[test]
fn rebuilds_every_state_down_to_the_lowest_anchor() {
    let chain = chain();
    let stats = rebuild(&chain, changes()).unwrap();
    assert_eq!(stats.heights, 2);
    assert_eq!(stats.changes, 4);
    for height in [5, 6] {
        StateMap::from_root(UTXO_MAP, chain.roots[&height])
            .visit_reachable_nodes(&chain.snapshot, WalkLimits::new(1024, 1024), |_, _| {
                Ok::<_, Infallible>(())
            })
            .unwrap();
    }
    let five = StateMap::from_root(UTXO_MAP, chain.roots[&5]);
    assert_eq!(five.get(&chain.snapshot, key(1)).unwrap(), Some(value(1)));
    assert_eq!(five.get(&chain.snapshot, key(4)).unwrap(), None);
}

#[test]
fn refuses_a_value_the_chain_never_held() {
    let chain = chain();
    let mut changes = changes();
    changes[0] = utxo(6, 2, Some(value(9)));
    assert!(matches!(
        rebuild(&chain, changes),
        Err(AnchorChangeError::RootMismatch {
            height: 6,
            map: AnchorChangeMap::Utxo
        })
    ));
}

#[test]
fn refuses_a_missing_change() {
    let chain = chain();
    let mut changes = changes();
    changes.remove(1);
    assert!(matches!(
        rebuild(&chain, changes),
        Err(AnchorChangeError::RootMismatch { height: 6, .. })
    ));
}

#[test]
fn refuses_a_change_that_changes_nothing() {
    let chain = chain();
    let mut changes = changes();
    changes.insert(1, utxo(6, 3, Some(value(3))));
    assert!(matches!(
        rebuild(&chain, changes),
        Err(AnchorChangeError::Unchanged { height: 6 })
    ));
}

#[test]
fn refuses_changes_out_of_order() {
    let chain = chain();
    let mut changes = changes();
    changes.swap(0, 1);
    assert!(matches!(
        rebuild(&chain, changes),
        Err(AnchorChangeError::Order)
    ));
    let mut changes = self::changes();
    changes.swap(2, 3);
    assert!(matches!(
        rebuild(&chain, changes),
        Err(AnchorChangeError::Order)
    ));
    // Reject a height whose anchor changes are incomplete.
    let mut changes = self::changes();
    changes.swap(1, 2);
    assert!(matches!(
        rebuild(&chain, changes),
        Err(AnchorChangeError::RootMismatch { height: 6, .. })
    ));
}

#[test]
fn refuses_heights_outside_the_anchors() {
    let chain = chain();
    let mut changes = changes();
    changes.push(utxo(4, 9, None));
    assert!(matches!(
        rebuild(&chain, changes),
        Err(AnchorChangeError::Height { height: 4 })
    ));
    let mut changes = self::changes();
    changes.insert(0, utxo(7, 9, None));
    assert!(matches!(
        rebuild(&chain, changes),
        Err(AnchorChangeError::Height { height: 7 })
    ));
}

#[test]
fn a_height_without_changes_keeps_the_maps_above_it() {
    let chain = chain();
    let registry = KEY_REGISTRY_MAP.empty_root();
    let roots_at = |height: u64| {
        let height = if height == 6 { 7 } else { height };
        chain.roots.get(&height).map(|root| [*root, registry])
    };
    let rebuild = AnchorStateRebuild::new(7, roots_at(7).unwrap(), 6, &chain.snapshot, roots_at);
    assert_eq!(rebuild.finish().unwrap().heights, 1);
}

#[test]
fn records_keep_their_changes() {
    let changes = vec![utxo(6, 2, None), utxo(6, 6, None)];
    let bytes = encode_anchor_changes(&changes);
    assert_eq!(decode_anchor_changes(&bytes).unwrap(), changes);
    assert!(decode_anchor_changes(&bytes[..bytes.len() - 1]).is_err());
}

#[test]
fn a_frame_value_must_be_a_leaf_of_its_map() {
    let change = utxo(6, 2, Some(value(2)));
    assert!(matches!(
        AnchorChange::decode(Hash384(key(2)), &change.encode_value()),
        Err(AnchorChangeError::Utxo(_))
    ));
    let absent = utxo(6, 2, None);
    assert_eq!(
        AnchorChange::decode(Hash384(key(2)), &absent.encode_value()).unwrap(),
        absent
    );
    let mut bad = absent.encode_value();
    bad[9] = 7;
    assert!(matches!(
        AnchorChange::decode(Hash384(key(2)), &bad),
        Err(AnchorChangeError::Presence(7))
    ));
}
