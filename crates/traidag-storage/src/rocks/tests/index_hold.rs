use super::*;
use crate::rocks::install_tests::identity;
use crate::rocks::test_support::{remove_test_directory, test_directory};

fn id(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn nodes(markers: &[u8]) -> HeldNodes {
    markers
        .iter()
        .map(|marker| (id(*marker), Arc::new(vec![*marker; 64])))
        .collect()
}

#[test]
fn the_hold_keeps_the_newest_cuts_in_order_and_lets_go_of_what_the_index_has() {
    let hold = IndexHold::default();
    hold.hold_nodes(5, nodes(&[5]));
    hold.hold_spenders(3, CutSpenders::new());
    hold.hold_nodes(4, nodes(&[4]));
    assert_eq!(hold.heights(), vec![3, 4, 5]);
    for height in 6..20 {
        hold.hold_nodes(height, nodes(&[u8::try_from(height).unwrap()]));
    }
    assert_eq!(hold.heights(), (12..20).collect::<Vec<_>>());
    hold.release_through(15);
    assert_eq!(hold.heights(), vec![16, 17, 18, 19]);
}

#[test]
fn a_cut_above_the_byte_limit_keeps_only_its_spenders() {
    let hold = IndexHold::default();
    let bytes = Arc::new(vec![0; 1 << 20]);
    let nodes = (0..=HELD_BYTES / bytes.len())
        .map(|index| {
            let mut id = [0; 48];
            id[..2].copy_from_slice(&(index as u16).to_le_bytes());
            (Hash384(id), Arc::clone(&bytes))
        })
        .collect();
    hold.hold_spenders(5, CutSpenders::new());
    hold.hold_nodes(5, nodes);

    assert!(hold.cut(5, |cut| cut.nodes.clone()).is_none());
    assert!(hold.cut(5, |cut| cut.spenders.clone()).is_some());
}

#[test]
fn a_held_cut_is_read_from_memory_and_anything_else_from_the_store() {
    let path = test_directory("index-hold-reads");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    store.index_hold.hold_nodes(7, nodes(&[1, 2]));
    let reader = store.held_state_nodes(7);
    assert!(reader.holds_the_cut());
    assert_eq!(reader.read_node(id(1)).unwrap(), Some(vec![1; 64]));
    assert_eq!(reader.read_node(id(2)).unwrap(), Some(vec![2; 64]));
    assert_eq!(reader.read_node(id(3)).unwrap(), None);
    assert_eq!(reader.reads(), (2, 1));
    assert!(!store.held_state_nodes(8).holds_the_cut());

    let mut spenders = CutSpenders::new();
    spenders.insert(
        OutPoint {
            transaction_id: id(9),
            output_index: 0,
        },
        id(10),
    );
    store.hold_cut_spenders(7, spenders.clone());
    assert_eq!(store.held_cut_spenders(7).as_deref(), Some(&spenders));
    drop(reader);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn without_the_index_nothing_is_held_and_every_read_is_refused() {
    let path = test_directory("index-hold-off");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    store.hold_cut_spenders(1, CutSpenders::new());
    store.set_address_index(false);
    assert!(
        store.held_cut_spenders(1).is_none(),
        "turning off drops what was held"
    );
    store.hold_cut_spenders(2, CutSpenders::new());
    assert!(store.held_cut_spenders(2).is_none());
    assert!(store.index_hold_for_install().is_none());
    let lock = tenrai_primitives::SpendLock::BURN;
    assert!(matches!(
        store.lock_balance(lock),
        Err(LockIndexError::Disabled)
    ));
    assert!(matches!(
        store.lock_utxos(lock, None, 8),
        Err(LockIndexError::Disabled)
    ));
    assert!(matches!(
        store.lock_history(lock, None, 8),
        Err(LockIndexError::Disabled)
    ));
    assert!(matches!(
        store.lock_changes_at(1),
        Err(LockIndexError::Disabled)
    ));
    store.set_address_index(true);
    assert!(store.lock_balance(lock).is_ok());
    drop(store);
    remove_test_directory(path);
}
