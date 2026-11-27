use super::*;
use crate::tsp2::nullifier_set::Tsp2NullifierSetMemoryNodeStore;
use crate::tsp2::snapshot_spend_row_key;

fn nullifier(marker: u8) -> Tsp2NoteNullifier {
    Tsp2NoteNullifier::from_hash384(Hash384([marker; 48])).unwrap()
}

fn source() -> (SnapshotStateNodes, Hash384) {
    let mut store = Tsp2NullifierSetMemoryNodeStore::default();
    let mut set = Tsp2NullifierSet::empty();
    let mut nodes = BTreeMap::new();
    for marker in [1, 2] {
        let update = set.insert(&store, nullifier(marker)).unwrap();
        nodes.extend(
            update
                .storage_nodes()
                .map(|(id, bytes)| (id, bytes.to_vec())),
        );
        set = set.apply_to_memory_store(&mut store, &update).unwrap();
    }
    let limits = crate::SnapshotStateNodeLimits::new(128, 1 << 20).unwrap();
    (SnapshotStateNodes::new(nodes, limits).unwrap(), set.root())
}

fn put(source: &mut SnapshotStateNodes, position: u8, marker: u8) {
    source
        .insert_private_recovery_row(
            SnapshotNamespace::PrivateSpendLog,
            snapshot_spend_row_key(1, position),
            nullifier(marker).as_hash384().as_bytes(),
        )
        .unwrap();
}

#[test]
fn a_complete_raw_set_matches_only_its_certified_root_and_count() {
    let (mut source, root) = source();
    put(&mut source, 0, 1);
    assert!(
        validate_spend_rows(&source, root, 2).is_err(),
        "missing member"
    );
    put(&mut source, 1, 2);
    assert!(validate_spend_rows(&source, root, 2).is_ok());
    assert!(validate_spend_rows(&source, root, 1).is_err(), "extra row");
    assert!(
        validate_spend_rows(&source, Tsp2NullifierSet::empty().root(), 2).is_err(),
        "another snapshot's root cannot authenticate the raw set",
    );
}

#[test]
fn duplicate_raw_nullifiers_and_foreign_members_are_refused() {
    let (mut source, root) = source();
    put(&mut source, 0, 1);
    assert!(
        source
            .insert_private_recovery_row(
                SnapshotNamespace::PrivateSpendLog,
                snapshot_spend_row_key(2, 0),
                nullifier(1).as_hash384().as_bytes(),
            )
            .is_err(),
        "another height or position cannot hide a duplicate raw nullifier",
    );
    put(&mut source, 1, 3);
    assert!(
        validate_spend_rows(&source, root, 2).is_err(),
        "wrong set member"
    );
}
