use super::*;
use crate::tsp2::recipient_registry::TSP2_RECIPIENT_REGISTRY_MAP_CONFIG;

fn nullifier(marker: u8) -> Tsp2NoteNullifier {
    Tsp2NoteNullifier::from_hash384(Hash384([marker; 48])).unwrap()
}

#[test]
fn absence_insert_and_membership_are_root_bound() {
    let empty = Tsp2NullifierSet::empty();
    let mut store = Tsp2NullifierSetMemoryNodeStore::default();
    let spent = nullifier(1);

    let absence = empty.prove(&store, spent).unwrap();
    assert_eq!(empty.verify_absence(spent, &absence), Ok(()));

    let update = empty.insert(&store, spent).unwrap();
    assert_eq!(update.base_root(), empty.root());
    let set = empty.apply_to_memory_store(&mut store, &update).unwrap();
    assert_eq!(set.contains(&store, spent), Ok(true));
    assert_eq!(set.contains(&store, nullifier(2)), Ok(false));
    set.validate_structure(&store, ValidationLimits { max_nodes: 64 })
        .unwrap();
    set.validate_values(&store, ValidationLimits { max_nodes: 64 })
        .unwrap();

    let membership = set.prove(&store, spent).unwrap();
    assert!(membership.encode().len() <= MAX_TSP2_NULLIFIER_SET_PROOF_BYTES);
    assert_eq!(set.verify_membership(spent, &membership), Ok(()));
    assert!(matches!(
        empty.verify_membership(spent, &membership),
        Err(Tsp2NullifierSetError::StateMap(MapError::ProofMismatch))
    ));
    assert!(matches!(
        set.verify_membership(nullifier(2), &membership),
        Err(Tsp2NullifierSetError::StateMap(MapError::ProofMismatch))
    ));
}

#[test]
fn duplicate_nullifiers_are_rejected_in_overlay_and_after_install() {
    let initial = Tsp2NullifierSet::empty();
    let mut store = Tsp2NullifierSetMemoryNodeStore::default();
    let spent = nullifier(3);

    let mut overlay = initial
        .overlay(
            &store,
            Tsp2NullifierSetOverlayLimits {
                max_nodes: 64,
                max_changes: 1,
            },
        )
        .unwrap();
    overlay.insert(spent).unwrap();
    assert_eq!(
        overlay.insert(spent),
        Err(Tsp2NullifierSetError::AlreadySpent)
    );
    let update = overlay.finish().unwrap();
    let set = initial.apply_to_memory_store(&mut store, &update).unwrap();

    assert_eq!(
        set.insert(&store, spent),
        Err(Tsp2NullifierSetError::AlreadySpent)
    );
    assert_eq!(
        set.apply(&update),
        Err(Tsp2NullifierSetError::StateMap(MapError::StaleUpdate))
    );
}

#[test]
fn proofs_bind_the_root_key_and_canonical_marker() {
    let initial = Tsp2NullifierSet::empty();
    let mut store = Tsp2NullifierSetMemoryNodeStore::default();
    let spent = nullifier(4);
    let update = initial.insert(&store, spent).unwrap();
    let set = initial.apply_to_memory_store(&mut store, &update).unwrap();
    let membership = set.prove(&store, spent).unwrap();
    let bytes = Tsp2NullifierSet::encode_proof(&membership);

    assert_eq!(set.verify_membership_bytes(spent, &bytes), Ok(()));
    assert!(matches!(
        set.verify_absence_bytes(spent, &bytes),
        Err(Tsp2NullifierSetError::StateMap(MapError::ProofMismatch))
    ));
}

#[test]
fn malformed_marker_values_are_rejected() {
    let initial = Tsp2NullifierSet::empty();
    let mut store = Tsp2NullifierSetMemoryNodeStore::default();
    let spent = nullifier(5);
    let update = initial
        .map
        .insert(&store, map_key(spent).unwrap(), MapValue::new(vec![0], 0))
        .unwrap();
    let corrupt = initial.map.apply(&update).unwrap();
    store.apply(&initial.map, update).unwrap();
    let set = Tsp2NullifierSet { map: corrupt };

    assert_eq!(
        set.contains(&store, spent),
        Err(Tsp2NullifierSetError::MarkerValue)
    );
    assert_eq!(
        set.validate_values(&store, ValidationLimits { max_nodes: 16 }),
        Err(Tsp2NullifierSetError::MarkerValue)
    );
}

#[test]
fn nullifier_map_and_keys_are_domain_separated() {
    let spent = nullifier(6);

    assert_ne!(
        TSP2_NULLIFIER_SET_MAP_CONFIG.domain(),
        TSP2_RECIPIENT_REGISTRY_MAP_CONFIG.domain()
    );
    assert_ne!(
        TSP2_NULLIFIER_SET_MAP_CONFIG.empty_root(),
        TSP2_RECIPIENT_REGISTRY_MAP_CONFIG.empty_root()
    );
    assert_ne!(tsp2_nullifier_set_map_key(spent), spent.as_hash384());
    assert_ne!(
        tsp2_nullifier_set_map_key(spent),
        sha384_domain_hash(
            TSP2_RECIPIENT_REGISTRY_MAP_CONFIG.domain(),
            &[spent.as_hash384().as_bytes()]
        )
    );
}

#[test]
fn descriptor_commits_the_fixed_permanent_nullifier_set_layout() {
    let descriptor = std::str::from_utf8(TSP2_NULLIFIER_SET_DESCRIPTOR).unwrap();

    assert!(descriptor.contains("updates:insert-only,permanent,no-remove"));
    assert!(descriptor.contains("proof:fixed_patricia_configuration"));
    assert!(descriptor.contains("activation:rules_with_private_transfers"));
    assert_eq!(
        tsp2_nullifier_set_descriptor_digest().to_hex(),
        "40874c5ad788fd256db1327dc73aa12bf95366dcbb3966f699302be143b8a31050312c1720ce0a9d15f4a9da6706f8b4"
    );
}
