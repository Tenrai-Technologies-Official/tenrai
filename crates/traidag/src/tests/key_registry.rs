use super::*;

fn record(marker: u8) -> KeyRegistryRecord {
    KeyRegistryRecord::new([marker; MLDSA65_PUBLIC_KEY_BYTES])
}

#[test]
fn records_are_bound_to_their_locks_and_fixed_encodings() {
    let record = record(7);
    assert_eq!(record.encode().len(), KEY_REGISTRY_RECORD_BYTES);
    assert_eq!(
        KeyRegistryRecord::from_bytes(&record.encode()),
        Ok(record.clone())
    );
    assert_eq!(
        KeyRegistryRecord::from_bytes(&record.encode()[..KEY_REGISTRY_RECORD_BYTES - 1]),
        Err(KeyRegistryError::RecordLength)
    );
    assert_eq!(record.lock(), SpendLock::for_mldsa65(record.public_key()));
}

#[test]
fn registry_commits_keys_and_updates_are_root_bound() {
    let initial = KeyRegistry::empty();
    let mut store = KeyRegistryMemoryNodeStore::default();
    let first = record(1);
    let second = record(2);

    let update = initial.insert(&store, first.clone()).unwrap();
    assert_eq!(update.base_root(), initial.root());
    let registry = initial.apply_to_memory_store(&mut store, &update).unwrap();
    let update = registry.insert(&store, second.clone()).unwrap();
    let registry = registry.apply_to_memory_store(&mut store, &update).unwrap();

    assert_eq!(registry.get(&store, first.lock()), Ok(Some(first)));
    assert_eq!(registry.get(&store, second.lock()), Ok(Some(second)));
    assert_eq!(registry.get(&store, record(3).lock()), Ok(None));
    assert!(
        registry
            .validate_structure(&store, ValidationLimits { max_nodes: 64 })
            .is_ok()
    );
    assert!(
        registry
            .validate_records(&store, ValidationLimits { max_nodes: 64 })
            .is_ok()
    );
    assert_eq!(
        registry.apply(&update),
        Err(KeyRegistryError::StateMap(MapError::StaleUpdate))
    );
}

#[test]
fn registry_insertion_is_immutable_and_overlay_work_is_bounded() {
    let initial = KeyRegistry::empty();
    let mut store = KeyRegistryMemoryNodeStore::default();
    let first = record(1);
    let update = initial.insert(&store, first.clone()).unwrap();
    let registry = initial.apply_to_memory_store(&mut store, &update).unwrap();

    let mut idempotent = registry
        .overlay(
            &store,
            KeyRegistryOverlayLimits {
                max_nodes: 64,
                max_changes: 1,
            },
        )
        .unwrap();
    idempotent.insert(first).unwrap();
    let update = idempotent.finish().unwrap();
    assert_eq!(update.root(), registry.root());
    assert_eq!(update.node_count(), 0);

    let mut limited = registry
        .overlay(
            &store,
            KeyRegistryOverlayLimits {
                max_nodes: 64,
                max_changes: 1,
            },
        )
        .unwrap();
    limited.insert(record(2)).unwrap();
    assert_eq!(
        limited.insert(record(3)),
        Err(KeyRegistryError::StateMap(MapError::UpdateLimit))
    );
}

#[test]
fn registry_rejects_a_leaf_under_another_locks_key() {
    let initial = KeyRegistry::empty();
    let mut store = KeyRegistryMemoryNodeStore::default();
    let expected = record(4);
    let substituted = record(5);
    let key = map_key(expected.lock());
    let update = initial
        .map
        .insert(&store, key, record_value(&substituted))
        .unwrap();
    let corrupt = initial.map.apply(&update).unwrap();
    store.apply(&initial.map, update).unwrap();
    let registry = KeyRegistry { map: corrupt };

    assert_eq!(
        registry.get(&store, expected.lock()),
        Err(KeyRegistryError::KeyMismatch)
    );
    assert_eq!(
        registry.validate_records(&store, ValidationLimits { max_nodes: 16 }),
        Err(KeyRegistryError::KeyMismatch)
    );
}

#[test]
fn registry_rejects_a_noncanonical_record_value() {
    let initial = KeyRegistry::empty();
    let mut store = KeyRegistryMemoryNodeStore::default();
    let record = record(6);
    let update = initial
        .map
        .insert(
            &store,
            map_key(record.lock()),
            MapValue::new(record.encode().to_vec(), 1),
        )
        .unwrap();
    let corrupt = initial.map.apply(&update).unwrap();
    store.apply(&initial.map, update).unwrap();
    let registry = KeyRegistry { map: corrupt };

    assert_eq!(
        registry.get(&store, record.lock()),
        Err(KeyRegistryError::RecordValue)
    );
    assert_eq!(
        registry.validate_records(&store, ValidationLimits { max_nodes: 16 }),
        Err(KeyRegistryError::RecordValue)
    );
}

#[test]
fn membership_and_absence_proofs_are_bound_to_the_registry_root() {
    let initial = KeyRegistry::empty();
    let mut store = KeyRegistryMemoryNodeStore::default();
    let registered = record(9);
    let update = initial.insert(&store, registered.clone()).unwrap();
    let registry = initial.apply_to_memory_store(&mut store, &update).unwrap();
    let missing = record(10).lock();

    let membership = registry.prove(&store, registered.lock()).unwrap();
    let absence = registry.prove(&store, missing).unwrap();
    let membership_bytes = KeyRegistry::encode_proof(&membership);
    let absence_bytes = KeyRegistry::encode_proof(&absence);

    assert!(membership_bytes.len() <= MAX_KEY_REGISTRY_PROOF_BYTES);
    assert!(absence_bytes.len() <= MAX_KEY_REGISTRY_PROOF_BYTES);
    assert_eq!(
        registry.verify_membership_bytes(
            registered.lock(),
            &registered.encode(),
            &membership_bytes
        ),
        Ok(registered.clone())
    );
    assert_eq!(
        registry.verify_absence_bytes(missing, &absence_bytes),
        Ok(())
    );
    assert!(matches!(
        registry.verify_absence_bytes(registered.lock(), &membership_bytes),
        Err(KeyRegistryError::StateMap(MapError::ProofMismatch))
    ));

    let mut changed = registered.encode();
    changed[0] ^= 1;
    assert!(matches!(
        registry.verify_membership_bytes(registered.lock(), &changed, &membership_bytes),
        Err(KeyRegistryError::KeyMismatch)
    ));
}

#[test]
fn reachable_node_stream_preserves_typed_errors() {
    let initial = KeyRegistry::empty();
    let mut store = KeyRegistryMemoryNodeStore::default();
    let update = initial.insert(&store, record(7)).unwrap();
    let registry = initial.apply_to_memory_store(&mut store, &update).unwrap();
    let update = registry.insert(&store, record(8)).unwrap();
    let registry = registry.apply_to_memory_store(&mut store, &update).unwrap();

    let expected = registry
        .map
        .reachable_nodes(&store, WalkLimits::new(64, 64))
        .unwrap();
    let mut streamed = Vec::new();
    let stats = registry
        .visit_reachable_nodes(&store, WalkLimits::new(64, 64), |id, bytes| {
            streamed.push((id, bytes));
            Ok::<(), ()>(())
        })
        .unwrap();
    streamed.sort_unstable_by_key(|(id, _)| *id);
    assert_eq!(streamed, expected);
    assert_eq!(stats.node_count(), streamed.len());

    assert!(matches!(
        registry.visit_reachable_nodes(&store, WalkLimits::new(64, 64), |_, _| {
            Err::<(), _>("stop")
        }),
        Err(KeyRegistryWalkError::Visitor("stop"))
    ));
    assert!(matches!(
        registry.visit_reachable_nodes(&store, WalkLimits::new(1, 64), |_, _| { Ok::<(), ()>(()) }),
        Err(KeyRegistryWalkError::Registry(KeyRegistryError::StateMap(
            MapError::ValidationLimit
        )))
    ));
}
