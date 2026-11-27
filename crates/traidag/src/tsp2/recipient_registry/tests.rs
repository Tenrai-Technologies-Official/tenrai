use super::*;
use tenrai_primitives::{MLDSA65_PUBLIC_KEY_BYTES, ThresholdDescriptor};

fn owner(marker: u8) -> SpendLock {
    SpendLock::for_mldsa65(&[marker; MLDSA65_PUBLIC_KEY_BYTES])
}

fn record(marker: u8) -> Tsp2RecipientRecord {
    // Zero coefficients are canonical in the FIPS-203 public-key encoding.
    Tsp2RecipientRecord::new(
        [0; ML_KEM768_PUBLIC_KEY_BYTES],
        Tsp2OwnerAuthorizationCommitment::from_hash384(Hash384([marker; 48])).unwrap(),
    )
    .unwrap()
}

#[test]
fn records_have_fixed_encodings_and_owner_bound_digests() {
    let owner_lock = owner(7);
    let record = record(9);
    let encoded = record.encode();

    assert_eq!(encoded.len(), TSP2_RECIPIENT_RECORD_BYTES);
    assert_eq!(
        Tsp2RecipientRecord::from_bytes(&encoded),
        Ok(record.clone())
    );
    assert_ne!(
        record.digest_for_owner(owner_lock).unwrap(),
        record.digest_for_owner(owner(8)).unwrap()
    );
    assert_eq!(
        Tsp2OwnerAuthorizationCommitment::from_hash384(Hash384::ZERO),
        Err(Tsp2OwnerAuthorizationError::ZeroCommitment)
    );
}

#[test]
fn registry_updates_are_root_bound_and_records_are_authenticated() {
    let initial = Tsp2RecipientRegistry::empty();
    let mut store = Tsp2RecipientRegistryMemoryNodeStore::default();
    let first_owner = owner(1);
    let second_owner = owner(2);
    let first = record(1);
    let second = record(2);

    let update = initial.insert(&store, first_owner, first.clone()).unwrap();
    assert_eq!(update.base_root(), initial.root());
    let registry = initial.apply_to_memory_store(&mut store, &update).unwrap();
    let update = registry
        .insert(&store, second_owner, second.clone())
        .unwrap();
    let registry = registry.apply_to_memory_store(&mut store, &update).unwrap();

    assert_eq!(registry.get(&store, first_owner), Ok(Some(first)));
    assert_eq!(registry.get(&store, second_owner), Ok(Some(second)));
    assert_eq!(registry.get(&store, owner(3)), Ok(None));
    registry
        .validate_structure(&store, ValidationLimits { max_nodes: 64 })
        .unwrap();
    registry
        .validate_records(&store, ValidationLimits { max_nodes: 64 })
        .unwrap();
    assert_eq!(
        registry.apply(&update),
        Err(Tsp2RecipientRegistryError::StateMap(MapError::StaleUpdate))
    );
}

#[test]
fn immutable_registry_rejects_duplicate_and_overwrite_attempts() {
    let initial = Tsp2RecipientRegistry::empty();
    let mut store = Tsp2RecipientRegistryMemoryNodeStore::default();
    let owner_lock = owner(4);
    let first = record(4);
    let update = initial.insert(&store, owner_lock, first.clone()).unwrap();
    let registry = initial.apply_to_memory_store(&mut store, &update).unwrap();

    assert_eq!(
        registry.insert(&store, owner_lock, first),
        Err(Tsp2RecipientRegistryError::OwnerAlreadyRegistered)
    );
    assert_eq!(
        registry.insert(&store, owner_lock, record(5)),
        Err(Tsp2RecipientRegistryError::OwnerAlreadyRegistered)
    );

    let mut same_update = initial
        .overlay(
            &store,
            Tsp2RecipientRegistryOverlayLimits {
                max_nodes: 64,
                max_changes: 1,
            },
        )
        .unwrap();
    same_update.insert(owner(20), record(20)).unwrap();
    assert_eq!(
        same_update.insert(owner(20), record(21)),
        Err(Tsp2RecipientRegistryError::OwnerAlreadyRegistered)
    );

    let mut limited = registry
        .overlay(
            &store,
            Tsp2RecipientRegistryOverlayLimits {
                max_nodes: 64,
                max_changes: 1,
            },
        )
        .unwrap();
    limited.insert(owner(5), record(5)).unwrap();
    assert_eq!(
        limited.insert(owner(6), record(6)),
        Err(Tsp2RecipientRegistryError::StateMap(MapError::UpdateLimit))
    );
}

#[test]
fn membership_and_absence_proofs_are_root_and_owner_bound() {
    let initial = Tsp2RecipientRegistry::empty();
    let mut store = Tsp2RecipientRegistryMemoryNodeStore::default();
    let registered_owner = owner(9);
    let registered = record(9);
    let update = initial
        .insert(&store, registered_owner, registered.clone())
        .unwrap();
    let registry = initial.apply_to_memory_store(&mut store, &update).unwrap();
    let missing_owner = owner(10);

    let membership = registry.prove(&store, registered_owner).unwrap();
    let absence = registry.prove(&store, missing_owner).unwrap();
    assert!(membership.encode().len() <= MAX_TSP2_RECIPIENT_REGISTRY_PROOF_BYTES);
    assert_eq!(
        registry.verify_membership(registered_owner, &registered.encode(), &membership,),
        Ok(registered.clone())
    );
    assert_eq!(registry.verify_absence(missing_owner, &absence), Ok(()));
    assert!(matches!(
        registry.verify_membership(missing_owner, &registered.encode(), &membership),
        Err(Tsp2RecipientRegistryError::StateMap(
            MapError::ProofMismatch
        ))
    ));
    assert!(matches!(
        registry.verify_absence(registered_owner, &membership),
        Err(Tsp2RecipientRegistryError::StateMap(
            MapError::ProofMismatch
        ))
    ));
}

#[test]
fn noncanonical_values_and_owner_profiles_are_rejected() {
    let initial = Tsp2RecipientRegistry::empty();
    let mut store = Tsp2RecipientRegistryMemoryNodeStore::default();
    let owner_lock = owner(12);
    let stored_record = record(12);
    let update = initial
        .map
        .insert(
            &store,
            map_key(owner_lock).unwrap(),
            MapValue::new(stored_record.encode().to_vec(), 1),
        )
        .unwrap();
    let corrupt = initial.map.apply(&update).unwrap();
    store.apply(&initial.map, update).unwrap();
    let registry = Tsp2RecipientRegistry { map: corrupt };
    assert_eq!(
        registry.get(&store, owner_lock),
        Err(Tsp2RecipientRegistryError::RecordValue)
    );

    let threshold = SpendLock::for_threshold_mldsa65(
        &ThresholdDescriptor::new(
            2,
            vec![
                [1; MLDSA65_PUBLIC_KEY_BYTES],
                [2; MLDSA65_PUBLIC_KEY_BYTES],
                [3; MLDSA65_PUBLIC_KEY_BYTES],
            ],
        )
        .unwrap(),
    );
    assert_eq!(
        initial.insert(&store, threshold, record(1)),
        Err(Tsp2RecipientRegistryError::OwnerMustUseSingleKeyLock)
    );
    assert_eq!(
        initial.insert(&store, SpendLock::BURN, record(2)),
        Err(Tsp2RecipientRegistryError::BurnOwner)
    );
}

#[test]
fn malformed_ml_kem_encoding_is_rejected_before_registration() {
    let mut malformed = [0; ML_KEM768_PUBLIC_KEY_BYTES];
    malformed[..2].copy_from_slice(&[0xff, 0x0f]);
    assert_eq!(
        Tsp2RecipientRecord::new(
            malformed,
            Tsp2OwnerAuthorizationCommitment::from_hash384(Hash384([1; 48])).unwrap(),
        ),
        Err(Tsp2RecipientRegistryError::MlKem(
            MlKem768PublicKeyError::InvalidEncoding
        ))
    );
}
