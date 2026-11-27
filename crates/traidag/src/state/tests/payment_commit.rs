use super::payment_test_support::*;
use super::*;
use crate::pos::PosMemoryNodeStore;
use crate::{KeyRegistry, PosState, UtxoMap};
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_primitives::Hash384;

#[test]
fn memory_publish_rejects_another_base_without_mutating_the_store() {
    let sender = MlDsa65KeygenSeed::from_bytes([29; 32]);
    let recipient = MlDsa65KeygenSeed::from_bytes([30; 32]);
    let input = record(31, 100_000, &sender);
    let (map, mut store) = map_with(&[input]);
    let (key_registry, mut key_store) = empty_key_registry();
    let stakes = PosState::empty();
    let mut stake_store = PosMemoryNodeStore::default();
    let transaction = signed_payment(
        rules(1),
        &[(&sender, input)],
        output(90_000, &recipient),
        3,
        3,
        31,
    );
    let anchor = anchor_for(&map, &key_registry, 47);
    let registration = register_payment(
        transaction,
        rules(1),
        anchor,
        &map,
        &store,
        &key_registry,
        &key_store,
    )
    .unwrap();
    let mut batch = payment_batch(
        rules(1),
        3,
        map.clone(),
        key_registry.clone(),
        &store,
        &key_store,
        &stake_store,
    );
    batch
        .execute_payment(&registration, anchor.resolved())
        .unwrap();
    let update = batch.finish().unwrap();
    let before = (store.clone(), key_store.clone(), stake_store.clone());

    assert!(matches!(
        update.prepare(&UtxoMap::empty(), &key_registry, &stakes, &store),
        Err(CutStateError::UtxoBaseRoot)
    ));

    assert!(matches!(
        update.apply_to_memory_stores(
            &UtxoMap::empty(),
            &key_registry,
            &stakes,
            &mut store,
            &mut key_store,
            &mut stake_store,
        ),
        Err(CutStateError::UtxoBaseRoot)
    ));
    assert_eq!(
        (store.clone(), key_store.clone(), stake_store.clone()),
        before
    );
    assert_eq!(map.get(&store, input.outpoint()), Ok(Some(input)));
}

#[test]
fn registration_and_execution_are_bound_to_one_resolved_anchor() {
    let sender = MlDsa65KeygenSeed::from_bytes([32; 32]);
    let recipient = MlDsa65KeygenSeed::from_bytes([33; 32]);
    let input = record(34, 100_000, &sender);
    let (map, store) = map_with(&[input]);
    let (key_registry, key_store) = empty_key_registry();
    let stake_store = PosMemoryNodeStore::default();
    let first_anchor = anchor_for(&map, &key_registry, 48);
    let other_anchor = anchor_for(&map, &key_registry, 49);
    let transaction = signed_payment(
        rules(1),
        &[(&sender, input)],
        output(90_000, &recipient),
        3,
        3,
        34,
    );
    let wrong_root = PaymentAnchor::new(
        first_anchor.resolved(),
        Hash384([99; 48]),
        KeyRegistry::empty().root(),
    )
    .unwrap();

    assert_eq!(
        register_payment(
            transaction.clone(),
            rules(1),
            wrong_root,
            &map,
            &store,
            &key_registry,
            &key_store,
        ),
        Err(PaymentError::AnchorRootMismatch)
    );

    let registration = register_payment(
        transaction,
        rules(1),
        first_anchor,
        &map,
        &store,
        &key_registry,
        &key_store,
    )
    .unwrap();
    let mut batch = payment_batch(
        rules(1),
        3,
        map,
        key_registry,
        &store,
        &key_store,
        &stake_store,
    );
    let roots_before = (
        batch.utxo_root(),
        batch.key_registry_root(),
        batch.validator_registry_root(),
        batch.stake_state_root(),
    );
    assert!(matches!(
        batch.execute_payment(&registration, other_anchor.resolved()),
        Err(CutStateError::Payment(PaymentError::AnchorMismatch))
    ));
    assert_eq!(
        (
            batch.utxo_root(),
            batch.key_registry_root(),
            batch.validator_registry_root(),
            batch.stake_state_root(),
        ),
        roots_before
    );
    assert_eq!(
        batch
            .execute_payment(&registration, first_anchor.resolved())
            .unwrap()
            .code(),
        0
    );
}
