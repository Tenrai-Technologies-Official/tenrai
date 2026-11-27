use super::payment_test_support::*;
use super::*;
use crate::pos::PosMemoryNodeStore;
use crate::{
    AuthorizationError, KeyRegistry, KeyRegistryRecord, OutPoint, PosState, UtxoSource,
    WireTransaction,
};
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_primitives::Hash384;

#[test]
fn payment_is_staged_then_published_to_the_memory_store() {
    let sender = MlDsa65KeygenSeed::from_bytes([1; 32]);
    let recipient = MlDsa65KeygenSeed::from_bytes([2; 32]);
    let input = record(3, 100_000, &sender);
    let (map, mut store) = map_with(&[input]);
    let (key_registry, mut key_store) = empty_key_registry();
    let stakes = PosState::empty();
    let mut stake_store = PosMemoryNodeStore::default();
    let transaction = signed_payment(
        rules(1),
        &[(&sender, input)],
        output(90_000, &recipient),
        7,
        7,
        3,
    );
    let anchor = anchor_for(&map, &key_registry, 40);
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
        7,
        map.clone(),
        key_registry.clone(),
        &store,
        &key_store,
        &stake_store,
    );

    let receipt = batch
        .execute_payment(&registration, anchor.resolved())
        .unwrap();
    assert_eq!(receipt.code(), 0);
    assert!(matches!(receipt.outcome(), PaymentOutcome::Applied(_)));
    let update = batch.finish().unwrap();
    assert_eq!(update.receipts(), &[CutStateReceipt::Payment(receipt)]);
    assert_eq!(update.totals().total_atoms(), 10_000);

    let before_prepare = (store.clone(), key_store.clone());
    let prepared = update
        .prepare(&map, &key_registry, &stakes, &store)
        .unwrap();
    assert_eq!(prepared.utxos().root(), update.utxo_root());
    assert_eq!(prepared.key_registry().root(), update.key_registry_root());
    let commitment = prepared.commitment(&store).unwrap();
    assert_eq!(commitment.root(), update.utxo_root());
    assert_eq!(commitment.subtotal(), 90_000);
    assert!(prepared.state_nodes().next().is_some());
    assert_eq!((store.clone(), key_store.clone()), before_prepare);

    let (next, next_key_registry, _) = update
        .apply_to_memory_stores(
            &map,
            &key_registry,
            &stakes,
            &mut store,
            &mut key_store,
            &mut stake_store,
        )
        .unwrap();
    assert_eq!(next.get(&store, input.outpoint()), Ok(None));
    let created = next
        .get(
            &store,
            OutPoint {
                transaction_id: receipt.transaction_id(),
                output_index: 0,
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(created.amount(), 90_000);
    assert_eq!(created.created_finalized_height(), 7);
    assert_eq!(created.source(), UtxoSource::Regular);
    assert_eq!(next.total(&store), Ok(90_000));
    assert_eq!(
        next_key_registry.get(&key_store, input.lock()),
        Ok(Some(KeyRegistryRecord::new(
            *sender.public_key().as_bytes()
        )))
    );
}

#[test]
fn batch_payment_publishes_all_outputs_together() {
    let sender = MlDsa65KeygenSeed::from_bytes([101; 32]);
    let first_recipient = MlDsa65KeygenSeed::from_bytes([102; 32]);
    let second_recipient = MlDsa65KeygenSeed::from_bytes([103; 32]);
    let input = record(104, 100_000, &sender);
    let (map, mut store) = map_with(&[input]);
    let (key_registry, mut key_store) = empty_key_registry();
    let stakes = PosState::empty();
    let mut stake_store = PosMemoryNodeStore::default();
    let transaction = signed_payment_outputs(
        rules(1),
        &[(&sender, input)],
        vec![
            output(30_000, &first_recipient),
            output(60_000, &second_recipient),
        ],
        7,
        7,
        104,
    );
    let anchor = anchor_for(&map, &key_registry, 105);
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
        7,
        map.clone(),
        key_registry.clone(),
        &store,
        &key_store,
        &stake_store,
    );

    let receipt = batch
        .execute_payment(&registration, anchor.resolved())
        .unwrap();
    assert!(matches!(receipt.outcome(), PaymentOutcome::Applied(_)));
    let update = batch.finish().unwrap();
    assert_eq!(update.utxo_updates().len(), 1);

    let (next, _, _) = update
        .apply_to_memory_stores(
            &map,
            &key_registry,
            &stakes,
            &mut store,
            &mut key_store,
            &mut stake_store,
        )
        .unwrap();
    assert_eq!(next.get(&store, input.outpoint()), Ok(None));
    for (output_index, expected) in [(0, 30_000), (1, 60_000)] {
        let created = next
            .get(
                &store,
                OutPoint {
                    transaction_id: receipt.transaction_id(),
                    output_index,
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(created.amount(), expected);
        assert_eq!(created.source(), UtxoSource::Regular);
    }
    assert_eq!(next.total(&store), Ok(90_000));
}

#[test]
fn duplicate_canonical_payment_has_code_one_and_no_second_write() {
    let sender = MlDsa65KeygenSeed::from_bytes([4; 32]);
    let recipient = MlDsa65KeygenSeed::from_bytes([5; 32]);
    let input = record(6, 100_000, &sender);
    let (map, store) = map_with(&[input]);
    let (key_registry, key_store) = empty_key_registry();
    let stake_store = PosMemoryNodeStore::default();
    let transaction = signed_payment(
        rules(1),
        &[(&sender, input)],
        output(90_000, &recipient),
        4,
        4,
        6,
    );
    let anchor = anchor_for(&map, &key_registry, 41);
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
        4,
        map,
        key_registry,
        &store,
        &key_store,
        &stake_store,
    );

    assert_eq!(
        batch
            .execute_payment(&registration, anchor.resolved())
            .unwrap()
            .code(),
        0
    );
    let root_after_first = batch.utxo_root();
    let duplicate = batch
        .execute_payment(&registration, anchor.resolved())
        .unwrap();
    assert_eq!(duplicate.code(), 1);
    assert_eq!(
        duplicate.outcome(),
        PaymentOutcome::NoEffect(PaymentNoEffect::DuplicateCanonical)
    );
    assert_eq!(batch.utxo_root(), root_after_first);
    let update = batch.finish().unwrap();
    assert_eq!(update.utxo_updates().len(), 1);
    assert_eq!(update.key_registry_updates().len(), 1);
}

#[test]
fn conflicting_spend_has_code_two_and_keeps_the_first_write_only() {
    let sender = MlDsa65KeygenSeed::from_bytes([7; 32]);
    let first_recipient = MlDsa65KeygenSeed::from_bytes([8; 32]);
    let second_recipient = MlDsa65KeygenSeed::from_bytes([9; 32]);
    let input = record(10, 100_000, &sender);
    let (map, store) = map_with(&[input]);
    let (key_registry, key_store) = empty_key_registry();
    let stake_store = PosMemoryNodeStore::default();
    let first = signed_payment(
        rules(1),
        &[(&sender, input)],
        output(90_000, &first_recipient),
        5,
        5,
        10,
    );
    let second = signed_payment(
        rules(1),
        &[(&sender, input)],
        output(89_000, &second_recipient),
        5,
        5,
        11,
    );
    let anchor = anchor_for(&map, &key_registry, 42);
    let first = register_payment(
        first,
        rules(1),
        anchor,
        &map,
        &store,
        &key_registry,
        &key_store,
    )
    .unwrap();
    let second = register_payment(
        second,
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
        5,
        map,
        key_registry,
        &store,
        &key_store,
        &stake_store,
    );

    assert_eq!(
        batch
            .execute_payment(&first, anchor.resolved())
            .unwrap()
            .code(),
        0
    );
    let root_after_first = batch.utxo_root();
    let receipt = batch.execute_payment(&second, anchor.resolved()).unwrap();
    assert_eq!(receipt.code(), 2);
    assert_eq!(
        receipt.outcome(),
        PaymentOutcome::NoEffect(PaymentNoEffect::InputUnavailable)
    );
    assert_eq!(batch.utxo_root(), root_after_first);
    let update = batch.finish().unwrap();
    assert_eq!(update.utxo_updates().len(), 1);
    assert_eq!(
        update
            .receipts()
            .iter()
            .map(|receipt| receipt.code())
            .collect::<Vec<_>>(),
        vec![0, 2]
    );
}

#[test]
fn expired_payment_has_code_three_without_a_write() {
    let sender = MlDsa65KeygenSeed::from_bytes([12; 32]);
    let recipient = MlDsa65KeygenSeed::from_bytes([13; 32]);
    let input = record(14, 100_000, &sender);
    let (map, store) = map_with(&[input]);
    let (key_registry, key_store) = empty_key_registry();
    let stake_store = PosMemoryNodeStore::default();
    let transaction = signed_payment(
        rules(1),
        &[(&sender, input)],
        output(90_000, &recipient),
        4,
        4,
        14,
    );
    let anchor = anchor_for(&map, &key_registry, 43);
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
    let base_root = map.root();
    let key_root = key_registry.root();
    let mut batch = payment_batch(
        rules(1),
        5,
        map,
        key_registry,
        &store,
        &key_store,
        &stake_store,
    );

    assert!(matches!(
        batch.execute(CutStateOperation::DuplicatePayment {
            transaction_id: registration.transaction().transaction_id(),
        }),
        Err(CutStateError::DuplicateWithoutFirst)
    ));

    let receipt = batch
        .execute_payment(&registration, anchor.resolved())
        .unwrap();
    assert_eq!(receipt.code(), 3);
    assert_eq!(
        receipt.outcome(),
        PaymentOutcome::NoEffect(PaymentNoEffect::OutsideValidityInterval)
    );
    assert_eq!(batch.utxo_root(), base_root);
    assert_eq!(batch.key_registry_root(), key_root);
    let duplicate = batch
        .execute(CutStateOperation::DuplicatePayment {
            transaction_id: receipt.transaction_id(),
        })
        .unwrap();
    assert_eq!(duplicate.code(), 1);
    assert!(matches!(
        duplicate,
        CutStateReceipt::Payment(receipt)
            if receipt.outcome() == PaymentOutcome::NoEffect(PaymentNoEffect::DuplicateCanonical)
    ));
    let update = batch.finish().unwrap();
    assert!(update.utxo_updates().is_empty());
    assert!(update.key_registry_updates().is_empty());
}

#[test]
fn invalid_authorization_is_structural_and_never_stages_a_write() {
    let owner = MlDsa65KeygenSeed::from_bytes([15; 32]);
    let attacker = MlDsa65KeygenSeed::from_bytes([16; 32]);
    let recipient = MlDsa65KeygenSeed::from_bytes([17; 32]);
    let input = record(18, 100_000, &owner);
    let (map, store) = map_with(&[input]);
    let (key_registry, key_store) = empty_key_registry();
    let transaction = signed_payment(
        rules(1),
        &[(&attacker, input)],
        output(90_000, &recipient),
        3,
        3,
        18,
    );

    let anchor = anchor_for(&map, &key_registry, 44);
    assert_eq!(
        register_payment(
            transaction,
            rules(1),
            anchor,
            &map,
            &store,
            &key_registry,
            &key_store,
        ),
        Err(PaymentError::Authorization(
            AuthorizationError::LockMismatch
        ))
    );
    assert_eq!(map.get(&store, input.outpoint()), Ok(Some(input)));
}

#[test]
fn fee_floor_and_fee_overflow_fail_before_any_state_change() {
    let first = MlDsa65KeygenSeed::from_bytes([19; 32]);
    let recipient = MlDsa65KeygenSeed::from_bytes([21; 32]);
    let normal = record(22, 100_000, &first);
    let (map, store) = map_with(&[normal]);
    let (key_registry, key_store) = empty_key_registry();
    let low_fee = signed_payment(
        rules(1),
        &[(&first, normal)],
        output(99_999, &recipient),
        2,
        2,
        22,
    );
    let overflowing_fee = signed_payment(
        rules(u128::MAX),
        &[(&first, normal)],
        output(90_000, &recipient),
        2,
        2,
        23,
    );

    let anchor = anchor_for(&map, &key_registry, 45);
    assert_eq!(
        register_payment(
            low_fee,
            rules(1),
            anchor,
            &map,
            &store,
            &key_registry,
            &key_store,
        ),
        Err(PaymentError::FeeTooLow)
    );
    assert_eq!(
        register_payment(
            overflowing_fee,
            rules(u128::MAX),
            anchor,
            &map,
            &store,
            &key_registry,
            &key_store,
        ),
        Err(PaymentError::FeeOverflow)
    );
    assert_eq!(map.get(&store, normal.outpoint()), Ok(Some(normal)));
}

#[test]
fn payment_rejects_another_ledger_profile_before_state_change() {
    let sender = MlDsa65KeygenSeed::from_bytes([24; 32]);
    let recipient = MlDsa65KeygenSeed::from_bytes([25; 32]);
    let input = record(26, 100_000, &sender);
    let (map, store) = map_with(&[input]);
    let (key_registry, key_store) = empty_key_registry();
    let transaction = signed_payment(
        rules(2),
        &[(&sender, input)],
        output(90_000, &recipient),
        2,
        2,
        26,
    );

    let anchor = anchor_for(&map, &key_registry, 46);
    assert_eq!(
        register_payment(
            transaction,
            rules(1),
            anchor,
            &map,
            &store,
            &key_registry,
            &key_store,
        ),
        Err(PaymentError::RulesMismatch)
    );
    assert_eq!(map.get(&store, input.outpoint()), Ok(Some(input)));
}

#[test]
fn payment_rules_bind_chain_and_protocol_version() {
    let sender = MlDsa65KeygenSeed::from_bytes([25; 32]);
    let recipient = MlDsa65KeygenSeed::from_bytes([26; 32]);
    let input = record(27, 100_000, &sender);
    let (map, store) = map_with(&[input]);
    let (key_registry, key_store) = empty_key_registry();
    let wrong_chain = signed_payment(
        PaymentRules::new(Hash384([28; 48]), VERSION, ledger(1)).unwrap(),
        &[(&sender, input)],
        output(90_000, &recipient),
        1,
        1,
        27,
    );
    let wrong_version = signed_payment(
        PaymentRules::new(CHAIN_ID, VERSION + 1, ledger(1)).unwrap(),
        &[(&sender, input)],
        output(90_000, &recipient),
        1,
        1,
        28,
    );

    let anchor = anchor_for(&map, &key_registry, 46);
    assert_eq!(
        register_payment(
            wrong_chain,
            rules(1),
            anchor,
            &map,
            &store,
            &key_registry,
            &key_store,
        ),
        Err(PaymentError::ChainMismatch)
    );
    assert_eq!(
        register_payment(
            wrong_version,
            rules(1),
            anchor,
            &map,
            &store,
            &key_registry,
            &key_store,
        ),
        Err(PaymentError::VersionMismatch)
    );
}

#[test]
fn a_payment_signed_for_earlier_rules_stays_valid_after_an_upgrade() {
    let sender = MlDsa65KeygenSeed::from_bytes([29; 32]);
    let recipient = MlDsa65KeygenSeed::from_bytes([30; 32]);
    let input = record(31, 100_000, &sender);
    let (map, store) = map_with(&[input]);
    let (key_registry, key_store) = empty_key_registry();
    let anchor = anchor_for(&map, &key_registry, 47);
    let signed = |rules: PaymentRules, marker: u8| {
        signed_payment(
            rules,
            &[(&sender, input)],
            output(90_000, &recipient),
            1,
            1,
            marker,
        )
    };
    let register = |transaction, rules| {
        register_payment(
            transaction,
            rules,
            anchor,
            &map,
            &store,
            &key_registry,
            &key_store,
        )
        .map(|_| ())
    };

    let before = rules(1);
    let earlier: &'static [crate::TransactionEra] =
        Box::leak(Box::new([crate::TransactionEra::new(
            VERSION,
            before.ledger().hash(),
        )]));
    let upgraded = PaymentRules::new(CHAIN_ID, VERSION + 1, ledger(1)).unwrap();
    let keeps_earlier = upgraded.after(earlier);

    assert_eq!(register(signed(before, 31), keeps_earlier), Ok(()));
    assert_eq!(register(signed(upgraded, 32), keeps_earlier), Ok(()));
    assert_eq!(
        register(signed(before, 33), upgraded),
        Err(PaymentError::VersionMismatch),
        "rules that retire the earlier version refuse its transactions"
    );
    assert_eq!(
        register(
            signed(PaymentRules::new(CHAIN_ID, VERSION, ledger(2)).unwrap(), 34),
            keeps_earlier
        ),
        Err(PaymentError::RulesMismatch),
        "an earlier transaction names the ledger rules it was signed for"
    );
    assert_eq!(
        register(
            signed(
                PaymentRules::new(CHAIN_ID, VERSION + 2, ledger(1)).unwrap(),
                35
            ),
            keeps_earlier
        ),
        Err(PaymentError::VersionMismatch)
    );
    assert_eq!(
        register(signed(upgraded, 36), before),
        Err(PaymentError::VersionMismatch),
        "a transaction of later rules is not valid before they activate"
    );
}

#[test]
fn equal_value_inputs_of_one_owner_still_need_distinct_index_bound_signatures() {
    let owner = MlDsa65KeygenSeed::from_bytes([51; 32]);
    let recipient = MlDsa65KeygenSeed::from_bytes([52; 32]);
    let first = record(53, 100_000, &owner);
    let second = record(54, 100_000, &owner);
    let (map, store) = map_with(&[first, second]);
    let (keys, key_store) = empty_key_registry();
    let anchor = anchor_for(&map, &keys, 55);
    let valid = signed_payment(
        rules(1),
        &[(&owner, first), (&owner, second)],
        output(150_000, &recipient),
        2,
        3,
        56,
    );
    let register = |transaction| {
        register_payment(
            transaction,
            rules(1),
            anchor,
            &map,
            &store,
            &keys,
            &key_store,
        )
    };
    assert!(register(valid.clone()).is_ok());
    for witnesses in [
        vec![valid.witnesses()[0].clone(), valid.witnesses()[0].clone()],
        vec![valid.witnesses()[1].clone(), valid.witnesses()[0].clone()],
    ] {
        let reused = WireTransaction::new(valid.body().clone(), witnesses, limits()).unwrap();
        assert_eq!(
            register(reused),
            Err(PaymentError::Authorization(AuthorizationError::Signature))
        );
        assert_eq!(map.get(&store, first.outpoint()).unwrap(), Some(first));
        assert_eq!(map.get(&store, second.outpoint()).unwrap(), Some(second));
        assert_eq!(map.total(&store).unwrap(), 200_000);
        assert_eq!(keys.root(), KeyRegistry::empty().root());
    }
}

#[test]
fn overflowing_or_excess_outputs_never_publish_coins_or_inline_keys() {
    let owner = MlDsa65KeygenSeed::from_bytes([61; 32]);
    let recipient = MlDsa65KeygenSeed::from_bytes([62; 32]);
    let input = record(63, 100_000, &owner);
    let (map, store) = map_with(&[input]);
    let (keys, key_store) = empty_key_registry();
    let anchor = anchor_for(&map, &keys, 64);
    for (outputs, expected) in [
        (
            vec![output(u128::MAX, &recipient), output(1, &recipient)],
            PaymentError::OutputValueOverflow,
        ),
        (
            vec![output(100_001, &recipient)],
            PaymentError::InsufficientInputValue,
        ),
    ] {
        let invalid = signed_payment_outputs(rules(1), &[(&owner, input)], outputs, 2, 3, 65);
        assert_eq!(
            register_payment(invalid, rules(1), anchor, &map, &store, &keys, &key_store),
            Err(expected)
        );
        assert_eq!(map.get(&store, input.outpoint()).unwrap(), Some(input));
        assert_eq!(map.total(&store).unwrap(), 100_000);
        assert_eq!(keys.root(), KeyRegistry::empty().root());
    }
}
