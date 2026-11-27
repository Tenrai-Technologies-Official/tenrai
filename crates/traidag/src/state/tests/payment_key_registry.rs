use super::payment_test_support::*;
use super::*;
use crate::pos::PosMemoryNodeStore;
use crate::{
    AuthorizationError, KeyRegistryError, KeyRegistryRecord, OutPoint, PosState, SPEND_CONTEXT,
    TransactionBody, TransactionType, TxOutput, UtxoRecord, UtxoSource, WireTransaction, Witness,
};
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::{Hash384, SpendLock, ThresholdDescriptor};
use tenrai_wire::IndexedSignature;

fn threshold_record(marker: u8, amount: u128, descriptor: &ThresholdDescriptor) -> UtxoRecord {
    UtxoRecord::new(
        OutPoint {
            transaction_id: Hash384([marker; 48]),
            output_index: 0,
        },
        amount,
        SpendLock::for_threshold_mldsa65(descriptor),
        0,
        UtxoSource::Genesis,
    )
    .unwrap()
}

struct ThresholdGroup<'a> {
    descriptor: &'a ThresholdDescriptor,
    members: &'a [MlDsa65KeygenSeed],
}

fn signed_threshold_payment(
    rules: PaymentRules,
    group: ThresholdGroup<'_>,
    input: UtxoRecord,
    output: TxOutput,
    valid_height: u64,
    randomness: u8,
    referenced: bool,
) -> WireTransaction {
    let ThresholdGroup {
        descriptor,
        members,
    } = group;
    let body = TransactionBody::new(
        rules.protocol_version(),
        rules.chain_id(),
        rules.ledger().hash(),
        TransactionType::Payment,
        valid_height,
        valid_height,
        vec![input.outpoint()],
        vec![output],
        None,
        limits(),
    )
    .unwrap();
    let message = body.spend_message(0, input.amount(), input.lock()).unwrap();
    let signatures = descriptor
        .members()
        .iter()
        .take(usize::from(descriptor.policy().threshold()))
        .enumerate()
        .map(|(member_index, public_key)| {
            let signer = members
                .iter()
                .find(|candidate| candidate.public_key().as_bytes() == public_key)
                .unwrap();
            let signature = signer
                .sign(
                    message.as_bytes(),
                    SPEND_CONTEXT,
                    [randomness.wrapping_add(member_index as u8);
                        ML_DSA65_SIGNING_RANDOMNESS_BYTES],
                )
                .unwrap();
            IndexedSignature::new(member_index as u8, signature.to_bytes())
        })
        .collect();
    let witness = if referenced {
        Witness::threshold_referenced(
            descriptor.policy(),
            descriptor
                .members()
                .iter()
                .map(SpendLock::for_mldsa65)
                .collect(),
            signatures,
        )
    } else {
        Witness::threshold_inline(descriptor.clone(), signatures)
    };
    WireTransaction::new(body, vec![witness], limits()).unwrap()
}

#[test]
fn referenced_payment_uses_the_anchored_registered_key() {
    let sender = MlDsa65KeygenSeed::from_bytes([41; 32]);
    let first_recipient = MlDsa65KeygenSeed::from_bytes([42; 32]);
    let second_recipient = MlDsa65KeygenSeed::from_bytes([43; 32]);
    let first_input = record(44, 100_000, &sender);
    let second_input = record(45, 100_000, &sender);
    let (map, mut utxo_store) = map_with(&[first_input, second_input]);
    let (key_registry, mut key_store) = empty_key_registry();
    let stakes = PosState::empty();
    let mut stake_store = PosMemoryNodeStore::default();

    let first = signed_payment(
        rules(1),
        &[(&sender, first_input)],
        output(90_000, &first_recipient),
        7,
        7,
        44,
    );
    let first_anchor = anchor_for(&map, &key_registry, 46);
    let registration = register_payment(
        first,
        rules(1),
        first_anchor,
        &map,
        &utxo_store,
        &key_registry,
        &key_store,
    )
    .unwrap();
    let mut batch = payment_batch(
        rules(1),
        7,
        map.clone(),
        key_registry.clone(),
        &utxo_store,
        &key_store,
        &stake_store,
    );
    batch
        .execute_payment(&registration, first_anchor.resolved())
        .unwrap();
    let update = batch.finish().unwrap();
    let (map, key_registry, _) = update
        .apply_to_memory_stores(
            &map,
            &key_registry,
            &stakes,
            &mut utxo_store,
            &mut key_store,
            &mut stake_store,
        )
        .unwrap();

    let referenced = referenced_payment(
        rules(1),
        &[(&sender, second_input)],
        output(90_000, &second_recipient),
        8,
        8,
        47,
    );
    let second_anchor = anchor_for(&map, &key_registry, 48);
    let registration = register_payment(
        referenced,
        rules(1),
        second_anchor,
        &map,
        &utxo_store,
        &key_registry,
        &key_store,
    )
    .unwrap();
    let mut batch = payment_batch(
        rules(1),
        8,
        map,
        key_registry.clone(),
        &utxo_store,
        &key_store,
        &stake_store,
    );
    assert_eq!(
        batch
            .execute_payment(&registration, second_anchor.resolved())
            .unwrap()
            .code(),
        0
    );
    let update = batch.finish().unwrap();
    assert_eq!(update.key_registry_root(), key_registry.root());
    assert!(update.key_registry_updates().is_empty());
}

#[test]
fn threshold_members_are_registered_only_after_an_effective_inline_spend() {
    let members = [
        MlDsa65KeygenSeed::from_bytes([81; 32]),
        MlDsa65KeygenSeed::from_bytes([82; 32]),
        MlDsa65KeygenSeed::from_bytes([83; 32]),
    ];
    let descriptor = ThresholdDescriptor::new(
        2,
        members
            .iter()
            .map(|member| member.public_key().to_bytes())
            .collect(),
    )
    .unwrap();
    let first_recipient = MlDsa65KeygenSeed::from_bytes([84; 32]);
    let second_recipient = MlDsa65KeygenSeed::from_bytes([85; 32]);
    let first_input = threshold_record(86, 100_000, &descriptor);
    let second_input = threshold_record(87, 100_000, &descriptor);
    let (map, mut utxo_store) = map_with(&[first_input, second_input]);
    let (key_registry, mut key_store) = empty_key_registry();
    let stakes = PosState::empty();
    let mut stake_store = PosMemoryNodeStore::default();

    let first = signed_threshold_payment(
        rules(1),
        ThresholdGroup {
            descriptor: &descriptor,
            members: &members,
        },
        first_input,
        output(70_000, &first_recipient),
        7,
        86,
        false,
    );
    let first_anchor = anchor_for(&map, &key_registry, 88);
    let first_registration = register_payment(
        first,
        rules(1),
        first_anchor,
        &map,
        &utxo_store,
        &key_registry,
        &key_store,
    )
    .unwrap();
    assert_eq!(first_registration.key_records().len(), 3);

    let mut batch = payment_batch(
        rules(1),
        7,
        map.clone(),
        key_registry.clone(),
        &utxo_store,
        &key_store,
        &stake_store,
    );
    assert_eq!(
        batch
            .execute_payment(&first_registration, first_anchor.resolved())
            .unwrap()
            .code(),
        0
    );
    let update = batch.finish().unwrap();
    let (map, key_registry, _) = update
        .apply_to_memory_stores(
            &map,
            &key_registry,
            &stakes,
            &mut utxo_store,
            &mut key_store,
            &mut stake_store,
        )
        .unwrap();
    for member in descriptor.members() {
        assert_eq!(
            key_registry.get(&key_store, SpendLock::for_mldsa65(member)),
            Ok(Some(KeyRegistryRecord::new(*member)))
        );
    }

    let second = signed_threshold_payment(
        rules(1),
        ThresholdGroup {
            descriptor: &descriptor,
            members: &members,
        },
        second_input,
        output(70_000, &second_recipient),
        8,
        87,
        true,
    );
    let second_anchor = anchor_for(&map, &key_registry, 89);
    let second_registration = register_payment(
        second,
        rules(1),
        second_anchor,
        &map,
        &utxo_store,
        &key_registry,
        &key_store,
    )
    .unwrap();
    assert!(second_registration.key_records().is_empty());

    let mut batch = payment_batch(
        rules(1),
        8,
        map,
        key_registry.clone(),
        &utxo_store,
        &key_store,
        &stake_store,
    );
    assert_eq!(
        batch
            .execute_payment(&second_registration, second_anchor.resolved())
            .unwrap()
            .code(),
        0
    );
    let update = batch.finish().unwrap();
    assert_eq!(update.key_registry_root(), key_registry.root());
    assert!(update.key_registry_updates().is_empty());
}

#[test]
fn referenced_payment_without_an_anchored_key_is_rejected() {
    let sender = MlDsa65KeygenSeed::from_bytes([49; 32]);
    let recipient = MlDsa65KeygenSeed::from_bytes([50; 32]);
    let input = record(51, 100_000, &sender);
    let (map, utxo_store) = map_with(&[input]);
    let (key_registry, key_store) = empty_key_registry();
    let transaction = referenced_payment(
        rules(1),
        &[(&sender, input)],
        output(90_000, &recipient),
        3,
        3,
        51,
    );
    let anchor = anchor_for(&map, &key_registry, 52);

    assert_eq!(
        register_payment(
            transaction,
            rules(1),
            anchor,
            &map,
            &utxo_store,
            &key_registry,
            &key_store,
        ),
        Err(PaymentError::Authorization(
            AuthorizationError::ReferencedKeyUnavailable
        ))
    );
}

#[test]
fn inline_key_conflicting_with_the_anchored_record_is_rejected() {
    let owner = MlDsa65KeygenSeed::from_bytes([53; 32]);
    let attacker = MlDsa65KeygenSeed::from_bytes([54; 32]);
    let recipient = MlDsa65KeygenSeed::from_bytes([55; 32]);
    let input = record(56, 100_000, &owner);
    let (map, utxo_store) = map_with(&[input]);
    let (key_registry, mut key_store) = empty_key_registry();
    let owner_record = KeyRegistryRecord::new(*owner.public_key().as_bytes());
    let update = key_registry.insert(&key_store, owner_record).unwrap();
    let key_registry = key_registry
        .apply_to_memory_store(&mut key_store, &update)
        .unwrap();
    let transaction = signed_payment(
        rules(1),
        &[(&attacker, input)],
        output(90_000, &recipient),
        4,
        4,
        56,
    );
    let anchor = anchor_for(&map, &key_registry, 57);

    assert_eq!(
        register_payment(
            transaction,
            rules(1),
            anchor,
            &map,
            &utxo_store,
            &key_registry,
            &key_store,
        ),
        Err(PaymentError::KeyRegistry(KeyRegistryError::KeyConflict))
    );
}

#[test]
fn payment_anchor_rejects_a_different_key_registry_root() {
    let sender = MlDsa65KeygenSeed::from_bytes([58; 32]);
    let recipient = MlDsa65KeygenSeed::from_bytes([59; 32]);
    let input = record(60, 100_000, &sender);
    let (map, utxo_store) = map_with(&[input]);
    let (anchor_registry, _) = empty_key_registry();
    let (key_registry, mut key_store) = empty_key_registry();
    let update = key_registry
        .insert(
            &key_store,
            KeyRegistryRecord::new(*sender.public_key().as_bytes()),
        )
        .unwrap();
    let key_registry = key_registry
        .apply_to_memory_store(&mut key_store, &update)
        .unwrap();
    let transaction = signed_payment(
        rules(1),
        &[(&sender, input)],
        output(90_000, &recipient),
        5,
        5,
        60,
    );
    let anchor = anchor_for(&map, &anchor_registry, 61);

    assert_eq!(
        register_payment(
            transaction,
            rules(1),
            anchor,
            &map,
            &utxo_store,
            &key_registry,
            &key_store,
        ),
        Err(PaymentError::KeyRegistryAnchorRootMismatch)
    );
}

#[test]
fn ineffective_payment_does_not_publish_its_inline_key() {
    let sender = MlDsa65KeygenSeed::from_bytes([62; 32]);
    let recipient = MlDsa65KeygenSeed::from_bytes([63; 32]);
    let input = record(64, 100_000, &sender);
    let (map, utxo_store) = map_with(&[input]);
    let (key_registry, key_store) = empty_key_registry();
    let stake_store = PosMemoryNodeStore::default();
    let transaction = signed_payment(
        rules(1),
        &[(&sender, input)],
        output(90_000, &recipient),
        3,
        3,
        64,
    );
    let anchor = anchor_for(&map, &key_registry, 65);
    let registration = register_payment(
        transaction,
        rules(1),
        anchor,
        &map,
        &utxo_store,
        &key_registry,
        &key_store,
    )
    .unwrap();
    let mut batch = payment_batch(
        rules(1),
        4,
        map,
        key_registry.clone(),
        &utxo_store,
        &key_store,
        &stake_store,
    );

    assert_eq!(
        batch
            .execute_payment(&registration, anchor.resolved())
            .unwrap()
            .code(),
        PaymentNoEffect::OutsideValidityInterval.code()
    );
    let update = batch.finish().unwrap();
    assert_eq!(update.key_registry_root(), key_registry.root());
    assert!(update.key_registry_updates().is_empty());
}

#[test]
fn cut_state_update_rechecks_the_key_registry_root() {
    let sender = MlDsa65KeygenSeed::from_bytes([66; 32]);
    let recipient = MlDsa65KeygenSeed::from_bytes([67; 32]);
    let input = record(68, 100_000, &sender);
    let (map, utxo_store) = map_with(&[input]);
    let (key_registry, key_store) = empty_key_registry();
    let stakes = PosState::empty();
    let stake_store = PosMemoryNodeStore::default();
    let transaction = signed_payment(
        rules(1),
        &[(&sender, input)],
        output(90_000, &recipient),
        5,
        5,
        68,
    );
    let anchor = anchor_for(&map, &key_registry, 69);
    let registration = register_payment(
        transaction,
        rules(1),
        anchor,
        &map,
        &utxo_store,
        &key_registry,
        &key_store,
    )
    .unwrap();
    let mut batch = payment_batch(
        rules(1),
        5,
        map.clone(),
        key_registry.clone(),
        &utxo_store,
        &key_store,
        &stake_store,
    );
    batch
        .execute_payment(&registration, anchor.resolved())
        .unwrap();
    let update = batch.finish().unwrap();

    let wrong_record = KeyRegistryRecord::new([70; tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES]);
    let wrong_update = key_registry.insert(&key_store, wrong_record).unwrap();
    let mut wrong_store = key_store.clone();
    let wrong_registry = key_registry
        .apply_to_memory_store(&mut wrong_store, &wrong_update)
        .unwrap();
    assert!(matches!(
        update.prepare(&map, &wrong_registry, &stakes, &utxo_store),
        Err(CutStateError::KeyRegistryBaseRoot)
    ));
}
