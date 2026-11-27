use super::payment_test_support::*;
use super::*;
use crate::pos::PosMemoryNodeStore;
use crate::{
    KeyRegistryRecord, OutPoint, PosState, SPEND_CONTEXT, TransactionBody, TransactionType,
    TxOutput, UtxoRecord, UtxoSource, WireTransaction, Witness,
};
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::{Hash384, NativeBranch, NativeLock, SpendLock, native_hash};

fn native_rules() -> PaymentRules {
    PaymentRules::new(CHAIN_ID, 2, ledger(1)).unwrap()
}

fn owner(seed: &MlDsa65KeygenSeed) -> SpendLock {
    SpendLock::for_mldsa65(seed.public_key().as_bytes())
}

fn native_record(descriptor: NativeLock) -> UtxoRecord {
    UtxoRecord::new(
        OutPoint {
            transaction_id: Hash384([61; 48]),
            output_index: 0,
        },
        100_000,
        descriptor.lock(),
        0,
        UtxoSource::Regular,
    )
    .unwrap()
}

#[allow(clippy::too_many_arguments)]
fn signed_native_payment(
    input: UtxoRecord,
    descriptor: NativeLock,
    branch: NativeBranch,
    preimage: Vec<u8>,
    signer: &MlDsa65KeygenSeed,
    amount: u128,
    from: u64,
    until: u64,
) -> WireTransaction {
    let rules = native_rules();
    let body = TransactionBody::new(
        2,
        CHAIN_ID,
        rules.ledger().hash(),
        TransactionType::Payment,
        from,
        until,
        vec![input.outpoint()],
        vec![TxOutput {
            amount,
            lock: owner(signer),
        }],
        None,
        limits(),
    )
    .unwrap();
    let message = body.spend_message(0, input.amount(), input.lock()).unwrap();
    let signature = signer
        .sign(
            message.as_bytes(),
            SPEND_CONTEXT,
            [3; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
    WireTransaction::new(
        body,
        vec![
            Witness::native(
                descriptor,
                branch,
                preimage,
                signer.public_key().to_bytes(),
                signature.to_bytes(),
            )
            .unwrap(),
        ],
        limits(),
    )
    .unwrap()
}

#[test]
fn native_conflicting_spends_and_replay_conserve_value() {
    let signer = MlDsa65KeygenSeed::from_bytes([62; 32]);
    let descriptor = NativeLock::Timelock {
        owner: owner(&signer),
        not_before_height: 100,
    };
    let input = native_record(descriptor);
    let (map, mut store) = map_with(&[input]);
    let (keys, mut key_store) = empty_key_registry();
    let mut stake_store = PosMemoryNodeStore::default();
    let anchor = anchor_for(&map, &keys, 63);
    let registrations = [90_000, 89_000].map(|amount| {
        register_payment(
            signed_native_payment(
                input,
                descriptor,
                NativeBranch::Claim,
                vec![],
                &signer,
                amount,
                100,
                100,
            ),
            native_rules(),
            anchor,
            &map,
            &store,
            &keys,
            &key_store,
        )
        .unwrap()
    });
    let mut batch = payment_batch(
        native_rules(),
        100,
        map.clone(),
        keys.clone(),
        &store,
        &key_store,
        &stake_store,
    );
    assert_eq!(
        batch
            .execute_payment(&registrations[0], anchor.resolved())
            .unwrap()
            .code(),
        0
    );
    assert_eq!(
        batch
            .execute_payment(&registrations[1], anchor.resolved())
            .unwrap()
            .outcome(),
        PaymentOutcome::NoEffect(PaymentNoEffect::InputUnavailable)
    );
    assert_eq!(
        batch
            .execute_payment(&registrations[0], anchor.resolved())
            .unwrap()
            .outcome(),
        PaymentOutcome::NoEffect(PaymentNoEffect::DuplicateCanonical)
    );
    let update = batch.finish().unwrap();
    assert_eq!(update.totals().total_atoms(), 10_000);
    let (next, next_keys, _) = update
        .apply_to_memory_stores(
            &map,
            &keys,
            &PosState::empty(),
            &mut store,
            &mut key_store,
            &mut stake_store,
        )
        .unwrap();
    assert_eq!(next.get(&store, input.outpoint()), Ok(None));
    assert_eq!(
        next.total(&store),
        Ok(input.amount() - update.totals().total_atoms())
    );
    assert_eq!(
        next_keys.get(&key_store, owner(&signer)),
        Ok(Some(KeyRegistryRecord::new(signer.public_key().to_bytes())))
    );
    let mut later = payment_batch(
        native_rules(),
        101,
        next.clone(),
        next_keys,
        &store,
        &key_store,
        &stake_store,
    );
    assert_eq!(
        later
            .execute_payment(&registrations[0], anchor.resolved())
            .unwrap()
            .outcome(),
        PaymentOutcome::NoEffect(PaymentNoEffect::InputUnavailable)
    );
    let no_effect = later.finish().unwrap();
    assert_eq!(no_effect.utxo_root(), next.root());
    assert_eq!(no_effect.totals().total_atoms(), 0);
}

#[test]
fn native_claim_delayed_past_timeout_preserves_the_refund_and_charges_only_one_fee() {
    let claim = MlDsa65KeygenSeed::from_bytes([64; 32]);
    let refund = MlDsa65KeygenSeed::from_bytes([65; 32]);
    let secret = vec![66; tenrai_primitives::HTLC_PREIMAGE_BYTES];
    let descriptor = NativeLock::Htlc {
        claim: owner(&claim),
        refund: owner(&refund),
        hash: native_hash(&secret),
        refund_height: 100,
    };
    let input = native_record(descriptor);
    let (map, mut store) = map_with(&[input]);
    let (keys, mut key_store) = empty_key_registry();
    let mut stake_store = PosMemoryNodeStore::default();
    let anchor = anchor_for(&map, &keys, 66);
    let claim_tx = signed_native_payment(
        input,
        descriptor,
        NativeBranch::Claim,
        secret,
        &claim,
        90_000,
        99,
        99,
    );
    let refund_tx = signed_native_payment(
        input,
        descriptor,
        NativeBranch::Refund,
        vec![],
        &refund,
        85_000,
        100,
        101,
    );
    let claim_registration = register_payment(
        claim_tx,
        native_rules(),
        anchor,
        &map,
        &store,
        &keys,
        &key_store,
    )
    .unwrap();
    let refund_registration = register_payment(
        refund_tx,
        native_rules(),
        anchor,
        &map,
        &store,
        &keys,
        &key_store,
    )
    .unwrap();
    let mut batch = payment_batch(
        native_rules(),
        100,
        map.clone(),
        keys.clone(),
        &store,
        &key_store,
        &stake_store,
    );
    assert_eq!(
        batch
            .execute_payment(&claim_registration, anchor.resolved())
            .unwrap()
            .outcome(),
        PaymentOutcome::NoEffect(PaymentNoEffect::OutsideValidityInterval)
    );
    assert_eq!(
        batch
            .execute_payment(&refund_registration, anchor.resolved())
            .unwrap()
            .code(),
        0
    );
    let update = batch.finish().unwrap();
    assert_eq!(update.totals().total_atoms(), 15_000);
    let (next, next_keys, _) = update
        .apply_to_memory_stores(
            &map,
            &keys,
            &PosState::empty(),
            &mut store,
            &mut key_store,
            &mut stake_store,
        )
        .unwrap();
    assert_eq!(next.get(&store, input.outpoint()), Ok(None));
    assert_eq!(next.total(&store), Ok(85_000));
    assert_eq!(next_keys.get(&key_store, owner(&claim)), Ok(None));
    assert_eq!(
        next_keys.get(&key_store, owner(&refund)),
        Ok(Some(KeyRegistryRecord::new(refund.public_key().to_bytes())))
    );
}

#[test]
fn native_early_execution_has_no_effect_and_the_input_can_be_spent_at_maturity() {
    let signer = MlDsa65KeygenSeed::from_bytes([67; 32]);
    let descriptor = NativeLock::Timelock {
        owner: owner(&signer),
        not_before_height: 100,
    };
    let input = native_record(descriptor);
    let (map, store) = map_with(&[input]);
    let (keys, key_store) = empty_key_registry();
    let stake_store = PosMemoryNodeStore::default();
    let anchor = anchor_for(&map, &keys, 68);
    let registration = register_payment(
        signed_native_payment(
            input,
            descriptor,
            NativeBranch::Claim,
            vec![],
            &signer,
            90_000,
            100,
            101,
        ),
        native_rules(),
        anchor,
        &map,
        &store,
        &keys,
        &key_store,
    )
    .unwrap();
    let mut early = payment_batch(
        native_rules(),
        99,
        map.clone(),
        keys.clone(),
        &store,
        &key_store,
        &stake_store,
    );
    assert_eq!(
        early
            .execute_payment(&registration, anchor.resolved())
            .unwrap()
            .outcome(),
        PaymentOutcome::NoEffect(PaymentNoEffect::OutsideValidityInterval)
    );
    let update = early.finish().unwrap();
    assert_eq!(update.utxo_root(), map.root());
    assert_eq!(update.key_registry_root(), keys.root());
    assert_eq!(update.totals().total_atoms(), 0);
    let mut mature = payment_batch(
        native_rules(),
        100,
        map.clone(),
        keys.clone(),
        &store,
        &key_store,
        &stake_store,
    );
    assert_eq!(
        mature
            .execute_payment(&registration, anchor.resolved())
            .unwrap()
            .code(),
        0
    );
}
