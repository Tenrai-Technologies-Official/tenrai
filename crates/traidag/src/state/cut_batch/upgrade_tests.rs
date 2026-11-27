use super::tests::{context, register_stake, signed_register, stake_anchor};
use super::*;
use crate::pos::PosMemoryNodeStore;
use crate::state::payment_test_support::*;
use crate::state::{PaymentRegistration, register_payment};
use crate::{
    PaymentError, PaymentOutcome, PaymentRules, PosState, StakeExecutionError, StakeOutcome,
    StakeRegistration, TransactionEra,
};
use tenrai_auth::MlDsa65KeygenSeed;

/// Rules after `rules(1)` that still take what was signed and registered under it.
fn upgraded() -> PaymentRules {
    let earlier: &'static [TransactionEra] = Box::leak(Box::new([TransactionEra::new(
        VERSION,
        rules(1).ledger().hash(),
    )]));
    PaymentRules::new(CHAIN_ID, VERSION + 1, ledger(1))
        .unwrap()
        .after(earlier)
}

#[test]
fn a_cut_runs_payments_registered_under_the_rules_before_its_own() {
    let sender = MlDsa65KeygenSeed::from_bytes([41; 32]);
    let recipient = MlDsa65KeygenSeed::from_bytes([42; 32]);
    let input = record(43, 100_000, &sender);
    let (utxos, utxo_store) = map_with(&[input]);
    let (keys, key_store) = empty_key_registry();
    let stake_store = PosMemoryNodeStore::default();
    let anchor = anchor_for(&utxos, &keys, 44);
    let registered = |rules: PaymentRules| {
        let transaction = signed_payment(
            rules,
            &[(&sender, input)],
            output(80_000, &recipient),
            1,
            9,
            45,
        );
        register_payment(
            transaction,
            rules,
            anchor,
            &utxos,
            &utxo_store,
            &keys,
            &key_store,
        )
        .unwrap()
    };
    let run = |cut: PaymentRules, registration: PaymentRegistration| {
        payment_batch(
            cut,
            7,
            utxos.clone(),
            keys.clone(),
            &utxo_store,
            &key_store,
            &stake_store,
        )
        .execute_payment(&registration, anchor.resolved())
    };

    let receipt = run(upgraded(), registered(rules(1))).unwrap();
    assert!(matches!(receipt.outcome(), PaymentOutcome::Applied(_)));
    assert!(
        matches!(
            run(rules(1), registered(upgraded())),
            Err(CutStateError::Payment(PaymentError::ContextMismatch))
        ),
        "a cut does not run rules that start after it"
    );
    let other_ledger = PaymentRules::new(CHAIN_ID, VERSION, ledger(2)).unwrap();
    assert!(
        matches!(
            run(upgraded(), registered(other_ledger)),
            Err(CutStateError::Payment(PaymentError::ContextMismatch))
        ),
        "nor rules its chain never had"
    );
}

#[test]
fn a_cut_runs_stake_operations_registered_under_the_rules_before_its_own() {
    let funding = MlDsa65KeygenSeed::from_bytes([51; 32]);
    let reward = MlDsa65KeygenSeed::from_bytes([52; 32]);
    let consensus = MlDsa65KeygenSeed::from_bytes([53; 32]);
    let input = record(54, 100_000, &funding);
    let (utxos, utxo_store) = map_with(&[input]);
    let (keys, key_store) = empty_key_registry();
    let stakes = PosState::empty();
    let stake_store = PosMemoryNodeStore::default();
    let anchor = stake_anchor(&utxos, &keys, &stakes, 55);
    let registered = |rules: PaymentRules| {
        register_stake(
            signed_register(
                rules, &funding, input, &funding, &reward, &consensus, true, 56,
            ),
            rules,
            anchor,
            &utxos,
            &keys,
            &stakes,
            &utxo_store,
            &key_store,
            &stake_store,
        )
    };
    let run = |cut: PaymentRules, registration: StakeRegistration| {
        CutStateBatch::new(
            context(cut, 7, 4),
            utxos.clone(),
            keys.clone(),
            stakes.clone(),
            &utxo_store,
            &key_store,
            stake_store.validator_reader(),
            stake_store.position_reader(),
            stake_store.pending_exit_reader(),
        )
        .execute_stake(&registration, anchor.payment().resolved())
    };

    let receipt = run(upgraded(), registered(rules(1))).unwrap();
    assert!(matches!(receipt.outcome(), StakeOutcome::Applied(_)));
    assert!(matches!(
        run(rules(1), registered(upgraded())),
        Err(CutStateError::Stake(StakeExecutionError::ContextMismatch))
    ));
}
