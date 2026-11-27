use super::batch_tests::{
    CHAIN_ID, apply_with_snapshot_limits, map_with, output, record, rules, signed_operation,
};
use super::*;
use crate::NativeOperation;
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_primitives::SpendLock;

#[test]
fn detached_unbonding_counts_against_global_position_capacity() {
    let rules = rules();
    let capacity = EpochSnapshotLimits::new(1, 2, 8, 4).unwrap();
    let funding = MlDsa65KeygenSeed::from_bytes([91; 32]);
    let first_owner = MlDsa65KeygenSeed::from_bytes([92; 32]);
    let first_delegator = MlDsa65KeygenSeed::from_bytes([93; 32]);
    let first_reward = MlDsa65KeygenSeed::from_bytes([94; 32]);
    let first_consensus = MlDsa65KeygenSeed::from_bytes([95; 32]);
    let second_owner = MlDsa65KeygenSeed::from_bytes([96; 32]);
    let second_delegator = MlDsa65KeygenSeed::from_bytes([97; 32]);
    let second_reward = MlDsa65KeygenSeed::from_bytes([98; 32]);
    let second_consensus = MlDsa65KeygenSeed::from_bytes([99; 32]);
    let records = [
        record(100, &funding),
        record(101, &first_delegator),
        record(102, &funding),
        record(103, &funding),
        record(104, &funding),
        record(105, &second_delegator),
    ];
    let (mut utxos, mut utxo_store) = map_with(&records);
    let mut stakes = PosState::empty();
    let mut stake_store = PosMemoryNodeStore::default();
    let first_owner_lock = SpendLock::for_mldsa65(first_owner.public_key().as_bytes());
    let first_reward_lock = SpendLock::for_mldsa65(first_reward.public_key().as_bytes());

    let register_first = signed_operation(
        rules,
        &funding,
        records[0],
        vec![output(1, &funding)],
        NativeOperation::Register {
            consensus_public_key: first_consensus.public_key().to_bytes(),
            endpoint: crate::test_support::validator_endpoint(95),
            owner_lock: first_owner_lock,
            reward_lock: first_reward_lock,
            self_bond_amount: 50_000,
            commission_bps: 100,
        },
        Some(&first_owner),
        Some(&first_consensus),
    );
    let first_validator_id = validator_id(CHAIN_ID, register_first.transaction_id());
    let first_self_bond_id = stake_position_id(CHAIN_ID, register_first.transaction_id(), 0);
    let (receipt, next_utxos, next_stakes) = apply_with_snapshot_limits(
        rules,
        1,
        &utxos,
        &stakes,
        &mut utxo_store,
        &mut stake_store,
        register_first,
        capacity,
    );
    assert!(matches!(receipt.outcome(), StakeOutcome::Applied(_)));
    utxos = next_utxos;
    stakes = next_stakes;

    let first_bond = signed_operation(
        rules,
        &first_delegator,
        records[1],
        vec![output(1, &first_delegator)],
        NativeOperation::Bond {
            validator_id: first_validator_id,
            owner_lock: SpendLock::for_mldsa65(first_delegator.public_key().as_bytes()),
            reward_lock: SpendLock::for_mldsa65(first_delegator.public_key().as_bytes()),
            amount: 10_000,
        },
        Some(&first_delegator),
        None,
    );
    let first_delegation_id = stake_position_id(CHAIN_ID, first_bond.transaction_id(), 0);
    let (receipt, next_utxos, next_stakes) = apply_with_snapshot_limits(
        rules,
        2,
        &utxos,
        &stakes,
        &mut utxo_store,
        &mut stake_store,
        first_bond,
        capacity,
    );
    assert!(matches!(receipt.outcome(), StakeOutcome::Applied(_)));
    utxos = next_utxos;
    stakes = next_stakes;
    assert_eq!(stakes.position_count(stake_store.position_reader()), Ok(2));

    let exit = signed_operation(
        rules,
        &funding,
        records[2],
        vec![output(1, &funding)],
        NativeOperation::Exit {
            validator_id: first_validator_id,
            expected_owner_nonce: 0,
        },
        Some(&first_owner),
        None,
    );
    let (receipt, next_utxos, next_stakes) = apply_with_snapshot_limits(
        rules,
        3,
        &utxos,
        &stakes,
        &mut utxo_store,
        &mut stake_store,
        exit,
        capacity,
    );
    assert!(matches!(receipt.outcome(), StakeOutcome::Applied(_)));
    utxos = next_utxos;
    stakes = next_stakes;

    let policy = UnbondingPolicy::new(2, 1).unwrap();
    let mut overlay = stakes.overlay(
        stake_store.validator_reader(),
        stake_store.position_reader(),
        stake_store.pending_exit_reader(),
    );
    for position_id in [first_self_bond_id, first_delegation_id] {
        let released = stakes
            .position(stake_store.position_reader(), position_id)
            .unwrap()
            .unwrap()
            .release(3, 3, policy)
            .unwrap()
            .unwrap();
        overlay.replace_position(released).unwrap();
        overlay
            .dequeue_exit(PendingExit::new(3, position_id))
            .unwrap();
    }
    let update = overlay.finish().unwrap();
    stakes = stakes
        .apply_to_memory_store(&mut stake_store, &update)
        .unwrap();

    let withdraw_self_bond = signed_operation(
        rules,
        &funding,
        records[3],
        vec![output(80_000, &first_owner)],
        NativeOperation::Withdraw {
            position_id: first_self_bond_id,
            expected_position_nonce: 1,
        },
        Some(&first_owner),
        None,
    );
    let (receipt, next_utxos, next_stakes) = apply_with_snapshot_limits(
        rules,
        5,
        &utxos,
        &stakes,
        &mut utxo_store,
        &mut stake_store,
        withdraw_self_bond,
        capacity,
    );
    assert!(matches!(receipt.outcome(), StakeOutcome::Applied(_)));
    utxos = next_utxos;
    stakes = next_stakes;
    assert_eq!(
        stakes.validator(stake_store.validator_reader(), first_validator_id),
        Ok(None)
    );
    assert_eq!(
        stakes.position(stake_store.position_reader(), first_self_bond_id),
        Ok(None)
    );
    assert!(
        stakes
            .position(stake_store.position_reader(), first_delegation_id)
            .unwrap()
            .unwrap()
            .can_outlive_validator()
    );
    assert_eq!(stakes.position_count(stake_store.position_reader()), Ok(1));

    let register_second = signed_operation(
        rules,
        &funding,
        records[4],
        vec![output(1, &funding)],
        NativeOperation::Register {
            consensus_public_key: second_consensus.public_key().to_bytes(),
            endpoint: crate::test_support::validator_endpoint(99),
            owner_lock: SpendLock::for_mldsa65(second_owner.public_key().as_bytes()),
            reward_lock: SpendLock::for_mldsa65(second_reward.public_key().as_bytes()),
            self_bond_amount: 50_000,
            commission_bps: 100,
        },
        Some(&second_owner),
        Some(&second_consensus),
    );
    let second_validator_id = validator_id(CHAIN_ID, register_second.transaction_id());
    let (receipt, next_utxos, next_stakes) = apply_with_snapshot_limits(
        rules,
        6,
        &utxos,
        &stakes,
        &mut utxo_store,
        &mut stake_store,
        register_second,
        capacity,
    );
    assert!(matches!(receipt.outcome(), StakeOutcome::Applied(_)));
    utxos = next_utxos;
    stakes = next_stakes;
    assert_eq!(stakes.position_count(stake_store.position_reader()), Ok(2));

    let blocked_bond = signed_operation(
        rules,
        &second_delegator,
        records[5],
        vec![output(1, &second_delegator)],
        NativeOperation::Bond {
            validator_id: second_validator_id,
            owner_lock: SpendLock::for_mldsa65(second_delegator.public_key().as_bytes()),
            reward_lock: SpendLock::for_mldsa65(second_delegator.public_key().as_bytes()),
            amount: 10_000,
        },
        Some(&second_delegator),
        None,
    );
    let before_utxos = utxos.clone();
    let before_stakes = stakes.clone();
    let before_utxo_store = utxo_store.clone();
    let before_stake_store = stake_store.clone();
    let (receipt, next_utxos, next_stakes) = apply_with_snapshot_limits(
        rules,
        7,
        &utxos,
        &stakes,
        &mut utxo_store,
        &mut stake_store,
        blocked_bond,
        capacity,
    );
    assert_eq!(
        receipt.outcome(),
        StakeOutcome::NoEffect(StakeNoEffect::StateChanged)
    );
    assert_eq!(next_utxos, before_utxos);
    assert_eq!(next_stakes, before_stakes);
    assert_eq!(utxo_store, before_utxo_store);
    assert_eq!(stake_store, before_stake_store);
}
