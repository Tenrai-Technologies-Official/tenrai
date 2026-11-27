use super::batch_tests::{
    CHAIN_ID, apply_with_snapshot_limits, map_with, output, record, rules, signed_operation,
};
use super::*;
use crate::{
    NativeOperation, StakePayoutError, StakeRewardEligibility, apply_delegator_commissions,
    distribute_stake_rewards,
};
use std::collections::BTreeMap;
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_primitives::{Hash384, SpendLock};

#[test]
fn v1_registration_delays_qualified_rewards_and_commission_activation() {
    let rules = rules();
    let funding = MlDsa65KeygenSeed::from_bytes([201; 32]);
    let validator_owner = MlDsa65KeygenSeed::from_bytes([202; 32]);
    let validator_reward = MlDsa65KeygenSeed::from_bytes([203; 32]);
    let consensus = MlDsa65KeygenSeed::from_bytes([204; 32]);
    let delegator = MlDsa65KeygenSeed::from_bytes([205; 32]);
    let records = [
        record(206, &funding),
        record(207, &delegator),
        record(208, &funding),
    ];
    let (mut utxos, mut utxo_store) = map_with(&records);
    let mut stakes = PosState::empty();
    let mut stake_store = PosMemoryNodeStore::default();

    let register = signed_operation(
        rules,
        &funding,
        records[0],
        vec![output(1, &funding)],
        NativeOperation::Register {
            consensus_public_key: consensus.public_key().to_bytes(),
            endpoint: crate::test_support::validator_endpoint(204),
            owner_lock: SpendLock::for_mldsa65(validator_owner.public_key().as_bytes()),
            reward_lock: SpendLock::for_mldsa65(validator_reward.public_key().as_bytes()),
            self_bond_amount: 50_000,
            commission_bps: 100,
        },
        Some(&validator_owner),
        Some(&consensus),
    );
    let validator_id = validator_id(CHAIN_ID, register.transaction_id());
    let self_bond_position_id = stake_position_id(CHAIN_ID, register.transaction_id(), 0);
    let (receipt, next_utxos, next_stakes) = apply_with_snapshot_limits(
        rules,
        1,
        &utxos,
        &stakes,
        &mut utxo_store,
        &mut stake_store,
        register,
        EpochSnapshotLimits::tenrai(),
    );
    assert!(matches!(receipt.outcome(), StakeOutcome::Applied(_)));
    utxos = next_utxos;
    stakes = next_stakes;

    let bond = signed_operation(
        rules,
        &delegator,
        records[1],
        vec![output(1, &delegator)],
        NativeOperation::Bond {
            validator_id,
            owner_lock: SpendLock::for_mldsa65(delegator.public_key().as_bytes()),
            reward_lock: SpendLock::for_mldsa65(delegator.public_key().as_bytes()),
            amount: 25_000,
        },
        Some(&delegator),
        None,
    );
    let delegated_position_id = stake_position_id(CHAIN_ID, bond.transaction_id(), 0);
    let (receipt, next_utxos, next_stakes) = apply_with_snapshot_limits(
        rules,
        2,
        &utxos,
        &stakes,
        &mut utxo_store,
        &mut stake_store,
        bond,
        EpochSnapshotLimits::tenrai(),
    );
    assert!(matches!(receipt.outcome(), StakeOutcome::Applied(_)));
    utxos = next_utxos;
    stakes = next_stakes;

    let registered = stakes
        .validator(stake_store.validator_reader(), validator_id)
        .unwrap()
        .unwrap();
    assert_eq!(registered.eligible_after_epoch(), 2);
    let positions = [
        stakes
            .position(stake_store.position_reader(), self_bond_position_id)
            .unwrap()
            .unwrap(),
        stakes
            .position(stake_store.position_reader(), delegated_position_id)
            .unwrap()
            .unwrap(),
    ];
    let before_activation =
        StakeRewardEligibility::from_qualified_members(1, [validator_id]).unwrap();
    assert_eq!(
        distribute_stake_rewards(
            1_000,
            &before_activation,
            std::slice::from_ref(&registered),
            &positions
        ),
        Err(StakePayoutError::NoEligibleStake)
    );

    let commission = signed_operation(
        rules,
        &funding,
        records[2],
        vec![output(1, &funding)],
        NativeOperation::Commission {
            validator_id,
            expected_owner_nonce: 0,
            commission_bps: 1_000,
        },
        Some(&validator_owner),
        None,
    );
    let (receipt, _, scheduled_state) = apply_with_snapshot_limits(
        rules,
        3,
        &utxos,
        &stakes,
        &mut utxo_store,
        &mut stake_store,
        commission,
        EpochSnapshotLimits::tenrai(),
    );
    assert!(matches!(receipt.outcome(), StakeOutcome::Applied(_)));
    let scheduled = scheduled_state
        .validator(stake_store.validator_reader(), validator_id)
        .unwrap()
        .unwrap();
    let activation_epoch = scheduled
        .pending_commission()
        .unwrap()
        .activate_after_epoch();
    assert_eq!(scheduled.commission_bps(), 100);
    assert_eq!(
        scheduled
            .activate_pending_commission(activation_epoch.checked_sub(1).unwrap())
            .unwrap(),
        None
    );
    let activated = scheduled
        .activate_pending_commission(activation_epoch)
        .unwrap()
        .unwrap();
    assert_eq!(activated.commission_bps(), 1_000);

    let qualified = StakeRewardEligibility::from_qualified_members(2, [validator_id]).unwrap();
    let mut shares = distribute_stake_rewards(1_000, &qualified, &[activated], &positions).unwrap();
    let gross: BTreeMap<_, _> = shares
        .iter()
        .map(|share| (share.position_id, share.atoms))
        .collect();
    apply_delegator_commissions(&mut shares).unwrap();
    let paid: BTreeMap<_, _> = shares
        .iter()
        .map(|share| (share.position_id, share.atoms))
        .collect();
    let delegated_fee = gross[&delegated_position_id] / 10;

    assert_eq!(
        paid[&delegated_position_id],
        gross[&delegated_position_id] - delegated_fee
    );
    assert_eq!(
        paid[&self_bond_position_id],
        gross[&self_bond_position_id] + delegated_fee
    );
    assert_eq!(paid.values().sum::<u128>(), 1_000);
}

#[test]
fn v1_delegator_can_unbond_and_withdraw_without_validator_authority() {
    let rules = rules();
    let funding = MlDsa65KeygenSeed::from_bytes([211; 32]);
    let validator_owner = MlDsa65KeygenSeed::from_bytes([212; 32]);
    let validator_reward = MlDsa65KeygenSeed::from_bytes([213; 32]);
    let consensus = MlDsa65KeygenSeed::from_bytes([214; 32]);
    let delegator = MlDsa65KeygenSeed::from_bytes([215; 32]);
    let records = [
        record(216, &funding),
        record(217, &delegator),
        record(218, &funding),
        record(219, &funding),
    ];
    let (mut utxos, mut utxo_store) = map_with(&records);
    let mut stakes = PosState::empty();
    let mut stake_store = PosMemoryNodeStore::default();

    let register = signed_operation(
        rules,
        &funding,
        records[0],
        vec![output(1, &funding)],
        NativeOperation::Register {
            consensus_public_key: consensus.public_key().to_bytes(),
            endpoint: crate::test_support::validator_endpoint(214),
            owner_lock: SpendLock::for_mldsa65(validator_owner.public_key().as_bytes()),
            reward_lock: SpendLock::for_mldsa65(validator_reward.public_key().as_bytes()),
            self_bond_amount: 50_000,
            commission_bps: 0,
        },
        Some(&validator_owner),
        Some(&consensus),
    );
    let validator_id = validator_id(CHAIN_ID, register.transaction_id());
    let (receipt, next_utxos, next_stakes) = apply_with_snapshot_limits(
        rules,
        1,
        &utxos,
        &stakes,
        &mut utxo_store,
        &mut stake_store,
        register,
        EpochSnapshotLimits::tenrai(),
    );
    assert!(matches!(receipt.outcome(), StakeOutcome::Applied(_)));
    utxos = next_utxos;
    stakes = next_stakes;

    let bond = signed_operation(
        rules,
        &delegator,
        records[1],
        vec![output(1, &delegator)],
        NativeOperation::Bond {
            validator_id,
            owner_lock: SpendLock::for_mldsa65(delegator.public_key().as_bytes()),
            reward_lock: SpendLock::for_mldsa65(delegator.public_key().as_bytes()),
            amount: 25_000,
        },
        Some(&delegator),
        None,
    );
    let position_id = stake_position_id(CHAIN_ID, bond.transaction_id(), 0);
    let (receipt, next_utxos, next_stakes) = apply_with_snapshot_limits(
        rules,
        2,
        &utxos,
        &stakes,
        &mut utxo_store,
        &mut stake_store,
        bond,
        EpochSnapshotLimits::tenrai(),
    );
    assert!(matches!(receipt.outcome(), StakeOutcome::Applied(_)));
    utxos = next_utxos;
    stakes = next_stakes;

    let unbond = signed_operation(
        rules,
        &funding,
        records[2],
        vec![output(1, &funding)],
        NativeOperation::Unbond {
            position_id,
            expected_position_nonce: 0,
        },
        Some(&delegator),
        None,
    );
    let (receipt, next_utxos, next_stakes) = apply_with_snapshot_limits(
        rules,
        3,
        &utxos,
        &stakes,
        &mut utxo_store,
        &mut stake_store,
        unbond,
        EpochSnapshotLimits::tenrai(),
    );
    assert!(matches!(receipt.outcome(), StakeOutcome::Applied(_)));
    utxos = next_utxos;
    stakes = next_stakes;

    let requested = stakes
        .position(stake_store.position_reader(), position_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        requested.lifecycle(),
        StakePositionLifecycle::ExitRequested {
            exit_request_height: 3
        }
    );
    assert_eq!(
        stakes
            .validator(stake_store.validator_reader(), validator_id)
            .unwrap()
            .unwrap()
            .lifecycle(),
        ValidatorLifecycle::Eligible
    );

    let policy = UnbondingPolicy::new(2, 1).unwrap();
    let released = requested.release(3, 3, policy).unwrap().unwrap();
    let mut overlay = stakes.overlay(
        stake_store.validator_reader(),
        stake_store.position_reader(),
        stake_store.pending_exit_reader(),
    );
    overlay.replace_position(released).unwrap();
    overlay
        .dequeue_exit(PendingExit::new(3, position_id))
        .unwrap();
    let update = overlay.finish().unwrap();
    stakes = stakes
        .apply_to_memory_store(&mut stake_store, &update)
        .unwrap();

    let StakePositionLifecycle::Unbonding(schedule) = released.lifecycle() else {
        panic!("a released delegation enters unbonding");
    };
    let claim_height = schedule.withdrawable_after_finalized_cut();
    let withdraw = signed_operation(
        rules,
        &funding,
        records[3],
        vec![output(90_000, &delegator)],
        NativeOperation::Withdraw {
            position_id,
            expected_position_nonce: 1,
        },
        Some(&delegator),
        None,
    );
    let (receipt, _, claimed) = apply_with_snapshot_limits(
        rules,
        claim_height,
        &utxos,
        &stakes,
        &mut utxo_store,
        &mut stake_store,
        withdraw,
        EpochSnapshotLimits::tenrai(),
    );
    assert!(matches!(receipt.outcome(), StakeOutcome::Applied(_)));
    assert_eq!(
        claimed.position(stake_store.position_reader(), position_id),
        Ok(None)
    );
    let validator = claimed
        .validator(stake_store.validator_reader(), validator_id)
        .unwrap()
        .unwrap();
    assert_eq!(validator.lifecycle(), ValidatorLifecycle::Eligible);
    assert_eq!(validator.live_position_count(), 1);
}

#[test]
fn v1_offline_attendance_jails_without_changing_bonded_principal() {
    let rules = rules();
    let funding = MlDsa65KeygenSeed::from_bytes([221; 32]);
    let validator_owner = MlDsa65KeygenSeed::from_bytes([222; 32]);
    let validator_reward = MlDsa65KeygenSeed::from_bytes([223; 32]);
    let consensus = MlDsa65KeygenSeed::from_bytes([224; 32]);
    let funding_record = record(225, &funding);
    let (utxos, mut utxo_store) = map_with(&[funding_record]);
    let stakes = PosState::empty();
    let mut stake_store = PosMemoryNodeStore::default();

    let register = signed_operation(
        rules,
        &funding,
        funding_record,
        vec![output(1, &funding)],
        NativeOperation::Register {
            consensus_public_key: consensus.public_key().to_bytes(),
            endpoint: crate::test_support::validator_endpoint(224),
            owner_lock: SpendLock::for_mldsa65(validator_owner.public_key().as_bytes()),
            reward_lock: SpendLock::for_mldsa65(validator_reward.public_key().as_bytes()),
            self_bond_amount: 50_000,
            commission_bps: 0,
        },
        Some(&validator_owner),
        Some(&consensus),
    );
    let validator_id = validator_id(CHAIN_ID, register.transaction_id());
    let self_bond_position_id = stake_position_id(CHAIN_ID, register.transaction_id(), 0);
    let (receipt, _, stakes) = apply_with_snapshot_limits(
        rules,
        1,
        &utxos,
        &stakes,
        &mut utxo_store,
        &mut stake_store,
        register,
        EpochSnapshotLimits::tenrai(),
    );
    assert!(matches!(receipt.outcome(), StakeOutcome::Applied(_)));
    let before = stakes
        .position(stake_store.position_reader(), self_bond_position_id)
        .unwrap()
        .unwrap();

    let window = AttendanceWindow::new(2, Hash384([226; 48]), Hash384([227; 48]), 1).unwrap();
    let mut members = [Hash384::ZERO; MAX_ATTENDANCE_MEMBERS];
    members[0] = validator_id;
    let summary = window.summarize(members).unwrap();
    let transition = apply_validator_inactivity(
        &stakes,
        stake_store.validator_reader(),
        stake_store.position_reader(),
        stake_store.pending_exit_reader(),
        3,
        &summary,
        VALIDATOR_JAIL_EPOCHS,
    )
    .unwrap();
    let ValidatorInactivityTransition::Applied(update) = transition else {
        panic!("an absent eligible validator must receive an inactivity update");
    };
    assert_eq!(update.newly_jailed(), 1);
    let updated = stakes
        .apply_to_memory_store(&mut stake_store, update.state_update())
        .unwrap();
    let validator = updated
        .validator(stake_store.validator_reader(), validator_id)
        .unwrap()
        .unwrap();
    assert!(validator.is_jailed_for_epoch(3));
    assert_eq!(validator.penalty_generation(), 0);
    assert_eq!(
        updated
            .position(stake_store.position_reader(), self_bond_position_id)
            .unwrap()
            .unwrap(),
        before
    );
}
