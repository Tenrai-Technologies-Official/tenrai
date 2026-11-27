use super::*;

#[test]
fn a_validator_heartbeat_updates_only_the_registered_consensus_key() {
    let rules = rules();
    let funding = MlDsa65KeygenSeed::from_bytes([61; 32]);
    let owner = MlDsa65KeygenSeed::from_bytes([62; 32]);
    let reward = MlDsa65KeygenSeed::from_bytes([63; 32]);
    let consensus = MlDsa65KeygenSeed::from_bytes([64; 32]);
    let records = [record(65, &funding), record(66, &funding)];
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
            endpoint: crate::test_support::validator_endpoint(64),
            owner_lock: SpendLock::for_mldsa65(owner.public_key().as_bytes()),
            reward_lock: SpendLock::for_mldsa65(reward.public_key().as_bytes()),
            self_bond_amount: 50_000,
            commission_bps: 100,
        },
        Some(&owner),
        Some(&consensus),
    );
    let validator_id = validator_id(CHAIN_ID, register.transaction_id());
    let (_, next_utxos, next_stakes) = apply(
        rules,
        1,
        &utxos,
        &stakes,
        &mut utxo_store,
        &mut stake_store,
        register,
    );
    utxos = next_utxos;
    stakes = next_stakes;

    let heartbeat = signed_operation(
        rules,
        &funding,
        records[1],
        vec![output(1, &funding)],
        NativeOperation::Heartbeat {
            validator_id,
            expected_consensus_key_version: 0,
            expected_heartbeat_epoch: 0,
        },
        None,
        Some(&consensus),
    );
    let (receipt, _, next_stakes) = apply(
        rules,
        3,
        &utxos,
        &stakes,
        &mut utxo_store,
        &mut stake_store,
        heartbeat,
    );
    assert!(matches!(receipt.outcome(), StakeOutcome::Applied(_)));
    assert_eq!(
        next_stakes
            .validator(stake_store.validator_reader(), validator_id)
            .unwrap()
            .unwrap()
            .last_heartbeat_epoch(),
        1
    );
}

#[test]
fn stake_capacity_is_committed_and_released_with_the_position() {
    let rules = rules();
    let capacity = EpochSnapshotLimits::new(1, 2, 2, 4).unwrap();
    let funding = MlDsa65KeygenSeed::from_bytes([21; 32]);
    let owner = MlDsa65KeygenSeed::from_bytes([22; 32]);
    let reward = MlDsa65KeygenSeed::from_bytes([23; 32]);
    let consensus = MlDsa65KeygenSeed::from_bytes([24; 32]);
    let records = [
        record(30, &funding),
        record(31, &funding),
        record(32, &funding),
        record(33, &funding),
        record(34, &funding),
        record(35, &funding),
    ];
    let (mut utxos, mut utxo_store) = map_with(&records);
    let mut stakes = PosState::empty();
    let mut stake_store = PosMemoryNodeStore::default();
    let owner_lock = SpendLock::for_mldsa65(owner.public_key().as_bytes());
    let reward_lock = SpendLock::for_mldsa65(reward.public_key().as_bytes());

    let register = signed_operation(
        rules,
        &funding,
        records[0],
        vec![output(1, &funding)],
        NativeOperation::Register {
            consensus_public_key: consensus.public_key().to_bytes(),
            endpoint: crate::test_support::validator_endpoint(24),
            owner_lock,
            reward_lock,
            self_bond_amount: 50_000,
            commission_bps: 100,
        },
        Some(&owner),
        Some(&consensus),
    );
    let validator_id = validator_id(CHAIN_ID, register.transaction_id());
    let (_, next_utxos, next_stakes) = apply_with_snapshot_limits(
        rules,
        1,
        &utxos,
        &stakes,
        &mut utxo_store,
        &mut stake_store,
        register,
        capacity,
    );
    utxos = next_utxos;
    stakes = next_stakes;

    let second_register = signed_operation(
        rules,
        &funding,
        records[1],
        vec![output(1, &funding)],
        NativeOperation::Register {
            consensus_public_key: consensus.public_key().to_bytes(),
            endpoint: crate::test_support::validator_endpoint(25),
            owner_lock,
            reward_lock,
            self_bond_amount: 50_000,
            commission_bps: 100,
        },
        Some(&owner),
        Some(&consensus),
    );
    let (receipt, next_utxos, next_stakes) = apply_with_snapshot_limits(
        rules,
        2,
        &utxos,
        &stakes,
        &mut utxo_store,
        &mut stake_store,
        second_register,
        capacity,
    );
    assert_eq!(
        receipt.outcome(),
        StakeOutcome::NoEffect(StakeNoEffect::StateChanged)
    );
    assert_eq!(next_utxos, utxos);
    assert_eq!(next_stakes, stakes);

    let bond = signed_operation(
        rules,
        &funding,
        records[2],
        vec![output(1, &funding)],
        NativeOperation::Bond {
            validator_id,
            owner_lock,
            reward_lock,
            amount: 10_000,
        },
        Some(&owner),
        None,
    );
    let delegated_position_id = stake_position_id(CHAIN_ID, bond.transaction_id(), 0);
    let (_, next_utxos, next_stakes) = apply_with_snapshot_limits(
        rules,
        2,
        &utxos,
        &stakes,
        &mut utxo_store,
        &mut stake_store,
        bond,
        capacity,
    );
    utxos = next_utxos;
    stakes = next_stakes;
    assert_eq!(
        stakes
            .validator(stake_store.validator_reader(), validator_id)
            .unwrap()
            .unwrap()
            .live_position_count(),
        2
    );

    let overflow_bond = signed_operation(
        rules,
        &funding,
        records[3],
        vec![output(1, &funding)],
        NativeOperation::Bond {
            validator_id,
            owner_lock,
            reward_lock,
            amount: 10_000,
        },
        Some(&owner),
        None,
    );
    let (receipt, next_utxos, next_stakes) = apply_with_snapshot_limits(
        rules,
        3,
        &utxos,
        &stakes,
        &mut utxo_store,
        &mut stake_store,
        overflow_bond,
        capacity,
    );
    assert_eq!(
        receipt.outcome(),
        StakeOutcome::NoEffect(StakeNoEffect::StateChanged)
    );
    assert_eq!(next_utxos, utxos);
    assert_eq!(next_stakes, stakes);

    let unbond = signed_operation(
        rules,
        &funding,
        records[4],
        vec![output(1, &funding)],
        NativeOperation::Unbond {
            position_id: delegated_position_id,
            expected_position_nonce: 0,
        },
        Some(&owner),
        None,
    );
    let (_, next_utxos, next_stakes) = apply_with_snapshot_limits(
        rules,
        4,
        &utxos,
        &stakes,
        &mut utxo_store,
        &mut stake_store,
        unbond,
        capacity,
    );
    utxos = next_utxos;
    stakes = next_stakes;

    let requested = stakes
        .position(stake_store.position_reader(), delegated_position_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        requested.lifecycle(),
        StakePositionLifecycle::ExitRequested {
            exit_request_height: 4
        }
    );
    let released = requested
        .release(4, 4, UnbondingPolicy::new(2, 1).unwrap())
        .unwrap()
        .unwrap();
    let mut overlay = stakes.overlay(
        stake_store.validator_reader(),
        stake_store.position_reader(),
        stake_store.pending_exit_reader(),
    );
    overlay.replace_position(released).unwrap();
    let update = overlay.finish().unwrap();
    stakes = stakes
        .apply_to_memory_store(&mut stake_store, &update)
        .unwrap();

    let withdraw = signed_operation(
        rules,
        &funding,
        records[5],
        vec![output(80_000, &owner)],
        NativeOperation::Withdraw {
            position_id: delegated_position_id,
            expected_position_nonce: 1,
        },
        Some(&owner),
        None,
    );
    let (receipt, _, next_stakes) = apply_with_snapshot_limits(
        rules,
        6,
        &utxos,
        &stakes,
        &mut utxo_store,
        &mut stake_store,
        withdraw,
        capacity,
    );
    assert!(matches!(receipt.outcome(), StakeOutcome::Applied(_)));
    let validator = next_stakes
        .validator(stake_store.validator_reader(), validator_id)
        .unwrap()
        .unwrap();
    assert_eq!(validator.live_position_count(), 1);
    assert!(
        validator_position_index_contains(
            stake_store.position_reader(),
            validator_id,
            validator.live_position_index_root(),
            validator.self_bond_position_id(),
        )
        .unwrap()
    );
    assert!(
        !validator_position_index_contains(
            stake_store.position_reader(),
            validator_id,
            validator.live_position_index_root(),
            delegated_position_id,
        )
        .unwrap()
    );
}
