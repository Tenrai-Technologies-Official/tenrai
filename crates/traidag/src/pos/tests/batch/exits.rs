use super::*;

#[test]
fn exit_exports_pending_exit_nodes_with_the_cut_state_write() {
    let rules = rules();
    let funding = MlDsa65KeygenSeed::from_bytes([31; 32]);
    let owner = MlDsa65KeygenSeed::from_bytes([32; 32]);
    let reward = MlDsa65KeygenSeed::from_bytes([33; 32]);
    let consensus = MlDsa65KeygenSeed::from_bytes([34; 32]);
    let records = [record(35, &funding), record(36, &funding)];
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
            endpoint: crate::test_support::validator_endpoint(34),
            owner_lock: SpendLock::for_mldsa65(owner.public_key().as_bytes()),
            reward_lock: SpendLock::for_mldsa65(reward.public_key().as_bytes()),
            self_bond_amount: 50_000,
            commission_bps: 100,
        },
        Some(&owner),
        Some(&consensus),
    );
    let validator_id = validator_id(CHAIN_ID, register.transaction_id());
    let position_id = stake_position_id(CHAIN_ID, register.transaction_id(), 0);
    let (_, next_utxos, next_stakes) = apply(
        rules,
        1,
        &utxos,
        &stakes,
        &mut utxo_store,
        &mut stake_store,
        register,
    );
    assert_eq!(
        next_stakes
            .validator(stake_store.validator_reader(), validator_id)
            .unwrap()
            .unwrap()
            .eligible_after_epoch(),
        2
    );
    utxos = next_utxos;
    stakes = next_stakes;

    let exit = signed_operation(
        rules,
        &funding,
        records[1],
        vec![output(1, &funding)],
        NativeOperation::Exit {
            validator_id,
            expected_owner_nonce: 0,
        },
        Some(&owner),
        None,
    );
    let (receipt, update) = stage_update(
        rules,
        2,
        &utxos,
        &stakes,
        &utxo_store,
        &stake_store,
        exit,
        EpochSnapshotLimits::tenrai(),
    );
    assert!(matches!(receipt.outcome(), StakeOutcome::Applied(_)));
    assert_ne!(update.pending_exit_root(), stakes.pending_exit_root());

    let exported = ExportedExitNodes {
        nodes: update.state_nodes().unwrap().into_iter().collect(),
    };
    let reloaded = PosState::from_roots(
        update.validator_registry_root(),
        update.stake_state_root(),
        update.pending_exit_root(),
    )
    .unwrap();
    assert_eq!(
        reloaded.pending_exits().head(&exported).unwrap(),
        Some(PendingExit::new(2, position_id))
    );
}

#[test]
fn validator_exit_unbonds_delegations_for_their_owners_after_state_reload() {
    let rules = rules();
    let funding = MlDsa65KeygenSeed::from_bytes([71; 32]);
    let validator_owner = MlDsa65KeygenSeed::from_bytes([72; 32]);
    let delegator = MlDsa65KeygenSeed::from_bytes([73; 32]);
    let reward = MlDsa65KeygenSeed::from_bytes([74; 32]);
    let consensus = MlDsa65KeygenSeed::from_bytes([75; 32]);
    let records = [
        record(76, &funding),
        record(77, &delegator),
        record(78, &funding),
        record(79, &delegator),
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
            endpoint: crate::test_support::validator_endpoint(75),
            owner_lock: SpendLock::for_mldsa65(validator_owner.public_key().as_bytes()),
            reward_lock: SpendLock::for_mldsa65(reward.public_key().as_bytes()),
            self_bond_amount: 50_000,
            commission_bps: 100,
        },
        Some(&validator_owner),
        Some(&consensus),
    );
    let validator_id = validator_id(CHAIN_ID, register.transaction_id());
    let self_bond_position_id = stake_position_id(CHAIN_ID, register.transaction_id(), 0);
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

    let bond = signed_operation(
        rules,
        &delegator,
        records[1],
        vec![output(1, &delegator)],
        NativeOperation::Bond {
            validator_id,
            owner_lock: SpendLock::for_mldsa65(delegator.public_key().as_bytes()),
            reward_lock: SpendLock::for_mldsa65(reward.public_key().as_bytes()),
            amount: 25_000,
        },
        Some(&delegator),
        None,
    );
    let delegation_position_id = stake_position_id(CHAIN_ID, bond.transaction_id(), 0);
    let (_, next_utxos, next_stakes) = apply(
        rules,
        2,
        &utxos,
        &stakes,
        &mut utxo_store,
        &mut stake_store,
        bond,
    );
    utxos = next_utxos;
    stakes = next_stakes;

    let exit = signed_operation(
        rules,
        &funding,
        records[2],
        vec![output(1, &funding)],
        NativeOperation::Exit {
            validator_id,
            expected_owner_nonce: 0,
        },
        Some(&validator_owner),
        None,
    );
    let (receipt, next_utxos, next_stakes) = apply(
        rules,
        3,
        &utxos,
        &stakes,
        &mut utxo_store,
        &mut stake_store,
        exit,
    );
    assert!(matches!(receipt.outcome(), StakeOutcome::Applied(_)));
    utxos = next_utxos;
    stakes = next_stakes;

    for position_id in [self_bond_position_id, delegation_position_id] {
        assert_eq!(
            stakes
                .position(stake_store.position_reader(), position_id)
                .unwrap()
                .unwrap()
                .lifecycle(),
            StakePositionLifecycle::ExitRequested {
                exit_request_height: 3
            }
        );
    }
    assert_eq!(
        stakes
            .pending_exits()
            .page(stake_store.pending_exit_reader(), None, 3)
            .unwrap()
            .len(),
        2
    );

    let policy = UnbondingPolicy::new(2, 1).unwrap();
    let mut overlay = stakes.overlay(
        stake_store.validator_reader(),
        stake_store.position_reader(),
        stake_store.pending_exit_reader(),
    );
    for position_id in [self_bond_position_id, delegation_position_id] {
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
    assert!(stakes.pending_exits().is_empty());

    let schedule = policy.schedule(3, 3).unwrap();
    assert_eq!(
        stakes
            .position(stake_store.position_reader(), delegation_position_id)
            .unwrap()
            .unwrap()
            .lifecycle(),
        StakePositionLifecycle::Unbonding(schedule)
    );
    let claim_height = schedule.withdrawable_after_finalized_cut();
    let utxos = UtxoMap::from_root(utxos.root());
    let stakes = PosState::from_roots(
        stakes.validator_registry_root(),
        stakes.stake_state_root(),
        stakes.pending_exit_root(),
    )
    .unwrap();
    let mut utxo_store = utxo_store.clone();
    let mut stake_store = stake_store.clone();
    let claim = signed_operation(
        rules,
        &delegator,
        records[3],
        vec![output(90_000, &delegator)],
        NativeOperation::Withdraw {
            position_id: delegation_position_id,
            expected_position_nonce: 1,
        },
        Some(&delegator),
        None,
    );
    let claim_id = claim.transaction_id();
    let (receipt, claimed_utxos, claimed) = apply(
        rules,
        claim_height,
        &utxos,
        &stakes,
        &mut utxo_store,
        &mut stake_store,
        claim,
    );
    assert!(matches!(receipt.outcome(), StakeOutcome::Applied(_)));
    let released = claimed_utxos
        .get(
            &utxo_store,
            OutPoint {
                transaction_id: claim_id,
                output_index: 0,
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(released.amount(), 90_000);
    assert_eq!(
        released.lock(),
        SpendLock::for_mldsa65(delegator.public_key().as_bytes())
    );
    assert_eq!(
        claimed.position(stake_store.position_reader(), delegation_position_id),
        Ok(None)
    );
    assert_eq!(
        claimed
            .validator(stake_store.validator_reader(), validator_id)
            .unwrap()
            .unwrap()
            .live_position_count(),
        1
    );
}

#[test]
fn self_bond_exit_and_withdraw_preserve_the_state_boundary() {
    let rules = rules();
    let funding = MlDsa65KeygenSeed::from_bytes([1; 32]);
    let owner = MlDsa65KeygenSeed::from_bytes([2; 32]);
    let reward = MlDsa65KeygenSeed::from_bytes([3; 32]);
    let consensus = MlDsa65KeygenSeed::from_bytes([4; 32]);
    let records = [
        record(10, &funding),
        record(11, &funding),
        record(12, &funding),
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
            endpoint: crate::test_support::validator_endpoint(4),
            owner_lock: SpendLock::for_mldsa65(owner.public_key().as_bytes()),
            reward_lock: SpendLock::for_mldsa65(reward.public_key().as_bytes()),
            self_bond_amount: 50_000,
            commission_bps: 100,
        },
        Some(&owner),
        Some(&consensus),
    );
    let validator_id = validator_id(CHAIN_ID, register.transaction_id());
    let position_id = stake_position_id(CHAIN_ID, register.transaction_id(), 0);
    let (receipt, next_utxos, next_stakes) = apply(
        rules,
        1,
        &utxos,
        &stakes,
        &mut utxo_store,
        &mut stake_store,
        register,
    );
    assert!(matches!(receipt.outcome(), StakeOutcome::Applied(_)));
    utxos = next_utxos;
    stakes = next_stakes;
    assert_eq!(
        stakes.stake_principal(stake_store.position_reader()),
        Ok(50_000)
    );
    assert_eq!(
        stakes
            .validator(stake_store.validator_reader(), validator_id)
            .unwrap()
            .unwrap()
            .lifecycle(),
        ValidatorLifecycle::Eligible
    );

    let exit = signed_operation(
        rules,
        &funding,
        records[1],
        vec![output(1, &funding)],
        NativeOperation::Exit {
            validator_id,
            expected_owner_nonce: 0,
        },
        Some(&owner),
        None,
    );
    let (_, next_utxos, next_stakes) = apply(
        rules,
        2,
        &utxos,
        &stakes,
        &mut utxo_store,
        &mut stake_store,
        exit,
    );
    utxos = next_utxos;
    stakes = next_stakes;

    let unbonding = stakes
        .position(stake_store.position_reader(), position_id)
        .unwrap()
        .unwrap();
    assert_eq!(unbonding.position_nonce(), 1);
    assert_eq!(
        unbonding.lifecycle(),
        StakePositionLifecycle::ExitRequested {
            exit_request_height: 2
        }
    );
    assert!(unbonding.principal_is_bonded());
    assert!(!unbonding.is_bonded_for_new_snapshot());
    assert!(!unbonding.is_withdrawable_at(u64::MAX));

    assert_eq!(
        unbonding.release(1, 1, UnbondingPolicy::new(2, 1).unwrap()),
        Ok(None),
        "an exit is not released while the active snapshot can still use it"
    );
    let released = unbonding
        .release(2, 2, UnbondingPolicy::new(2, 1).unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(
        released.lifecycle(),
        StakePositionLifecycle::Unbonding(
            UnbondingPolicy::new(2, 1).unwrap().schedule(2, 2).unwrap()
        )
    );
    assert!(!released.is_withdrawable_at(3));
    let mut overlay = stakes.overlay(
        stake_store.validator_reader(),
        stake_store.position_reader(),
        stake_store.pending_exit_reader(),
    );
    overlay.replace_position(released).unwrap();
    overlay
        .dequeue_exit(PendingExit::new(2, position_id))
        .unwrap();
    let update = overlay.finish().unwrap();
    stakes = stakes
        .apply_to_memory_store(&mut stake_store, &update)
        .unwrap();

    let withdraw = signed_operation(
        rules,
        &funding,
        records[2],
        vec![output(130_000, &owner)],
        NativeOperation::Withdraw {
            position_id,
            expected_position_nonce: 1,
        },
        Some(&owner),
        None,
    );
    let before_utxos = utxos.clone();
    let before_stakes = stakes.clone();
    let before_utxo_store = utxo_store.clone();
    let before_stake_store = stake_store.clone();
    let (receipt, next_utxos, next_stakes) = apply(
        rules,
        3,
        &utxos,
        &stakes,
        &mut utxo_store,
        &mut stake_store,
        withdraw.clone(),
    );
    assert_eq!(
        receipt.outcome(),
        StakeOutcome::NoEffect(StakeNoEffect::StateChanged)
    );
    assert_eq!(next_utxos, before_utxos);
    assert_eq!(next_stakes, before_stakes);
    assert_eq!(utxo_store, before_utxo_store);
    assert_eq!(stake_store, before_stake_store);

    let (receipt, next_utxos, next_stakes) = apply(
        rules,
        4,
        &utxos,
        &stakes,
        &mut utxo_store,
        &mut stake_store,
        withdraw,
    );
    assert!(matches!(receipt.outcome(), StakeOutcome::Applied(_)));
    assert_eq!(
        next_stakes.position(stake_store.position_reader(), position_id),
        Ok(None)
    );
    assert_eq!(
        next_stakes.validator(stake_store.validator_reader(), validator_id),
        Ok(None)
    );
    assert_eq!(
        next_stakes.stake_principal(stake_store.position_reader()),
        Ok(0)
    );
    assert_ne!(next_utxos.root(), utxos.root());
}
