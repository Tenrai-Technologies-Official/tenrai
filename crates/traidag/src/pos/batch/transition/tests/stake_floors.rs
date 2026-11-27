use super::*;

#[test]
fn stake_floors_are_rechecked_before_state_staging() {
    let store = PosMemoryNodeStore::default();
    let state = PosState::empty();
    let registration_stage = PosStage::new(
        state,
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    let owner = SpendLock::key_mldsa65([51; 40]).unwrap();
    let reward = SpendLock::key_mldsa65([52; 40]).unwrap();
    assert!(
        prepare_registration(
            production_stake_context(),
            &registration_stage,
            CHAIN,
            Hash384([53; 48]),
            [54; tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES],
            endpoint(54, 54),
            owner,
            reward,
            MIN_VALIDATOR_SELF_BOND_ATOMS - 1,
            100,
        )
        .unwrap()
        .is_none()
    );
    assert!(
        prepare_registration(
            production_stake_context(),
            &registration_stage,
            CHAIN,
            Hash384([55; 48]),
            [56; tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES],
            endpoint(56, 56),
            owner,
            reward,
            MIN_VALIDATOR_SELF_BOND_ATOMS,
            100,
        )
        .unwrap()
        .is_some()
    );

    let (state, store, validator_id, _) = indexed_state();
    let bond_stage = PosStage::new(
        state,
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    assert!(
        prepare_bond(
            production_stake_context(),
            &bond_stage,
            CHAIN,
            Hash384([57; 48]),
            validator_id,
            owner,
            reward,
            MIN_DELEGATION_ATOMS - 1,
        )
        .unwrap()
        .is_none()
    );
    assert!(
        prepare_bond(
            production_stake_context(),
            &bond_stage,
            CHAIN,
            Hash384([58; 48]),
            validator_id,
            owner,
            reward,
            MIN_DELEGATION_ATOMS,
        )
        .unwrap()
        .is_some()
    );
}

#[test]
fn validator_exit_queues_bonded_positions_without_requeueing_exits() {
    let (state, mut store, validator_id, self_bond_position_id) = indexed_state();
    let delegation_transaction_id = Hash384([59; 48]);
    let delegation_position_id = stake_position_id(CHAIN, delegation_transaction_id, 0);
    let delegation_owner = SpendLock::key_mldsa65([60; 40]).unwrap();
    let delegation_reward = SpendLock::key_mldsa65([61; 40]).unwrap();
    let second_delegation_transaction_id = Hash384([62; 48]);
    let second_delegation_position_id =
        stake_position_id(CHAIN, second_delegation_transaction_id, 0);
    let second_delegation_owner = SpendLock::key_mldsa65([63; 40]).unwrap();
    let second_delegation_reward = SpendLock::key_mldsa65([64; 40]).unwrap();
    let mut stage = PosStage::new(
        state.clone(),
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    stage.commit(
        prepare_bond(
            context(),
            &stage,
            CHAIN,
            delegation_transaction_id,
            validator_id,
            delegation_owner,
            delegation_reward,
            2_500,
        )
        .unwrap()
        .unwrap(),
    );
    stage.commit(
        prepare_bond(
            context(),
            &stage,
            CHAIN,
            second_delegation_transaction_id,
            validator_id,
            second_delegation_owner,
            second_delegation_reward,
            2_500,
        )
        .unwrap()
        .unwrap(),
    );
    stage.commit(
        prepare_unbond(context(), &stage, delegation_position_id, 0)
            .unwrap()
            .unwrap(),
    );
    stage.commit(
        prepare_exit(context(), &stage, validator_id, 0)
            .unwrap()
            .unwrap(),
    );
    let (_, _, _, _, _, _, updates) = stage.into_updates();
    let next = updates.into_iter().fold(state, |next, update| {
        next.apply_to_memory_store(&mut store, &update).unwrap()
    });

    assert_eq!(
        next.validator(store.validator_reader(), validator_id)
            .unwrap()
            .unwrap()
            .lifecycle(),
        ValidatorLifecycle::ExitRequested
    );
    for position_id in [
        self_bond_position_id,
        delegation_position_id,
        second_delegation_position_id,
    ] {
        assert_eq!(
            next.position(store.position_reader(), position_id)
                .unwrap()
                .unwrap()
                .lifecycle(),
            StakePositionLifecycle::ExitRequested {
                exit_request_height: 10
            }
        );
    }
    let queued = next
        .pending_exits()
        .page(store.pending_exit_reader(), None, 4)
        .unwrap();
    assert_eq!(queued.len(), 3);
    assert!(queued.contains(&PendingExit::new(10, self_bond_position_id)));
    assert!(queued.contains(&PendingExit::new(10, delegation_position_id)));
    assert!(queued.contains(&PendingExit::new(10, second_delegation_position_id)));

    let policy = UnbondingPolicy::tenrai_days(34_560).unwrap();
    let released = next
        .position(store.position_reader(), self_bond_position_id)
        .unwrap()
        .unwrap()
        .release(10, 10, policy)
        .unwrap()
        .unwrap();
    let maturity = 10 + policy.delay_finalized_cuts();
    assert!(maturity >= 10 + policy.evidence_window_finalized_cuts());
    assert!(!released.is_withdrawable_at(maturity - 1));
    assert!(released.is_withdrawable_at(maturity));
    next.validate_structure(
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
        crate::patricia::ValidationLimits::default(),
    )
    .unwrap();
}

#[test]
fn mature_delegations_do_not_hold_a_retiring_validator_in_the_registry() {
    let (state, mut store, validator_id, self_bond_position_id) = indexed_state();
    let delegation_transaction_id = Hash384([62; 48]);
    let delegation_position_id = stake_position_id(CHAIN, delegation_transaction_id, 0);
    let delegation_owner = SpendLock::key_mldsa65([63; 40]).unwrap();
    let delegation_reward = SpendLock::key_mldsa65([64; 40]).unwrap();
    let state = {
        let mut stage = PosStage::new(
            state.clone(),
            store.validator_reader(),
            store.position_reader(),
            store.pending_exit_reader(),
        );
        stage.commit(
            prepare_bond(
                context(),
                &stage,
                CHAIN,
                delegation_transaction_id,
                validator_id,
                delegation_owner,
                delegation_reward,
                2_500,
            )
            .unwrap()
            .unwrap(),
        );
        let (_, _, _, _, _, _, updates) = stage.into_updates();
        updates.into_iter().fold(state, |next, update| {
            next.apply_to_memory_store(&mut store, &update).unwrap()
        })
    };
    let policy = UnbondingPolicy::new(2, 1).unwrap();
    let validator = state
        .validator(store.validator_reader(), validator_id)
        .unwrap()
        .unwrap()
        .request_exit(0)
        .unwrap();
    let self_bond = state
        .position(store.position_reader(), self_bond_position_id)
        .unwrap()
        .unwrap()
        .request_exit(0, 1)
        .unwrap()
        .release(1, 1, policy)
        .unwrap()
        .unwrap();
    let delegation = state
        .position(store.position_reader(), delegation_position_id)
        .unwrap()
        .unwrap()
        .request_exit(0, 1)
        .unwrap()
        .release(1, 10, policy)
        .unwrap()
        .unwrap();
    let mut overlay = state.overlay(
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    overlay.replace_validator(validator).unwrap();
    overlay.replace_position(self_bond).unwrap();
    overlay.replace_position(delegation).unwrap();
    let update = overlay.finish().unwrap();
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();

    let mut stage = PosStage::new(
        state.clone(),
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    assert!(
        prepare_withdraw(context(), &stage, self_bond_position_id, 1, 10_000)
            .unwrap()
            .is_none()
    );
    assert!(
        state
            .validator(store.validator_reader(), validator_id)
            .unwrap()
            .is_some()
    );
    stage.commit(
        prepare_withdraw(context_at(11), &stage, self_bond_position_id, 1, 10_000)
            .unwrap()
            .unwrap(),
    );
    let (_, _, _, _, _, _, updates) = stage.into_updates();
    let next = updates.into_iter().fold(state, |next, update| {
        next.apply_to_memory_store(&mut store, &update).unwrap()
    });
    assert!(
        next.validator(store.validator_reader(), validator_id)
            .unwrap()
            .is_none()
    );
    assert!(
        next.position(store.position_reader(), delegation_position_id)
            .unwrap()
            .is_some()
    );
    assert_eq!(
        next.position(store.position_reader(), delegation_position_id)
            .unwrap()
            .unwrap()
            .lifecycle(),
        StakePositionLifecycle::DetachedUnbonding {
            exit_request_height: 1,
            detached_at_height: 11,
            withdrawable_after_finalized_cut: 11,
        }
    );
    next.validate_structure(
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
        crate::patricia::ValidationLimits::default(),
    )
    .unwrap();

    let mut stage = PosStage::new(
        next.clone(),
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    stage.commit(
        prepare_withdraw(context_at(11), &stage, delegation_position_id, 1, 2_500)
            .unwrap()
            .unwrap(),
    );
    let (_, _, _, _, _, _, updates) = stage.into_updates();
    let final_state = updates.into_iter().fold(next, |next, update| {
        next.apply_to_memory_store(&mut store, &update).unwrap()
    });
    assert!(
        final_state
            .position(store.position_reader(), delegation_position_id)
            .unwrap()
            .is_none()
    );
    final_state
        .validate_structure(
            store.validator_reader(),
            store.position_reader(),
            store.pending_exit_reader(),
            crate::patricia::ValidationLimits::default(),
        )
        .unwrap();
}

#[test]
fn registrations_and_rotations_reserve_active_and_pending_identities() {
    let store = PosMemoryNodeStore::default();
    let mut stage = PosStage::new(
        PosState::empty(),
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    let owner = SpendLock::key_mldsa65([61; 40]).unwrap();
    let reward = SpendLock::key_mldsa65([62; 40]).unwrap();
    let first_transaction = Hash384([63; 48]);
    let second_transaction = Hash384([64; 48]);
    let first_key = [65; tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES];
    let second_key = [66; tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES];
    let pending_key = [67; tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES];

    let first = prepare_registration(
        multi_validator_context(),
        &stage,
        CHAIN,
        first_transaction,
        first_key,
        endpoint(65, 65),
        owner,
        reward,
        10_000,
        100,
    )
    .unwrap()
    .unwrap();
    stage.commit(first);

    assert!(
        prepare_registration(
            multi_validator_context(),
            &stage,
            CHAIN,
            Hash384([90; 48]),
            [90; tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES],
            endpoint(65, 90),
            owner,
            reward,
            10_000,
            100,
        )
        .unwrap()
        .is_none()
    );
    assert!(
        prepare_registration(
            multi_validator_context(),
            &stage,
            CHAIN,
            Hash384([91; 48]),
            [91; tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES],
            endpoint(91, 65),
            owner,
            reward,
            10_000,
            100,
        )
        .unwrap()
        .is_none()
    );
    assert!(
        prepare_registration(
            multi_validator_context(),
            &stage,
            CHAIN,
            Hash384([68; 48]),
            first_key,
            endpoint(68, 68),
            owner,
            reward,
            10_000,
            100,
        )
        .unwrap()
        .is_none()
    );

    let second = prepare_registration(
        multi_validator_context(),
        &stage,
        CHAIN,
        second_transaction,
        second_key,
        endpoint(66, 66),
        owner,
        reward,
        10_000,
        100,
    )
    .unwrap()
    .unwrap();
    stage.commit(second);

    assert!(
        prepare_rotation(
            multi_validator_context(),
            &stage,
            validator_id(CHAIN, first_transaction),
            0,
            second_key,
            endpoint(67, 67),
        )
        .unwrap()
        .is_none()
    );

    let rotation = prepare_rotation(
        multi_validator_context(),
        &stage,
        validator_id(CHAIN, first_transaction),
        0,
        pending_key,
        endpoint(67, 67),
    )
    .unwrap()
    .unwrap();
    stage.commit(rotation);

    assert!(
        prepare_registration(
            multi_validator_context(),
            &stage,
            CHAIN,
            Hash384([92; 48]),
            [92; tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES],
            endpoint(67, 92),
            owner,
            reward,
            10_000,
            100,
        )
        .unwrap()
        .is_none()
    );
    assert!(
        prepare_rotation(
            multi_validator_context(),
            &stage,
            validator_id(CHAIN, second_transaction),
            0,
            [93; tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES],
            endpoint(93, 67),
        )
        .unwrap()
        .is_none()
    );
    assert!(
        prepare_registration(
            multi_validator_context(),
            &stage,
            CHAIN,
            Hash384([69; 48]),
            pending_key,
            endpoint(69, 69),
            owner,
            reward,
            10_000,
            100,
        )
        .unwrap()
        .is_none()
    );
    assert!(
        prepare_rotation(
            multi_validator_context(),
            &stage,
            validator_id(CHAIN, second_transaction),
            0,
            pending_key,
            endpoint(70, 70),
        )
        .unwrap()
        .is_none()
    );
}
