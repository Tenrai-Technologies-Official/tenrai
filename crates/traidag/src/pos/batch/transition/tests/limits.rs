use super::*;

fn limited_validator_context() -> StakeExecutionContext {
    StakeExecutionContext::for_test_with_committee(
        rules(),
        10,
        UnbondingPolicy::new(2, 1).unwrap(),
        EpochRules::new(3, 2).unwrap(),
        EpochSnapshotLimits::new(8, 16, 16, 4).unwrap(),
        CommitteeLimits {
            max_active_validators: 4,
            required_coverage_bps: 10_000,
        },
    )
    .unwrap()
}

pub(super) fn evidence(validator_id: Hash384) -> VerifiedEquivocation {
    let key = MlDsa65KeygenSeed::from_bytes([9; 32]);
    let committee = ActiveCommittee::new(
        CHAIN,
        1,
        100,
        vec![ActiveValidator {
            validator_id,
            consensus_public_key: key.public_key().to_bytes(),
            endpoint: endpoint(150, 150),
            weight: 100,
        }],
        CommitteeLimits {
            max_active_validators: 1,
            required_coverage_bps: 10_000,
        },
    )
    .unwrap();
    let first = Vote::sign(
        VoteBody::new(
            CHAIN,
            1,
            committee.validator_set_id(),
            4,
            2,
            VotePhase::Precommit,
            Hash384([11; 48]),
        ),
        0,
        &key,
        [1; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap()
    .encode();
    let second = Vote::sign(
        VoteBody::new(
            CHAIN,
            1,
            committee.validator_set_id(),
            4,
            2,
            VotePhase::Precommit,
            Hash384([12; 48]),
        ),
        0,
        &key,
        [2; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap()
    .encode();
    let evidence = if first < second {
        crate::transaction::EquivocationEvidence::vote(first, second)
    } else {
        crate::transaction::EquivocationEvidence::vote(second, first)
    };
    verified_for_test(rules(), evidence, committee).unwrap()
}

#[test]
fn commission_is_nonce_bound_and_delayed_from_the_execution_epoch() {
    let (state, mut store, validator_id, _) = indexed_state();
    let mut stage = PosStage::new(
        state.clone(),
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );

    assert!(
        prepare_commission(context_at(10), &stage, validator_id, 1, 250)
            .unwrap()
            .is_none()
    );
    assert!(
        prepare_commission(production_stake_context(), &stage, validator_id, 0, 99)
            .unwrap()
            .is_none()
    );
    let prepared = prepare_commission(context_at(10), &stage, validator_id, 0, 250)
        .unwrap()
        .unwrap();
    stage.commit(prepared);
    assert!(
        prepare_commission(context_at(10), &stage, validator_id, 1, 500)
            .unwrap()
            .is_none()
    );

    let (_, _, _, _, _, _, updates) = stage.into_updates();
    let next = updates.into_iter().fold(state, |state, update| {
        state.apply_to_memory_store(&mut store, &update).unwrap()
    });
    let validator = next
        .validator(store.validator_reader(), validator_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        validator.commission_bps(),
        crate::pos::MIN_VALIDATOR_COMMISSION_BPS
    );
    assert_eq!(validator.owner_nonce(), 1);
    assert_eq!(
        validator
            .pending_commission()
            .unwrap()
            .activate_after_epoch(),
        17
    );
}

#[test]
fn endpoint_update_is_key_nonce_bound_and_reserves_its_identity() {
    let (state, mut store, validator_id, _) = indexed_state();
    let mut stage = PosStage::new(
        state.clone(),
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    let next_endpoint = endpoint(25, 25);

    assert!(
        prepare_endpoint_update(
            context_at(10),
            &stage,
            validator_id,
            0,
            1,
            [24; tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES],
            next_endpoint.clone(),
        )
        .unwrap()
        .is_none()
    );
    assert!(
        prepare_endpoint_update(
            context_at(10),
            &stage,
            validator_id,
            0,
            0,
            [26; tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES],
            next_endpoint.clone(),
        )
        .unwrap()
        .is_none()
    );

    let prepared = prepare_endpoint_update(
        context_at(10),
        &stage,
        validator_id,
        0,
        0,
        [24; tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES],
        next_endpoint.clone(),
    )
    .unwrap()
    .unwrap();
    stage.commit(prepared);

    assert!(
        prepare_rotation(
            context_at(10),
            &stage,
            validator_id,
            1,
            [26; tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES],
            endpoint(26, 26),
        )
        .unwrap()
        .is_none()
    );
    assert!(
        prepare_endpoint_update(
            context_at(10),
            &stage,
            validator_id,
            1,
            0,
            [24; tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES],
            endpoint(26, 26),
        )
        .unwrap()
        .is_none()
    );
    assert!(
        prepare_registration(
            multi_validator_context(),
            &stage,
            CHAIN,
            Hash384([27; 48]),
            [27; tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES],
            next_endpoint,
            SpendLock::key_mldsa65([28; 40]).unwrap(),
            SpendLock::key_mldsa65([29; 40]).unwrap(),
            10_000,
            100,
        )
        .unwrap()
        .is_none()
    );

    let (_, _, _, _, _, _, updates) = stage.into_updates();
    let next = updates.into_iter().fold(state, |state, update| {
        state.apply_to_memory_store(&mut store, &update).unwrap()
    });
    let validator = next
        .validator(store.validator_reader(), validator_id)
        .unwrap()
        .unwrap();
    assert_eq!(validator.owner_nonce(), 1);
    assert_eq!(validator.endpoint(), &endpoint(24, 24));
    assert_eq!(
        validator.pending_endpoint().unwrap().activate_after_epoch(),
        context_at(10).pending_endpoint_activation_epoch()
    );
}

#[test]
fn validator_registration_is_bounded_by_the_registry_not_the_committee() {
    let store = PosMemoryNodeStore::default();
    let mut stage = PosStage::new(
        PosState::empty(),
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    let owner = SpendLock::key_mldsa65([71; 40]).unwrap();
    let reward = SpendLock::key_mldsa65([72; 40]).unwrap();

    for marker in 0_u8..8 {
        let transaction_id = Hash384([73 + marker; 48]);
        let prepared = prepare_registration(
            limited_validator_context(),
            &stage,
            CHAIN,
            transaction_id,
            [77 + marker; tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES],
            endpoint(77 + marker, 77 + marker),
            owner,
            reward,
            10_000,
            100,
        )
        .unwrap()
        .unwrap();
        stage.commit(prepared);
    }

    assert!(
        prepare_registration(
            limited_validator_context(),
            &stage,
            CHAIN,
            Hash384([90; 48]),
            [90; tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES],
            endpoint(90, 90),
            owner,
            reward,
            10_000,
            100,
        )
        .unwrap()
        .is_none()
    );
}

#[test]
fn certified_equivocation_removes_the_live_validator_stake_set() {
    let (state, mut store, validator_id, position_id) = indexed_state();
    let proof = evidence(validator_id);
    let mut stage = PosStage::new(
        state.clone(),
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    let prepared = prepare_evidence(context(), &stage, &proof)
        .unwrap()
        .unwrap();
    assert_eq!(prepared.slashed_principal(), 10_000);
    let slash = prepared.applied_slash().unwrap();
    assert_eq!(slash.validator_id(), validator_id);
    assert_eq!(slash.evidence_id(), proof.evidence_id());
    assert_eq!(slash.position_count(), 1);
    assert_eq!(slash.burned_principal_atoms(), 10_000);
    stage.commit(prepared);
    let (_, _, _, _, _, _, updates) = stage.into_updates();
    let mut next = state;
    for update in updates {
        next = next.apply_to_memory_store(&mut store, &update).unwrap();
    }
    assert!(
        next.validator(store.validator_reader(), validator_id)
            .unwrap()
            .is_none()
    );
    assert!(
        next.position(store.position_reader(), position_id)
            .unwrap()
            .is_none()
    );
    next.validate_structure(
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
        crate::patricia::ValidationLimits::default(),
    )
    .unwrap();

    let replay = PosStage::new(
        next,
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    assert!(
        prepare_evidence(context(), &replay, &proof)
            .unwrap()
            .is_none()
    );
}

#[test]
fn certified_equivocation_burns_the_self_bond_and_detaches_delegations() {
    let (state, mut store, validator_id, self_bond_position_id) = indexed_state();
    let delegation_transaction_id = Hash384([26; 48]);
    let delegation_position_id = stake_position_id(CHAIN, delegation_transaction_id, 0);
    let owner = SpendLock::key_mldsa65([27; 40]).unwrap();
    let reward = SpendLock::key_mldsa65([28; 40]).unwrap();

    let state = {
        let mut stage = PosStage::new(
            state.clone(),
            store.validator_reader(),
            store.position_reader(),
            store.pending_exit_reader(),
        );
        let prepared = prepare_bond(
            context(),
            &stage,
            CHAIN,
            delegation_transaction_id,
            validator_id,
            owner,
            reward,
            2_500,
        )
        .unwrap()
        .unwrap();
        stage.commit(prepared);
        let (_, _, _, _, _, _, updates) = stage.into_updates();
        updates.into_iter().fold(state, |next, update| {
            next.apply_to_memory_store(&mut store, &update).unwrap()
        })
    };

    let state = {
        let mut stage = PosStage::new(
            state.clone(),
            store.validator_reader(),
            store.position_reader(),
            store.pending_exit_reader(),
        );
        let prepared = prepare_unbond(context(), &stage, delegation_position_id, 0)
            .unwrap()
            .unwrap();
        stage.commit(prepared);
        let (_, _, _, _, _, _, updates) = stage.into_updates();
        updates.into_iter().fold(state, |next, update| {
            next.apply_to_memory_store(&mut store, &update).unwrap()
        })
    };
    assert!(!state.pending_exits().is_empty());

    let proof = evidence(validator_id);
    let mut stage = PosStage::new(
        state.clone(),
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    let prepared = prepare_evidence(context(), &stage, &proof)
        .unwrap()
        .unwrap();
    let slash = prepared.applied_slash().unwrap();
    assert_eq!(slash.position_count(), 2);
    assert_eq!(slash.burned_principal_atoms(), 10_250);
    stage.commit(prepared);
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
        next.position(store.position_reader(), self_bond_position_id)
            .unwrap()
            .is_none()
    );
    let delegation = next
        .position(store.position_reader(), delegation_position_id)
        .unwrap()
        .unwrap();
    assert_eq!(delegation.principal_atoms(), 2_250);
    assert_eq!(
        delegation.lifecycle(),
        StakePositionLifecycle::DetachedUnbonding {
            exit_request_height: 10,
            detached_at_height: 10,
            withdrawable_after_finalized_cut: 12,
        }
    );
    assert!(delegation.can_outlive_validator());
    assert!(next.pending_exits().is_empty());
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
    let withdrawal = prepare_withdraw(
        context_at(12),
        &stage,
        delegation_position_id,
        delegation.position_nonce(),
        delegation.principal_atoms(),
    )
    .unwrap()
    .unwrap();
    stage.commit(withdrawal);
    let (_, _, _, _, _, _, updates) = stage.into_updates();
    let withdrawn = updates.into_iter().fold(next, |state, update| {
        state.apply_to_memory_store(&mut store, &update).unwrap()
    });
    assert!(
        withdrawn
            .position(store.position_reader(), delegation_position_id)
            .unwrap()
            .is_none()
    );
}

#[test]
fn empty_or_forged_position_index_fails_before_any_rewrite() {
    let validator_id = Hash384([31; 48]);
    let position_id = Hash384([32; 48]);
    let owner = SpendLock::key_mldsa65([33; 40]).unwrap();
    let validator = ValidatorRecord::new(
        validator_id,
        owner,
        0,
        0,
        [34; tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES],
        endpoint(34, 34),
        position_id,
        ValidatorLifecycle::Eligible,
        0,
        None,
    )
    .unwrap();
    let position = StakePositionRecord::new(
        position_id,
        owner,
        owner,
        validator_id,
        0,
        10_000,
        0,
        StakePositionKind::SelfBond,
        StakePositionLifecycle::Bonded,
    )
    .unwrap();
    let mut store = PosMemoryNodeStore::default();
    let state = PosState::empty();
    let mut overlay = state.overlay(
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    overlay.insert_validator(validator).unwrap();
    overlay
        .insert_position(
            position,
            tenrai_primitives::params::staking::MAX_STAKE_POSITIONS,
        )
        .unwrap();
    let update = overlay.finish().unwrap();
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();
    let stage = PosStage::new(
        state,
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    assert!(matches!(
        prepare_evidence(context(), &stage, &evidence(validator_id)),
        Err(StakeExecutionError::ValidatorPositionIndexState)
    ));
}

#[test]
fn bare_validator_template_cannot_be_staged_without_its_self_bond_index() {
    let validator_id = Hash384([41; 48]);
    let position_id = Hash384([42; 48]);
    let owner = SpendLock::key_mldsa65([43; 40]).unwrap();
    let validator = ValidatorRecord::new(
        validator_id,
        owner,
        0,
        0,
        [44; tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES],
        endpoint(44, 44),
        position_id,
        ValidatorLifecycle::Eligible,
        0,
        None,
    )
    .unwrap();
    let state = PosState::empty();
    let store = PosMemoryNodeStore::default();
    let stage = PosStage::new(
        state,
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    assert!(matches!(
        stage.prepare(|overlay| {
            overlay.insert_validator(validator)?;
            Ok(())
        }),
        Err(PosStageError::UncommittedValidatorPositionIndex)
    ));
}
