use super::*;

#[test]
fn state_no_effect_does_not_publish_inline_operation_keys() {
    let rules = rules(1);
    let funding = MlDsa65KeygenSeed::from_bytes([21; 32]);
    let first_owner = MlDsa65KeygenSeed::from_bytes([22; 32]);
    let second_owner = MlDsa65KeygenSeed::from_bytes([23; 32]);
    let reward = MlDsa65KeygenSeed::from_bytes([24; 32]);
    let first_consensus = MlDsa65KeygenSeed::from_bytes([25; 32]);
    let second_consensus = MlDsa65KeygenSeed::from_bytes([26; 32]);
    let first_input = record(27, 100_000, &funding);
    let second_input = record(28, 100_000, &funding);
    let (utxos, utxo_store) = map_with(&[first_input, second_input]);
    let (keys, key_store) = empty_key_registry();
    let stakes = PosState::empty();
    let stake_store = PosMemoryNodeStore::default();
    let anchor = stake_anchor(&utxos, &keys, &stakes, 29);
    let first = register_stake(
        signed_register(
            rules,
            &funding,
            first_input,
            &first_owner,
            &reward,
            &first_consensus,
            false,
            30,
        ),
        rules,
        anchor,
        &utxos,
        &keys,
        &stakes,
        &utxo_store,
        &key_store,
        &stake_store,
    );
    let second = register_stake(
        signed_register(
            rules,
            &funding,
            second_input,
            &second_owner,
            &reward,
            &second_consensus,
            false,
            31,
        ),
        rules,
        anchor,
        &utxos,
        &keys,
        &stakes,
        &utxo_store,
        &key_store,
        &stake_store,
    );
    let mut batch = CutStateBatch::new(
        context(rules, 7, 1),
        utxos.clone(),
        keys.clone(),
        stakes.clone(),
        &utxo_store,
        &key_store,
        stake_store.validator_reader(),
        stake_store.position_reader(),
        stake_store.pending_exit_reader(),
    );

    assert!(matches!(
        batch.execute_stake(&first, anchor.payment().resolved()),
        Ok(receipt) if matches!(receipt.outcome(), StakeOutcome::Applied(_))
    ));
    let roots_before_second = (
        batch.utxo_root(),
        batch.key_registry_root(),
        batch.validator_registry_root(),
        batch.stake_state_root(),
    );
    assert_eq!(
        batch
            .execute_stake(&second, anchor.payment().resolved())
            .unwrap()
            .outcome(),
        StakeOutcome::NoEffect(StakeNoEffect::StateChanged)
    );
    assert_eq!(
        (
            batch.utxo_root(),
            batch.key_registry_root(),
            batch.validator_registry_root(),
            batch.stake_state_root(),
        ),
        roots_before_second
    );
}

#[test]
fn root_mismatch_rejects_a_prepared_atomic_update() {
    let rules = rules(1);
    let funding = MlDsa65KeygenSeed::from_bytes([41; 32]);
    let recipient = MlDsa65KeygenSeed::from_bytes([42; 32]);
    let input = record(43, 100_000, &funding);
    let (utxos, utxo_store) = map_with(&[input]);
    let (keys, key_store) = empty_key_registry();
    let stakes = PosState::empty();
    let stake_store = PosMemoryNodeStore::default();
    let anchor = anchor_for(&utxos, &keys, 44);
    let payment = crate::register_payment(
        signed_payment(
            rules,
            &[(&funding, input)],
            output(90_000, &recipient),
            1,
            20,
            45,
        ),
        rules,
        anchor,
        &utxos,
        &utxo_store,
        &keys,
        &key_store,
    )
    .unwrap();
    let mut batch = CutStateBatch::new(
        context(rules, 7, 4),
        utxos.clone(),
        keys.clone(),
        stakes.clone(),
        &utxo_store,
        &key_store,
        stake_store.validator_reader(),
        stake_store.position_reader(),
        stake_store.pending_exit_reader(),
    );
    batch.execute_payment(&payment, anchor.resolved()).unwrap();
    let update = batch.finish().unwrap();

    assert!(matches!(
        update.prepare(&crate::UtxoMap::empty(), &keys, &stakes, &utxo_store,),
        Err(CutStateError::UtxoBaseRoot)
    ));

    let mut mismatched_keys = update.clone();
    mismatched_keys.key_registry_base_root = Hash384([46; 48]);
    assert!(matches!(
        mismatched_keys.prepare(&utxos, &keys, &stakes, &utxo_store),
        Err(CutStateError::KeyRegistryBaseRoot)
    ));

    let mut mismatched_pending_exit = update.clone();
    mismatched_pending_exit.pending_exit_base_root = Hash384([47; 48]);
    assert!(matches!(
        mismatched_pending_exit.prepare(&utxos, &keys, &stakes, &utxo_store),
        Err(CutStateError::PendingExitBaseRoot)
    ));

    let mut mismatched_final_root = update;
    mismatched_final_root.key_registry_root = Hash384([47; 48]);
    assert!(matches!(
        mismatched_final_root.prepare(&utxos, &keys, &stakes, &utxo_store),
        Err(CutStateError::UpdateRoot)
    ));
}

#[test]
fn conflicting_state_node_content_is_rejected() {
    let id = Hash384([47; 48]);
    let mut existing = BTreeMap::from([(id, vec![1_u8, 2])]);
    let mut pending = BTreeMap::new();
    let conflicting = [3_u8, 4];

    assert!(matches!(
        super::super::check_nodes(
            &existing,
            &mut pending,
            [(id, conflicting.as_slice())].into_iter(),
        ),
        Err(CutStateError::StateNodeConflict)
    ));
    assert_eq!(existing.remove(&id), Some(vec![1, 2]));
    assert!(pending.is_empty());
}

#[test]
fn batch_applies_due_consensus_key_rotation_after_cut_work() {
    let profile = crate::cut::profile_tests::profile(CommitteeLimits {
        max_active_validators: 4,
        required_coverage_bps: 10_000,
    });
    let finalized_height = profile.epoch_rules().cuts_per_epoch();
    let validator_id = Hash384([81; 48]);
    let position_id = Hash384([82; 48]);
    let owner_lock = SpendLock::key_mldsa65([83; 40]).unwrap();
    let next_key = [84; MLDSA65_PUBLIC_KEY_BYTES];
    let validator = ValidatorRecord::new(
        validator_id,
        owner_lock,
        0,
        7,
        [85; MLDSA65_PUBLIC_KEY_BYTES],
        crate::test_support::validator_endpoint(85),
        position_id,
        ValidatorLifecycle::Eligible,
        0,
        Some(PendingConsensusKey::new(
            next_key,
            crate::test_support::validator_endpoint(84),
            1,
        )),
    )
    .unwrap();
    let position = StakePositionRecord::new(
        position_id,
        owner_lock,
        SpendLock::key_mldsa65([86; 40]).unwrap(),
        validator_id,
        0,
        10_000,
        0,
        StakePositionKind::SelfBond,
        StakePositionLifecycle::Bonded,
    )
    .unwrap();

    let mut stake_store = PosMemoryNodeStore::default();
    let stakes = PosState::empty();
    let stake_update = {
        let mut overlay = stakes.overlay(
            stake_store.validator_reader(),
            stake_store.position_reader(),
            stake_store.pending_exit_reader(),
        );
        overlay.insert_validator(validator).unwrap();
        overlay
            .insert_position(
                position,
                tenrai_primitives::params::staking::MAX_STAKE_POSITIONS,
            )
            .unwrap();
        overlay.finish().unwrap()
    };
    let stakes = stakes
        .apply_to_memory_store(&mut stake_store, &stake_update)
        .unwrap();
    let utxos = UtxoMap::empty();
    let keys = KeyRegistry::empty();
    let utxo_store = UtxoMemoryNodeStore::default();
    let key_store = KeyRegistryMemoryNodeStore::default();
    let mut batch = CutStateBatch::new(
        StakeExecutionContext::from_profile(profile, finalized_height).unwrap(),
        utxos.clone(),
        keys.clone(),
        stakes.clone(),
        &utxo_store,
        &key_store,
        stake_store.validator_reader(),
        stake_store.position_reader(),
        stake_store.pending_exit_reader(),
    );

    assert!(matches!(
        batch.clone().finish().unwrap().require_system_transitions(),
        Err(CutStateError::SystemTransitionsMissing)
    ));
    let attendance =
        crate::AttendanceWindow::new(0, Hash384([87; 48]), Hash384([88; 48]), 1).unwrap();
    let mut members = [Hash384::ZERO; crate::pos::MAX_ATTENDANCE_MEMBERS];
    members[0] = validator_id;
    let attendance = attendance.summarize(members).unwrap();
    batch
        .activate_scheduled_validator_updates(profile, Some(&attendance))
        .unwrap();
    assert!(matches!(
        batch.activate_scheduled_validator_updates(profile, None),
        Err(CutStateError::SystemTransitionsApplied)
    ));
    let update = batch.finish().unwrap();
    assert!(update.require_system_transitions().is_ok());
    assert_eq!(update.pos_updates().len(), 2);
    assert_ne!(
        update.validator_registry_root(),
        stakes.validator_registry_root()
    );
    let mut committed_store = stake_store.clone();
    let (_, _, committed) = update
        .apply_to_memory_stores(
            &utxos,
            &keys,
            &stakes,
            &mut UtxoMemoryNodeStore::default(),
            &mut KeyRegistryMemoryNodeStore::default(),
            &mut committed_store,
        )
        .unwrap();
    let activated = committed
        .validator(committed_store.validator_reader(), validator_id)
        .unwrap()
        .unwrap();
    assert_eq!(activated.consensus_public_key(), &next_key);
    assert_eq!(activated.consensus_key_version(), 8);
    assert_eq!(activated.pending_consensus_key(), None);
    assert_eq!(activated.last_attendance_epoch(), Some(0));
}
