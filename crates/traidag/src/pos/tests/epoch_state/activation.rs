use super::*;

#[test]
fn freeze_retains_the_outgoing_snapshot_until_activation() {
    let profile = profile();
    let (stake, stake_store) = stake_state();
    let freeze_height = profile.epoch_rules().snapshot_source_height(1).unwrap();
    let (active, _active_members) = EpochSnapshot::derive_genesis(
        profile,
        &stake,
        stake_store.validator_reader(),
        stake_store.position_reader(),
    )
    .unwrap();
    let state = EpochState::empty();
    let mut epoch_store = MemoryNodeStore::default();
    let mut overlay = state.overlay(profile.into(), &epoch_store);
    overlay.insert(active.clone()).unwrap();
    let update = overlay.finish().unwrap();
    let state = state
        .apply_to_memory_store(&mut epoch_store, &update)
        .unwrap();
    assert_eq!(
        state.validate_for_finalized_height(profile.into(), &epoch_store, freeze_height + 1),
        Err(EpochStateError::MissingSnapshot)
    );
    let source = resolved(
        profile,
        commitment(profile, freeze_height, &stake, state.root(), 44),
        45,
    );

    let update = state
        .advance(
            profile.into(),
            source,
            &stake,
            &epoch_store,
            stake_store.validator_reader(),
            stake_store.position_reader(),
        )
        .unwrap();
    let state = state
        .apply_to_memory_store(&mut epoch_store, &update)
        .unwrap();

    assert_eq!(
        state.snapshot(profile.into(), &epoch_store, 0),
        Ok(Some(active.clone()))
    );
    let next = state
        .snapshot(profile.into(), &epoch_store, 1)
        .unwrap()
        .unwrap();
    assert_eq!(next.epoch(), 1);
    assert_eq!(next.source_height(), freeze_height);
    assert_eq!(next.verify_source(profile.into(), source), Ok(()));
    assert_eq!(
        state.snapshot_source_height(profile.into(), &epoch_store, 0),
        Ok(0)
    );
    assert_eq!(
        state.snapshot_source_height(profile.into(), &epoch_store, 1),
        Ok(freeze_height)
    );
    assert_eq!(
        state.validate_for_finalized_height(profile.into(), &epoch_store, freeze_height + 1),
        Ok(())
    );

    let activation_source = resolved(
        profile,
        commitment(profile, freeze_height + 1, &stake, state.root(), 46),
        47,
    );
    let update = state
        .advance(
            profile.into(),
            activation_source,
            &stake,
            &epoch_store,
            stake_store.validator_reader(),
            stake_store.position_reader(),
        )
        .unwrap();
    let state = state
        .apply_to_memory_store(&mut epoch_store, &update)
        .unwrap();

    assert_eq!(
        state.snapshot(profile.into(), &epoch_store, 0),
        Ok(Some(active))
    );
    assert_eq!(
        state.snapshot(profile.into(), &epoch_store, 1),
        Ok(Some(next))
    );
    assert_eq!(
        state.validate_for_finalized_height(profile.into(), &epoch_store, freeze_height + 2),
        Ok(())
    );
}

#[test]
fn evidence_retains_one_prior_epoch_and_drops_the_older_snapshot_at_activation() {
    let profile = profile();
    let (stake, stake_store) = stake_state();
    let epoch_cuts = profile.epoch_rules().cuts_per_epoch();
    let (genesis_snapshot, _) = EpochSnapshot::derive_genesis(
        profile,
        &stake,
        stake_store.validator_reader(),
        stake_store.position_reader(),
    )
    .unwrap();
    let state = EpochState::empty();
    let mut epoch_store = MemoryNodeStore::default();
    let mut overlay = state.overlay(profile.into(), &epoch_store);
    overlay.insert(genesis_snapshot).unwrap();
    let update = overlay.finish().unwrap();
    let state = state
        .apply_to_memory_store(&mut epoch_store, &update)
        .unwrap();

    let freeze_one = profile.epoch_rules().snapshot_source_height(1).unwrap();
    let update = state
        .advance(
            profile.into(),
            resolved(
                profile,
                commitment(profile, freeze_one, &stake, state.root(), 101),
                102,
            ),
            &stake,
            &epoch_store,
            stake_store.validator_reader(),
            stake_store.position_reader(),
        )
        .unwrap();
    let state = state
        .apply_to_memory_store(&mut epoch_store, &update)
        .unwrap();
    let update = state
        .advance(
            profile.into(),
            resolved(
                profile,
                commitment(profile, freeze_one + 1, &stake, state.root(), 103),
                104,
            ),
            &stake,
            &epoch_store,
            stake_store.validator_reader(),
            stake_store.position_reader(),
        )
        .unwrap();
    let state = state
        .apply_to_memory_store(&mut epoch_store, &update)
        .unwrap();

    let freeze_two = profile.epoch_rules().snapshot_source_height(2).unwrap();
    assert_eq!(freeze_two, epoch_cuts * 2 - 2);
    let committee = committee_for_stake(profile, &stake, &stake_store);
    let (attendance, attendance_reader) =
        attendance_for_snapshot_epoch_with_committees(2, &committee, &committee);
    let update = state
        .advance(
            profile.into(),
            resolved(
                profile,
                commitment_with_attendance(
                    profile,
                    freeze_two,
                    &stake,
                    state.root(),
                    105,
                    attendance.root(),
                ),
                106,
            ),
            &stake,
            &CombinedReader {
                primary: &epoch_store,
                fallback: &attendance_reader,
            },
            stake_store.validator_reader(),
            stake_store.position_reader(),
        )
        .unwrap();
    let frozen = state
        .apply_to_memory_store(&mut epoch_store, &update)
        .unwrap();

    assert!(
        frozen
            .snapshot(profile.into(), &epoch_store, 0)
            .unwrap()
            .is_some()
    );
    assert!(
        frozen
            .snapshot(profile.into(), &epoch_store, 1)
            .unwrap()
            .is_some()
    );
    assert!(
        frozen
            .snapshot(profile.into(), &epoch_store, 2)
            .unwrap()
            .is_some()
    );
    assert_eq!(
        frozen.validate_for_finalized_height(profile.into(), &epoch_store, epoch_cuts * 2 - 1),
        Ok(())
    );

    let update = frozen
        .advance(
            profile.into(),
            resolved(
                profile,
                commitment(profile, freeze_two + 1, &stake, frozen.root(), 107),
                108,
            ),
            &stake,
            &epoch_store,
            stake_store.validator_reader(),
            stake_store.position_reader(),
        )
        .unwrap();
    let activated = frozen
        .apply_to_memory_store(&mut epoch_store, &update)
        .unwrap();

    assert_eq!(
        activated.snapshot(profile.into(), &epoch_store, 0),
        Ok(None)
    );
    assert!(
        activated
            .snapshot(profile.into(), &epoch_store, 1)
            .unwrap()
            .is_some()
    );
    assert!(
        activated
            .snapshot(profile.into(), &epoch_store, 2)
            .unwrap()
            .is_some()
    );
    assert_eq!(
        activated.validate_for_finalized_height(profile.into(), &epoch_store, epoch_cuts * 2),
        Ok(())
    );
}

#[test]
fn a_frozen_successor_cannot_fall_back_to_an_extension_at_activation() {
    let profile = profile();
    let (stake, mut stake_store) = stake_state();
    let freeze_height = profile.epoch_rules().snapshot_source_height(1).unwrap();
    let (outgoing, _) = EpochSnapshot::derive_genesis(
        profile,
        &stake,
        stake_store.validator_reader(),
        stake_store.position_reader(),
    )
    .unwrap();
    let state = EpochState::empty();
    let mut epoch_store = MemoryNodeStore::default();
    let mut overlay = state.overlay(profile.into(), &epoch_store);
    overlay.insert(outgoing).unwrap();
    let update = overlay.finish().unwrap();
    let state = state
        .apply_to_memory_store(&mut epoch_store, &update)
        .unwrap();

    let freeze_source = resolved(
        profile,
        commitment(profile, freeze_height, &stake, state.root(), 61),
        62,
    );
    let frozen = state
        .advance(
            profile.into(),
            freeze_source,
            &stake,
            &epoch_store,
            stake_store.validator_reader(),
            stake_store.position_reader(),
        )
        .unwrap();
    let frozen = state
        .apply_to_memory_store(&mut epoch_store, &frozen)
        .unwrap();
    let incoming = frozen
        .snapshot(profile.into(), &epoch_store, 1)
        .unwrap()
        .unwrap();

    // A later exit cannot replace an already committed incoming committee.
    let position_id = Hash384([11; 48]);
    let position = stake
        .position(stake_store.position_reader(), position_id)
        .unwrap()
        .unwrap();
    let requested = position
        .request_exit(position.position_nonce(), freeze_height + 1)
        .unwrap();
    let mut overlay = stake.overlay(
        stake_store.validator_reader(),
        stake_store.position_reader(),
        stake_store.pending_exit_reader(),
    );
    overlay.replace_position(requested).unwrap();
    let update = overlay.finish().unwrap();
    let exited = stake
        .apply_to_memory_store(&mut stake_store, &update)
        .unwrap();

    let activation_source = resolved(
        profile,
        commitment(profile, freeze_height + 1, &exited, frozen.root(), 63),
        64,
    );
    let activated = frozen
        .advance(
            profile.into(),
            activation_source,
            &exited,
            &epoch_store,
            stake_store.validator_reader(),
            stake_store.position_reader(),
        )
        .unwrap();
    let activated = frozen
        .apply_to_memory_store(&mut epoch_store, &activated)
        .unwrap();

    assert!(
        activated
            .snapshot(profile.into(), &epoch_store, 0)
            .unwrap()
            .is_some()
    );
    let active = activated
        .snapshot(profile.into(), &epoch_store, 1)
        .unwrap()
        .unwrap();
    assert_eq!(active, incoming);
    assert_eq!(active.extension_index(), 0);
}

#[test]
fn a_validator_exit_cannot_rewrite_an_armed_successor() {
    let profile = profile();
    let (stake, mut stake_store) = stake_state();
    let freeze_height = profile.epoch_rules().snapshot_source_height(1).unwrap();
    let (outgoing, _) = EpochSnapshot::derive_genesis(
        profile,
        &stake,
        stake_store.validator_reader(),
        stake_store.position_reader(),
    )
    .unwrap();
    let state = EpochState::empty();
    let mut epoch_store = MemoryNodeStore::default();
    let mut overlay = state.overlay(profile.into(), &epoch_store);
    overlay.insert(outgoing).unwrap();
    let update = overlay.finish().unwrap();
    let state = state
        .apply_to_memory_store(&mut epoch_store, &update)
        .unwrap();

    let frozen = state
        .advance(
            profile.into(),
            resolved(
                profile,
                commitment(profile, freeze_height, &stake, state.root(), 70),
                71,
            ),
            &stake,
            &epoch_store,
            stake_store.validator_reader(),
            stake_store.position_reader(),
        )
        .unwrap();
    let frozen = state
        .apply_to_memory_store(&mut epoch_store, &frozen)
        .unwrap();
    let armed = frozen
        .snapshot(profile.into(), &epoch_store, 1)
        .unwrap()
        .unwrap();

    let validator_id = Hash384([12; 48]);
    let validator = stake
        .validator(stake_store.validator_reader(), validator_id)
        .unwrap()
        .unwrap();
    let exiting = validator.request_exit(validator.owner_nonce()).unwrap();
    let mut overlay = stake.overlay(
        stake_store.validator_reader(),
        stake_store.position_reader(),
        stake_store.pending_exit_reader(),
    );
    overlay.replace_validator(exiting).unwrap();
    let update = overlay.finish().unwrap();
    let exited = stake
        .apply_to_memory_store(&mut stake_store, &update)
        .unwrap();

    let activated = frozen
        .advance(
            profile.into(),
            resolved(
                profile,
                commitment(profile, freeze_height + 1, &exited, frozen.root(), 72),
                73,
            ),
            &exited,
            &epoch_store,
            stake_store.validator_reader(),
            stake_store.position_reader(),
        )
        .unwrap();
    let activated = frozen
        .apply_to_memory_store(&mut epoch_store, &activated)
        .unwrap();

    assert_eq!(
        activated.snapshot(profile.into(), &epoch_store, 1),
        Ok(Some(armed))
    );
}

#[test]
fn an_extended_snapshot_keeps_the_chain_live_at_activation() {
    let profile = profile();
    let (stake, stake_store) = stake_state();
    let freeze_height = profile.epoch_rules().snapshot_source_height(1).unwrap();
    let (active, _members) = EpochSnapshot::derive_genesis(
        profile,
        &stake,
        stake_store.validator_reader(),
        stake_store.position_reader(),
    )
    .unwrap();
    let state = EpochState::empty();
    let mut epoch_store = MemoryNodeStore::default();
    let mut overlay = state.overlay(profile.into(), &epoch_store);
    overlay.insert(active.extended().unwrap()).unwrap();
    let update = overlay.finish().unwrap();
    let state = state
        .apply_to_memory_store(&mut epoch_store, &update)
        .unwrap();

    assert_eq!(
        state.validate_for_finalized_height(profile.into(), &epoch_store, freeze_height + 1),
        Ok(())
    );
    let source = resolved(
        profile,
        commitment(profile, freeze_height + 1, &stake, state.root(), 51),
        52,
    );
    let update = state
        .advance(
            profile.into(),
            source,
            &stake,
            &epoch_store,
            stake_store.validator_reader(),
            stake_store.position_reader(),
        )
        .unwrap();
    let activated = state
        .apply_to_memory_store(&mut epoch_store, &update)
        .unwrap();

    let snapshot = activated
        .snapshot(profile.into(), &epoch_store, 1)
        .unwrap()
        .unwrap();
    assert_eq!(snapshot.epoch(), 0);
    assert_eq!(snapshot.extension_index(), 1);
    assert_eq!(
        activated.validate_for_finalized_height(profile.into(), &epoch_store, freeze_height + 2),
        Ok(())
    );
}
