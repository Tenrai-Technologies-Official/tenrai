use super::*;

fn advance_boundary(
    profile: crate::ConsensusProfile,
    state: &EpochState,
    epoch_store: &mut MemoryNodeStore,
    successor: Successor<'_>,
    next_epoch: u64,
    marker: u8,
) -> Result<EpochState, EpochStateError> {
    advance_boundary_update(profile, state, epoch_store, successor, next_epoch, marker)
        .map(|(state, _)| state)
}

#[test]
fn an_undercovered_successor_extends_the_sitting_committee() {
    let profile = profile();
    let (state, mut epoch_store, seated_stake, seated_store) = seated_state(profile);
    let attendance_committee = committee_for_stake(profile, &seated_stake, &seated_store);
    let seated = state.active_snapshot(profile.into(), &epoch_store).unwrap();
    let (crowded, crowded_store) = stake_state_with(2, true);

    let extended = advance_boundary(
        profile,
        &state,
        &mut epoch_store,
        Successor {
            stake: &crowded,
            store: &crowded_store,
            attendance: &attendance_committee,
        },
        1,
        50,
    )
    .unwrap();
    let after = extended
        .active_snapshot(profile.into(), &epoch_store)
        .unwrap();

    assert_eq!(after.epoch(), seated.epoch());
    assert_eq!(after.extension_index(), 1);
    assert_eq!(after.origin(), seated.origin());
    assert_eq!(
        after.committee().validator_set_id(),
        seated.committee().validator_set_id()
    );
    assert_eq!(
        after.committee().quorum_weight(),
        seated.committee().quorum_weight()
    );
    assert_eq!(
        after.committee().members_root(),
        seated.committee().members_root()
    );
    assert_eq!(
        after.committee().member_count(),
        seated.committee().member_count()
    );
    assert!(after.covers(1));
    assert_eq!(
        extended
            .snapshot(profile.into(), &epoch_store, 1)
            .unwrap()
            .unwrap(),
        after
    );
}

#[test]
fn a_jailed_single_validator_extends_the_sitting_committee() {
    let profile = profile();
    let (state, mut epoch_store, stake, mut stake_store) = seated_state(profile);
    let attendance_committee = committee_for_stake(profile, &stake, &stake_store);
    let seated = state.active_snapshot(profile.into(), &epoch_store).unwrap();
    let validator_id = attendance_committee.active()[0].validator_id;
    let validator = stake
        .validator(stake_store.validator_reader(), validator_id)
        .unwrap()
        .unwrap();
    let jailed = validator
        .record_attendance(0, false, VALIDATOR_JAIL_EPOCHS)
        .unwrap()
        .unwrap();
    let mut overlay = stake.overlay(
        stake_store.validator_reader(),
        stake_store.position_reader(),
        stake_store.pending_exit_reader(),
    );
    assert!(overlay.replace_validator(jailed).unwrap().is_some());
    let update = overlay.finish().unwrap();
    let jailed_stake = stake
        .apply_to_memory_store(&mut stake_store, &update)
        .unwrap();

    let extended = advance_boundary(
        profile,
        &state,
        &mut epoch_store,
        Successor {
            stake: &jailed_stake,
            store: &stake_store,
            attendance: &attendance_committee,
        },
        1,
        52,
    )
    .unwrap();
    let after = extended
        .active_snapshot(profile.into(), &epoch_store)
        .unwrap();

    assert_eq!(after.epoch(), seated.epoch());
    assert_eq!(after.extension_index(), seated.extension_index() + 1);
    assert!(after.covers(1));
}

#[test]
fn missed_qc_attendance_jails_without_slashing_then_excludes_and_reenters_a_committee() {
    let profile = crate::cut::profile_tests::profile(CommitteeLimits {
        max_active_validators: 2,
        required_coverage_bps: 5_000,
    });
    let (stake, mut store) = stake_state_with_heartbeat(2, true, VALIDATOR_JAIL_EPOCHS + 1);
    let outgoing = committee_for_stake(profile, &stake, &store);
    let absent = outgoing.active()[0].validator_id;
    let present = outgoing.active()[1].validator_id;

    let mut window = AttendanceWindow::new(
        0,
        outgoing.validator_set_id(),
        outgoing.members_root().unwrap(),
        u16::try_from(outgoing.active().len()).unwrap(),
    )
    .unwrap();
    for slot in 0..MIN_ATTENDANCE_SLOTS_PER_EPOCH as u8 {
        window.claim(1, slot).unwrap();
    }
    let mut members = [Hash384::ZERO; MAX_ATTENDANCE_MEMBERS];
    for (slot, member) in members.iter_mut().zip(outgoing.active()) {
        *slot = member.validator_id;
    }
    let summary = window.summarize(members).unwrap();
    assert!(!summary.is_qualified(0));
    assert!(summary.is_qualified(1));

    let transition = apply_validator_inactivity(
        &stake,
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
        1,
        &summary,
        VALIDATOR_JAIL_EPOCHS,
    )
    .unwrap();
    let ValidatorInactivityTransition::Applied(update) = transition else {
        panic!("the closed attendance summary must update the absent validator");
    };
    assert_eq!(update.newly_jailed(), 1);
    let jailed = stake
        .apply_to_memory_store(&mut store, update.state_update())
        .unwrap();

    let before = stake
        .validator(store.validator_reader(), absent)
        .unwrap()
        .unwrap();
    let after = jailed
        .validator(store.validator_reader(), absent)
        .unwrap()
        .unwrap();
    assert_eq!(after.last_attendance_epoch(), Some(0));
    assert_eq!(
        after.jailed_until_epoch(),
        VALIDATOR_JAIL_EPOCHS + 1,
        "a failed epoch has one deterministic fixed jail term"
    );
    assert!(after.is_jailed_for_epoch(VALIDATOR_JAIL_EPOCHS));
    assert!(!after.is_jailed_for_epoch(VALIDATOR_JAIL_EPOCHS + 1));
    assert_eq!(after.penalty_generation(), before.penalty_generation());
    assert_eq!(jailed.stake_state_root(), stake.stake_state_root());

    let committee_at = |epoch| {
        let (validators, positions) = super::super::super::snapshot::state_records(
            profile,
            &jailed,
            store.validator_reader(),
            store.position_reader(),
        )
        .unwrap();
        super::super::super::snapshot::derive_committee(
            super::super::super::snapshot::CommitteeRules {
                chain_id: profile.execution_rules().chain_id(),
                protocol_version: profile.execution_rules().protocol_version(),
                committee_limits: profile.committee_limits(),
                max_positions_per_validator: profile
                    .epoch_snapshot_limits()
                    .max_positions_per_validator(),
                heartbeat_grace_epochs: profile
                    .rule_set_parameters()
                    .validator_heartbeat_grace_epochs(),
            },
            epoch,
            validators,
            positions,
        )
        .unwrap()
    };

    for epoch in 1..=VALIDATOR_JAIL_EPOCHS {
        let committee = committee_at(epoch);
        assert_eq!(committee.active().len(), 1);
        assert_eq!(committee.active()[0].validator_id, present);
    }
    assert!(
        committee_at(VALIDATOR_JAIL_EPOCHS + 1)
            .active()
            .iter()
            .any(|member| member.validator_id == absent)
    );
}

#[test]
fn an_all_stale_successor_extends_the_sitting_committee() {
    let profile = profile();
    let (state, mut epoch_store, seated_stake, seated_store) = seated_state(profile);
    let attendance_committee = committee_for_stake(profile, &seated_stake, &seated_store);
    let (crowded, crowded_store) = stake_state_with(2, true);
    let state = advance_boundary(
        profile,
        &state,
        &mut epoch_store,
        Successor {
            stake: &crowded,
            store: &crowded_store,
            attendance: &attendance_committee,
        },
        1,
        54,
    )
    .unwrap();
    let state = advance_boundary(
        profile,
        &state,
        &mut epoch_store,
        Successor {
            stake: &crowded,
            store: &crowded_store,
            attendance: &attendance_committee,
        },
        2,
        58,
    )
    .unwrap();
    let seated = state.active_snapshot(profile.into(), &epoch_store).unwrap();

    let source_height = profile.epoch_rules().snapshot_source_height(3).unwrap();
    let (attendance, attendance_reader) = attendance_for_snapshot_epoch_with_committees(
        3,
        &attendance_committee,
        &attendance_committee,
    );
    let source = resolved(
        profile,
        commitment_with_attendance(
            profile,
            source_height,
            &crowded,
            state.root(),
            62,
            attendance.root(),
        ),
        63,
    );
    assert!(matches!(
        EpochSnapshot::derive_for_epoch(
            profile.into(),
            source,
            &crowded,
            crowded_store.validator_reader(),
            crowded_store.position_reader(),
            &attendance_reader,
            3,
        ),
        Err(EpochSnapshotError::Committee(crate::CommitteeError::Empty))
    ));
    let update = state
        .advance(
            profile.into(),
            source,
            &crowded,
            &CombinedReader {
                primary: &epoch_store,
                fallback: &attendance_reader,
            },
            crowded_store.validator_reader(),
            crowded_store.position_reader(),
        )
        .unwrap();
    let extended = state
        .apply_to_memory_store(&mut epoch_store, &update)
        .unwrap();
    let after = extended
        .active_snapshot(profile.into(), &epoch_store)
        .unwrap();

    assert_eq!(after.epoch(), seated.epoch());
    assert_eq!(after.extension_index(), seated.extension_index() + 1);
    assert_eq!(after.origin(), seated.origin());
    assert_eq!(
        after.committee().validator_set_id(),
        seated.committee().validator_set_id()
    );
    assert!(after.covers(3));
}

#[test]
fn an_extension_carries_no_membership_while_a_frozen_successor_does() {
    let profile = profile();
    let (state, mut epoch_store, lean, lean_store) = seated_state(profile);
    let attendance_committee = committee_for_stake(profile, &lean, &lean_store);
    let seated = state.active_snapshot(profile.into(), &epoch_store).unwrap();
    let (crowded, crowded_store) = stake_state_with(2, true);

    let (extended, update) = advance_boundary_update(
        profile,
        &state,
        &mut epoch_store,
        Successor {
            stake: &crowded,
            store: &crowded_store,
            attendance: &attendance_committee,
        },
        1,
        90,
    )
    .unwrap();
    assert_eq!(update.committee_members(), None);

    let after = extended
        .active_snapshot(profile.into(), &epoch_store)
        .unwrap();
    assert_eq!(after.extension_index(), seated.extension_index() + 1);
    assert_eq!(
        after.committee_members_root(),
        seated.committee_members_root()
    );

    let (frozen, update) = advance_boundary_update(
        profile,
        &extended,
        &mut epoch_store,
        Successor {
            stake: &lean,
            store: &lean_store,
            attendance: &attendance_committee,
        },
        2,
        94,
    )
    .unwrap();
    let members = update
        .committee_members()
        .expect("frozen successor includes members");
    let snapshot = frozen
        .snapshot(profile.into(), &epoch_store, 2)
        .unwrap()
        .unwrap();
    assert_eq!(snapshot.epoch(), 2);
    assert_eq!(snapshot.extension_index(), 0);
    assert_eq!(members.root().unwrap(), snapshot.committee_members_root());
    assert_eq!(
        u32::try_from(members.len()).unwrap(),
        snapshot.committee().member_count()
    );
}

#[test]
fn extensions_accumulate_and_a_viable_successor_is_frozen() {
    let profile = profile();
    let (state, mut epoch_store, seated_stake, seated_store) = seated_state(profile);
    let attendance_committee = committee_for_stake(profile, &seated_stake, &seated_store);
    let (crowded, crowded_store) = stake_state_with(2, true);
    let (lean, lean_store) = stake_state_with_heartbeat(1, true, 3);

    let mut state = state;
    for (index, next_epoch) in [1_u64, 2, 3].into_iter().enumerate() {
        state = advance_boundary(
            profile,
            &state,
            &mut epoch_store,
            Successor {
                stake: &crowded,
                store: &crowded_store,
                attendance: &attendance_committee,
            },
            next_epoch,
            60 + index as u8 * 4,
        )
        .unwrap();
        let snapshot = state.active_snapshot(profile.into(), &epoch_store).unwrap();
        assert_eq!(snapshot.epoch(), 0);
        assert_eq!(snapshot.extension_index(), next_epoch);
        assert!(snapshot.covers(next_epoch));
    }

    let frozen = advance_boundary(
        profile,
        &state,
        &mut epoch_store,
        Successor {
            stake: &lean,
            store: &lean_store,
            attendance: &attendance_committee,
        },
        4,
        80,
    )
    .unwrap();
    let outgoing = frozen
        .snapshot(profile.into(), &epoch_store, 3)
        .unwrap()
        .unwrap();
    let incoming = frozen
        .snapshot(profile.into(), &epoch_store, 4)
        .unwrap()
        .unwrap();
    assert_eq!(outgoing.epoch(), 0);
    assert_eq!(outgoing.extension_index(), 3);
    assert_eq!(incoming.epoch(), 4);
    assert_eq!(incoming.extension_index(), 0);
}

#[test]
fn a_non_coverage_failure_is_not_treated_as_an_extension() {
    let profile = profile();
    let (state, mut epoch_store, seated_stake, seated_store) = seated_state(profile);
    let attendance_committee = committee_for_stake(profile, &seated_stake, &seated_store);
    let (broken, broken_store) = stake_state_with(1, false);

    let outcome = advance_boundary(
        profile,
        &state,
        &mut epoch_store,
        Successor {
            stake: &broken,
            store: &broken_store,
            attendance: &attendance_committee,
        },
        1,
        90,
    );

    assert!(
        matches!(outcome, Err(EpochStateError::Snapshot(_))),
        "a malformed successor must not silently extend: {outcome:?}"
    );
}

#[test]
fn replaying_the_same_boundary_yields_the_same_extension_not_another_one() {
    let profile = profile();
    let (state, mut epoch_store, _, _) = seated_state(profile);
    let (crowded, crowded_store) = stake_state_with(2, true);

    let boundary_height = profile.epoch_rules().snapshot_source_height(1).unwrap();
    let source = resolved(
        profile,
        commitment(profile, boundary_height, &crowded, state.root(), 70),
        71,
    );
    let advance_once = || {
        state.advance(
            profile.into(),
            source,
            &crowded,
            &epoch_store,
            crowded_store.validator_reader(),
            crowded_store.position_reader(),
        )
    };

    let first = advance_once().unwrap();
    let second = advance_once().unwrap();
    assert_eq!(first, second);

    let applied = state.apply(&first).unwrap();
    assert_eq!(state.apply(&second).unwrap().root(), applied.root());

    let installed = state
        .apply_to_memory_store(&mut epoch_store, &first)
        .unwrap();
    let snapshot = installed
        .active_snapshot(profile.into(), &epoch_store)
        .unwrap();
    assert_eq!(snapshot.extension_index(), 1);
}

#[test]
fn a_saturated_extension_counter_stops_instead_of_wrapping() {
    let profile = profile();
    let (stake, stake_store) = stake_state();
    let (genesis, _genesis_members) = EpochSnapshot::derive_genesis(
        profile,
        &stake,
        stake_store.validator_reader(),
        stake_store.position_reader(),
    )
    .unwrap();

    let mut snapshot = genesis;
    for expected in 1..=3_u64 {
        snapshot = snapshot.extended().unwrap();
        assert_eq!(snapshot.extension_index(), expected);
        assert_eq!(snapshot.final_epoch(), expected);
    }

    let descriptor = *snapshot.committee();
    let saturated = EpochSnapshot::from_record(
        profile.into(),
        crate::pos::snapshot_record::DecodedSnapshotFields {
            epoch: 0,
            extension_index: u64::MAX,
            origin: snapshot.origin(),
            validator_registry_root: snapshot.validator_registry_root(),
            stake_state_root: snapshot.stake_state_root(),
            attendance_root: snapshot.attendance_root(),
            validator_set_id: descriptor.validator_set_id(),
            total_eligible_weight: descriptor.total_eligible_weight(),
            active_weight: descriptor.active_weight(),
            quorum_weight: descriptor.quorum_weight(),
            member_count: descriptor.member_count(),
            members_root: descriptor.members_root(),
        },
    )
    .unwrap();
    assert_eq!(saturated.final_epoch(), u64::MAX);
    assert_eq!(
        saturated.extended(),
        Err(EpochSnapshotError::ExtensionOverflow)
    );
}

#[test]
fn committee_grows_to_the_registry_limit_and_shrinks_without_extension() {
    let profile = crate::cut::profile_tests::profile(CommitteeLimits {
        max_active_validators: 256,
        required_coverage_bps: 8_000,
    });
    for pair in [3_u16, 64, 128, 205, 256, 65, 3].windows(2) {
        let size = pair[1];
        let (state, mut epoch_store, seated, seated_store) =
            initialize_epoch(profile, stake_state_with_heartbeat(pair[0], true, 0));
        let voters = committee_for_stake(profile, &seated, &seated_store);
        let (stake, store) = stake_state_with_heartbeat(size, true, 0);
        let state = advance_boundary(
            profile,
            &state,
            &mut epoch_store,
            Successor {
                stake: &stake,
                store: &store,
                attendance: &voters,
            },
            1,
            50,
        )
        .unwrap();
        let snapshot = state
            .snapshot(profile.into(), &epoch_store, 1)
            .unwrap()
            .unwrap();
        assert_eq!(snapshot.epoch(), 1);
        assert_eq!(snapshot.extension_index(), 0);
        let descriptor = snapshot.committee();
        assert_eq!(descriptor.member_count(), u32::from(size));
        assert_eq!(
            descriptor.active_weight(),
            descriptor.total_eligible_weight()
        );
        assert_eq!(
            descriptor.quorum_weight(),
            2 * descriptor.active_weight() / 3 + 1
        );
        let voters = committee_for_stake(profile, &stake, &store);
        assert_eq!(descriptor.validator_set_id(), voters.validator_set_id());
    }
}
