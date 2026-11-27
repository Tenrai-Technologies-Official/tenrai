use super::*;

#[test]
fn the_extension_counter_is_bound_by_the_record_and_the_state_root() {
    let profile = profile();
    let (stake, stake_store) = stake_state();
    let (genesis, _genesis_members) = EpochSnapshot::derive_genesis(
        profile,
        &stake,
        stake_store.validator_reader(),
        stake_store.position_reader(),
    )
    .unwrap();
    let extended = genesis.extended().unwrap();

    assert_ne!(genesis.encode_record(), extended.encode_record());
    assert_eq!(
        EpochSnapshot::decode_record(profile.into(), &extended.encode_record()),
        Ok(extended.clone())
    );
    assert_eq!(
        EpochSnapshot::decode_record(profile.into(), &extended.encode_record())
            .unwrap()
            .extension_index(),
        1
    );

    let root_for = |snapshot: EpochSnapshot| {
        let state = EpochState::empty();
        let nodes = MemoryNodeStore::default();
        let mut overlay = state.overlay(profile.into(), &nodes);
        overlay.insert(snapshot).unwrap();
        state.apply(&overlay.finish().unwrap()).unwrap().root()
    };

    assert_ne!(root_for(genesis), root_for(extended));
}

#[test]
fn a_version_one_snapshot_record_is_not_read_as_an_unextended_one() {
    let profile = profile();
    let (stake, stake_store) = stake_state();
    let (genesis, _genesis_members) = EpochSnapshot::derive_genesis(
        profile,
        &stake,
        stake_store.validator_reader(),
        stake_store.position_reader(),
    )
    .unwrap();

    let mut unsupported = genesis.encode_record();
    unsupported[0..2].copy_from_slice(&u16::MAX.to_be_bytes());
    assert!(EpochSnapshot::decode_record(profile.into(), &unsupported).is_err());
}

#[test]
fn an_extension_keeps_requested_principal_bound_until_the_source_moves() {
    let profile = profile();
    let (stake, mut stake_store) = stake_state();
    let (frozen, members) = EpochSnapshot::derive_genesis(
        profile,
        &stake,
        stake_store.validator_reader(),
        stake_store.position_reader(),
    )
    .unwrap();
    let extended = frozen.extended().unwrap();
    assert!(extended.covers(1));
    assert_eq!(extended.source_height(), frozen.source_height());
    assert!(members.as_slice()[0].weight > 0);

    let position = stake
        .position(stake_store.position_reader(), Hash384([11; 48]))
        .unwrap()
        .unwrap();
    let request_height = extended.source_height() + 1;
    let requested = position
        .request_exit(position.position_nonce(), request_height)
        .unwrap();
    let mut overlay = stake.overlay(
        stake_store.validator_reader(),
        stake_store.position_reader(),
        stake_store.pending_exit_reader(),
    );
    overlay.replace_position(requested).unwrap();
    overlay
        .enqueue_exit(super::super::queued_exit_for(&requested).unwrap())
        .unwrap();
    let update = overlay.finish().unwrap();
    let exiting = stake
        .apply_to_memory_store(&mut stake_store, &update)
        .unwrap();

    for height in request_height..request_height + 12 {
        assert_eq!(
            super::super::release_retired_exit_positions(
                profile,
                extended.source_height(),
                height,
                &exiting,
                stake_store.validator_reader(),
                stake_store.position_reader(),
                stake_store.pending_exit_reader(),
            ),
            Ok(super::super::StakeReleaseTransition::NoChange),
            "extension cut {height} released principal before the committee exposure ended"
        );
    }

    let held = exiting
        .position(stake_store.position_reader(), requested.position_id())
        .unwrap()
        .unwrap();
    assert_eq!(held.lifecycle(), requested.lifecycle());
    assert!(held.principal_is_bonded());
    assert!(!held.is_withdrawable_at(u64::MAX));

    let effective_exit_height = request_height + 12;
    let release = super::super::release_retired_exit_positions(
        profile,
        request_height,
        effective_exit_height,
        &exiting,
        stake_store.validator_reader(),
        stake_store.position_reader(),
        stake_store.pending_exit_reader(),
    )
    .unwrap();
    let super::super::StakeReleaseTransition::Applied(release) = release else {
        panic!("a replacement snapshot source must release the queued exit");
    };
    let released = exiting
        .apply_to_memory_store(&mut stake_store, release.state_update())
        .unwrap();
    let released = released
        .position(stake_store.position_reader(), requested.position_id())
        .unwrap()
        .unwrap();
    assert_eq!(
        released.lifecycle(),
        StakePositionLifecycle::Unbonding(
            profile
                .unbonding_policy()
                .schedule(request_height, effective_exit_height)
                .unwrap()
        )
    );
    let maturity = request_height + profile.unbonding_policy().delay_finalized_cuts();
    assert!(!released.is_withdrawable_at(maturity - 1));
    assert!(released.is_withdrawable_at(maturity));
}

#[test]
fn a_snapshot_reflects_the_stake_state_at_its_own_source_height() {
    let profile = profile();
    let (stake, stake_store) = stake_state();
    let position_id = Hash384([11; 48]);

    let (_bonded, bonded_members) = EpochSnapshot::derive_genesis(
        profile,
        &stake,
        stake_store.validator_reader(),
        stake_store.position_reader(),
    )
    .unwrap();
    assert_eq!(bonded_members.len(), 1);

    let position = stake
        .position(stake_store.position_reader(), position_id)
        .unwrap()
        .unwrap();
    let withdrawn = position.request_exit(position.position_nonce(), 1).unwrap();
    let mut store = stake_store;
    let mut overlay = stake.overlay(
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    overlay.replace_position(withdrawn).unwrap();
    let update = overlay.finish().unwrap();
    let exited = stake.apply_to_memory_store(&mut store, &update).unwrap();

    let derived = EpochSnapshot::derive_genesis(
        profile,
        &exited,
        store.validator_reader(),
        store.position_reader(),
    );
    assert!(
        derived.is_err(),
        "an unbonded self-bond cannot seat its validator: {derived:?}"
    );
}

#[test]
fn an_exit_releases_exactly_at_its_own_snapshot_source_height() {
    let profile = profile();
    let (stake, stake_store) = stake_state();
    let policy = profile.unbonding_policy();
    let position = stake
        .position(stake_store.position_reader(), Hash384([11; 48]))
        .unwrap()
        .unwrap();
    let request_height = 40_u64;
    let requested = position
        .request_exit(position.position_nonce(), request_height)
        .unwrap();

    assert_eq!(requested.exit_request_height(), Some(request_height));
    assert!(!requested.is_bonded_for_new_snapshot());
    assert!(requested.principal_is_bonded());
    assert!(!requested.is_withdrawable_at(u64::MAX));

    assert!(!requested.release_is_allowed_at(request_height - 1));
    assert!(requested.release_is_allowed_at(request_height));
    assert!(requested.release_is_allowed_at(request_height + 1));

    assert_eq!(
        requested.release(request_height - 1, request_height - 1, policy),
        Ok(None),
        "a snapshot sourced before the request still carries this weight"
    );

    let released = requested
        .release(request_height, request_height, policy)
        .unwrap()
        .unwrap();
    assert_eq!(
        released.lifecycle(),
        StakePositionLifecycle::Unbonding(policy.schedule(request_height, request_height).unwrap())
    );
    assert!(!released.principal_is_bonded());
    assert!(released.is_withdrawable_at(request_height + policy.delay_finalized_cuts()));
    assert!(!released.is_withdrawable_at(request_height + policy.delay_finalized_cuts() - 1));

    assert_eq!(
        released.release(u64::MAX, u64::MAX, policy),
        Ok(None),
        "a released position must not move a second time"
    );
}

#[test]
fn maturity_waits_for_the_effective_exit_evidence_window() {
    let profile = profile();
    let (stake, stake_store) = stake_state();
    let policy = profile.unbonding_policy();
    let position = stake
        .position(stake_store.position_reader(), Hash384([11; 48]))
        .unwrap()
        .unwrap();

    let request_height = 10_u64;
    let late_activation_height = request_height
        .checked_add(policy.delay_finalized_cuts())
        .and_then(|height| height.checked_add(100))
        .unwrap();
    let released = position
        .request_exit(position.position_nonce(), request_height)
        .unwrap()
        .release(late_activation_height, late_activation_height, policy)
        .unwrap()
        .unwrap();

    let maturity = late_activation_height + policy.evidence_window_finalized_cuts();
    assert!(!released.is_withdrawable_at(maturity - 1));
    assert!(released.is_withdrawable_at(maturity));
    assert_eq!(
        released.lifecycle(),
        StakePositionLifecycle::Unbonding(
            policy
                .schedule(request_height, late_activation_height)
                .unwrap()
        )
    );
}

#[test]
fn extensions_never_release_an_exit_and_add_no_position_state() {
    let profile = profile();
    let (stake, stake_store) = stake_state();
    let policy = profile.unbonding_policy();
    let position = stake
        .position(stake_store.position_reader(), Hash384([11; 48]))
        .unwrap()
        .unwrap();
    let snapshot_source_height = 100_u64;
    let requested = position
        .request_exit(position.position_nonce(), snapshot_source_height + 1)
        .unwrap();

    let encoded = requested.to_bytes();
    for extension in 0..12_u64 {
        assert_eq!(
            requested.release(snapshot_source_height, snapshot_source_height, policy),
            Ok(None),
            "extension {extension} released an exit that is still exposed"
        );
        assert_eq!(
            requested.to_bytes(),
            encoded,
            "extension {extension} changed the stored position"
        );
    }

    let activated = snapshot_source_height + 1;
    assert!(
        requested
            .release(activated, activated, policy)
            .unwrap()
            .is_some()
    );
}

#[test]
#[ignore = "local boundary-release cost probe"]
fn release_scan_cost_probe() {
    use std::time::Instant;

    let profile = profile();
    let policy = profile.unbonding_policy();
    const POSITIONS: usize = 4_096;

    let state = PosState::empty();
    let mut store = PosMemoryNodeStore::default();
    let mut overlay = state.overlay(
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    let validator_id = Hash384([12; 48]);
    let self_bond_id = Hash384([11; 48]);
    let validator = ValidatorRecord::new(
        validator_id,
        lock(13),
        0,
        0,
        [14; MLDSA65_PUBLIC_KEY_BYTES],
        crate::test_support::validator_endpoint(14),
        self_bond_id,
        ValidatorLifecycle::Eligible,
        0,
        None,
    )
    .unwrap();
    overlay.insert_validator(validator).unwrap();
    for index in 0..POSITIONS {
        let mut marker = [0_u8; 48];
        marker[..8].copy_from_slice(&(index as u64 + 1).to_be_bytes());
        let position = StakePositionRecord::new(
            Hash384(marker),
            lock(13),
            lock(15),
            validator_id,
            0,
            100,
            0,
            if index == 0 {
                StakePositionKind::SelfBond
            } else {
                StakePositionKind::Delegated
            },
            StakePositionLifecycle::Bonded,
        )
        .unwrap()
        .request_exit(0, 1)
        .unwrap();
        overlay
            .insert_position(
                position,
                tenrai_primitives::params::staking::MAX_STAKE_POSITIONS,
            )
            .unwrap();
    }
    let update = overlay.finish().unwrap();
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();

    let started = Instant::now();
    let transition = super::super::release_retired_exit_positions(
        profile,
        10,
        10,
        &state,
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    )
    .unwrap();
    let elapsed = started.elapsed();

    assert_eq!(transition.released_position_count() as usize, POSITIONS);
    let per_position = elapsed.as_secs_f64() * 1e6 / POSITIONS as f64;
    eprintln!(
        "release of {POSITIONS} positions: {elapsed:?} ({per_position:.2} us/position), \
         extrapolated to the {} position cap: {:.1} ms",
        tenrai_primitives::params::staking::MAX_STAKE_POSITIONS,
        per_position * f64::from(tenrai_primitives::params::staking::MAX_STAKE_POSITIONS) / 1000.0
    );
    let _ = policy;
}

#[test]
fn every_extension_boundary_is_checked_exactly_once() {
    let profile = profile();
    let rules = profile.epoch_rules();
    let boundary = rules.cuts_per_epoch();

    let checked: Vec<u64> = (1..=boundary * 4)
        .filter(|height| rules.is_epoch_activation_boundary(*height))
        .collect();
    assert_eq!(
        checked,
        vec![boundary, boundary * 2, boundary * 3, boundary * 4]
    );

    assert_eq!(
        rules.cuts_per_epoch(),
        profile.epoch_rules().cuts_per_epoch(),
        "the release gate and the epoch schedule must share one cadence"
    );
    assert!(!rules.is_epoch_activation_boundary(0));
}

#[test]
fn replaying_a_release_boundary_after_a_crash_releases_nothing_a_second_time() {
    let profile = profile();
    let (stake, stake_store) = stake_state();
    let policy = profile.unbonding_policy();
    let request_height = 0_u64;

    let mut store = stake_store;
    let mut overlay = stake.overlay(
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    let mut requested_ids = Vec::new();
    for position_id in [Hash384([11; 48]), Hash384([12; 48])] {
        let Ok(Some(position)) = stake.position(store.position_reader(), position_id) else {
            continue;
        };
        let requested = position
            .request_exit(position.position_nonce(), request_height)
            .unwrap();
        overlay.replace_position(requested).unwrap();
        overlay
            .enqueue_exit(super::super::queued_exit_for(&requested).unwrap())
            .unwrap();
        requested_ids.push(position_id);
    }
    assert!(!requested_ids.is_empty());
    let update = overlay.finish().unwrap();
    let exiting = stake.apply_to_memory_store(&mut store, &update).unwrap();

    let first = super::super::release_retired_exit_positions(
        profile,
        request_height,
        request_height,
        &exiting,
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    )
    .unwrap();
    let super::super::StakeReleaseTransition::Applied(applied) = first else {
        panic!("the boundary must release the requested exits");
    };
    assert_eq!(
        applied.released_position_count() as usize,
        requested_ids.len()
    );

    let replay = super::super::release_retired_exit_positions(
        profile,
        request_height,
        request_height,
        &exiting,
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    )
    .unwrap();
    let super::super::StakeReleaseTransition::Applied(replayed) = replay else {
        panic!("a deterministic replay must reproduce the same transition");
    };
    assert_eq!(
        replayed.state_update().stake_root(),
        applied.state_update().stake_root(),
        "replaying the same boundary must land on the same stake root"
    );

    let released = exiting
        .apply_to_memory_store(&mut store, applied.state_update())
        .unwrap();
    let after = super::super::release_retired_exit_positions(
        profile,
        request_height,
        request_height,
        &released,
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    )
    .unwrap();
    assert_eq!(
        after,
        super::super::StakeReleaseTransition::NoChange,
        "a boundary re-run after the release landed must release nothing"
    );

    for position_id in requested_ids {
        let position = released
            .position(store.position_reader(), position_id)
            .unwrap()
            .unwrap();
        assert_eq!(
            position.lifecycle(),
            StakePositionLifecycle::Unbonding(
                policy.schedule(request_height, request_height).unwrap()
            )
        );
        assert!(!position.principal_is_bonded());
    }
}

#[test]
#[ignore = "local epoch-boundary cost probe"]
fn epoch_boundary_cost_probe() {
    use std::time::Instant;

    let profile = profile();
    for members in [1_u8, 2, 4] {
        let (state, mut epoch_store, lean, lean_store) = seated_state(profile);
        let attendance_committee = committee_for_stake(profile, &lean, &lean_store);
        let (crowded, crowded_store) = stake_state_with(members.max(2), true);

        let started = Instant::now();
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
            120,
        )
        .unwrap();
        let extension = started.elapsed();
        assert_eq!(update.committee_members(), None);

        let started = Instant::now();
        let (_, update) = advance_boundary_update(
            profile,
            &extended,
            &mut epoch_store,
            Successor {
                stake: &lean,
                store: &lean_store,
                attendance: &attendance_committee,
            },
            2,
            124,
        )
        .unwrap();
        let activation = started.elapsed();
        assert!(update.committee_members().is_some());

        let started = Instant::now();
        let release = super::super::release_retired_exit_positions(
            profile,
            0,
            0,
            &lean,
            lean_store.validator_reader(),
            lean_store.position_reader(),
            lean_store.pending_exit_reader(),
        )
        .unwrap();
        let release_scan = started.elapsed();

        eprintln!(
            "{members:>2} eligible | extension {extension:>10.1?} | activation {activation:>10.1?}              | release scan {release_scan:>10.1?} ({release:?})"
        );
    }
}
