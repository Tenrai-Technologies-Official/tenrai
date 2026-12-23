use super::*;
use crate::pos::{
    AttendanceWindow, PosMemoryNodeStore, StakePositionKind, StakePositionLifecycle,
    StakePositionRecord, ValidatorLifecycle, ValidatorPositionIndex, ValidatorPositionIndexUpdate,
    ValidatorRecord,
};
use tenrai_primitives::{Hash384, MLDSA65_PUBLIC_KEY_BYTES, SpendLock};

fn lock(marker: u8) -> SpendLock {
    SpendLock::key_mldsa65([marker; 40]).unwrap()
}

fn validator(marker: u8) -> ValidatorRecord {
    ValidatorRecord::new(
        Hash384([marker; 48]),
        lock(marker.wrapping_add(1)),
        0,
        0,
        [marker.wrapping_add(2); MLDSA65_PUBLIC_KEY_BYTES],
        crate::test_support::validator_endpoint(marker.wrapping_add(3)),
        Hash384([marker.wrapping_add(4); 48]),
        ValidatorLifecycle::Eligible,
        0,
        None,
    )
    .unwrap()
}

fn state_with_validator(validator: ValidatorRecord) -> (PosState, PosMemoryNodeStore) {
    add_validator(PosState::empty(), PosMemoryNodeStore::default(), validator)
}

fn add_validator(
    state: PosState,
    mut store: PosMemoryNodeStore,
    validator: ValidatorRecord,
) -> (PosState, PosMemoryNodeStore) {
    let index_update = ValidatorPositionIndex::empty(validator.validator_id())
        .insert(
            store.position_reader(),
            validator.self_bond_position_id(),
            1,
        )
        .unwrap();
    let validator = ValidatorRecord::new_with_position_index(
        validator.validator_id(),
        validator.owner_lock(),
        validator.owner_nonce(),
        validator.consensus_key_version(),
        *validator.consensus_public_key(),
        validator.endpoint().clone(),
        validator.self_bond_position_id(),
        index_update.root(),
        validator.lifecycle(),
        validator.penalty_generation(),
        None,
    )
    .unwrap();
    let position = StakePositionRecord::new(
        validator.self_bond_position_id(),
        validator.owner_lock(),
        lock(91),
        validator.validator_id(),
        validator.penalty_generation(),
        100,
        0,
        StakePositionKind::SelfBond,
        StakePositionLifecycle::Bonded,
    )
    .unwrap();
    let validator_id = validator.validator_id();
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
    let update = overlay
        .finish()
        .unwrap()
        .with_validator_position_updates(vec![ValidatorPositionIndexUpdate::new(
            validator_id,
            index_update,
        )]);
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();
    (state, store)
}

fn summary(epoch: u64, validator_id: Hash384, qualified: bool) -> EpochAttendanceSummary {
    let mut window = AttendanceWindow::new(epoch, Hash384([71; 48]), Hash384([72; 48]), 1).unwrap();
    if qualified {
        for slot in 0..super::super::MIN_ATTENDANCE_SLOTS_PER_EPOCH as u8 {
            window.claim(0, slot).unwrap();
        }
    }
    let mut members = [Hash384::ZERO; super::super::MAX_ATTENDANCE_MEMBERS];
    members[0] = validator_id;
    window.summarize(members).unwrap()
}

#[test]
fn one_failed_closed_window_starts_a_bounded_jail_once() {
    let validator = validator(7);
    let validator_id = validator.validator_id();
    let (state, mut store) = state_with_validator(validator);
    let summary = summary(4, validator_id, false);

    let transition = apply_validator_inactivity(
        &state,
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
        5,
        &summary,
        crate::pos::VALIDATOR_JAIL_EPOCHS,
    )
    .unwrap();
    let ValidatorInactivityTransition::Applied(update) = transition else {
        panic!("expected validator inactivity update");
    };
    assert_eq!(update.summary_epoch(), 4);
    assert_eq!(update.newly_jailed(), 1);
    let state = state
        .apply_to_memory_store(&mut store, update.state_update())
        .unwrap();
    let updated = state
        .validator(store.validator_reader(), validator_id)
        .unwrap()
        .unwrap();
    assert_eq!(updated.last_attendance_epoch(), Some(4));
    assert_eq!(updated.jailed_until_epoch(), 7);
    assert!(updated.is_jailed_for_epoch(6));
    assert!(!updated.is_jailed_for_epoch(7));

    assert_eq!(
        apply_validator_inactivity(
            &state,
            store.validator_reader(),
            store.position_reader(),
            store.pending_exit_reader(),
            5,
            &summary,
            crate::pos::VALIDATOR_JAIL_EPOCHS,
        ),
        Ok(ValidatorInactivityTransition::NoChange)
    );
}

#[test]
fn a_qualified_summary_only_advances_the_processed_epoch() {
    let validator = validator(8);
    let validator_id = validator.validator_id();
    let (state, mut store) = state_with_validator(validator);
    let summary = summary(4, validator_id, true);

    let transition = apply_validator_inactivity(
        &state,
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
        5,
        &summary,
        crate::pos::VALIDATOR_JAIL_EPOCHS,
    )
    .unwrap();
    let ValidatorInactivityTransition::Applied(update) = transition else {
        panic!("expected validator inactivity update");
    };
    assert_eq!(update.newly_jailed(), 0);
    let state = state
        .apply_to_memory_store(&mut store, update.state_update())
        .unwrap();
    let updated = state
        .validator(store.validator_reader(), validator_id)
        .unwrap()
        .unwrap();
    assert_eq!(updated.last_attendance_epoch(), Some(4));
    assert_eq!(updated.jailed_until_epoch(), 0);
}

#[test]
fn an_unapplied_summary_is_rejected_outside_its_successor_epoch() {
    let validator = validator(9);
    let (state, store) = state_with_validator(validator);
    let summary = summary(4, Hash384([31; 48]), false);

    assert_eq!(
        apply_validator_inactivity(
            &state,
            store.validator_reader(),
            store.position_reader(),
            store.pending_exit_reader(),
            6,
            &summary,
            crate::pos::VALIDATOR_JAIL_EPOCHS,
        ),
        Err(ValidatorInactivityError::SummaryOutsideSuccessorEpoch)
    );
}

#[test]
fn inactivity_counts_a_full_committee_without_wrapping() {
    let mut state = PosState::empty();
    let mut store = PosMemoryNodeStore::default();
    let mut members = [Hash384::ZERO; super::super::MAX_ATTENDANCE_MEMBERS];
    for (n, id) in members.iter_mut().enumerate() {
        let mut key = [1; 48];
        key[1] = n as u8;
        *id = Hash384(key);
        key[0] = 2;
        let mut public = [3; MLDSA65_PUBLIC_KEY_BYTES];
        public[1] = n as u8;
        let record = ValidatorRecord::new(
            *id,
            lock(2),
            0,
            0,
            public,
            crate::test_support::validator_endpoint(7),
            Hash384(key),
            ValidatorLifecycle::Eligible,
            0,
            None,
        )
        .unwrap();
        (state, store) = add_validator(state, store, record);
    }
    let count = u16::try_from(members.len()).unwrap();
    let summary = AttendanceWindow::new(4, Hash384([71; 48]), Hash384([72; 48]), count)
        .unwrap()
        .summarize(members)
        .unwrap();
    let transition = apply_validator_inactivity(
        &state,
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
        5,
        &summary,
        crate::pos::VALIDATOR_JAIL_EPOCHS,
    )
    .unwrap();
    let ValidatorInactivityTransition::Applied(update) = transition else {
        panic!("expected validator inactivity update");
    };
    assert_eq!(update.newly_jailed(), count);
    assert_eq!(count, 256);
}
