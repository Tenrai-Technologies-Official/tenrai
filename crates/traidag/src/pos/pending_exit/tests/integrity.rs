use crate::patricia::{ValidationLimits, WalkLimits};
use crate::pos::pending_exit::*;
use crate::pos::*;
use tenrai_primitives::{Hash384, MLDSA65_PUBLIC_KEY_BYTES, SpendLock};

fn profile() -> crate::ConsensusProfile {
    crate::cut::profile_tests::profile(crate::CommitteeLimits {
        max_active_validators: 4,
        required_coverage_bps: 10_000,
    })
}

fn lock(marker: u8) -> SpendLock {
    SpendLock::key_mldsa65([marker; 40]).unwrap()
}

fn position_id(index: u16) -> Hash384 {
    let mut bytes = [0_u8; 48];
    bytes[46..].copy_from_slice(&(index + 1).to_be_bytes());
    Hash384(bytes)
}

fn staked(count: u16) -> (PosState, PosMemoryNodeStore) {
    let state = PosState::empty();
    let mut store = PosMemoryNodeStore::default();
    let mut overlay = state.overlay(
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    for index in 0..count {
        let id = position_id(index);
        let marker = (index % 200) as u8;
        let mut validator_id = [0_u8; 48];
        validator_id[..2].copy_from_slice(&(index + 1).to_be_bytes());
        validator_id[47] = 0xd7;
        let validator = ValidatorRecord::new(
            Hash384(validator_id),
            lock(marker),
            0,
            0,
            [marker | 1; MLDSA65_PUBLIC_KEY_BYTES],
            crate::test_support::validator_endpoint(marker | 1),
            id,
            ValidatorLifecycle::Eligible,
            0,
            None,
        )
        .unwrap();
        let position = StakePositionRecord::new(
            id,
            validator.owner_lock(),
            lock(marker.wrapping_add(40)),
            validator.validator_id(),
            validator.penalty_generation(),
            100,
            0,
            StakePositionKind::SelfBond,
            StakePositionLifecycle::Bonded,
        )
        .unwrap();
        overlay.insert_validator(validator).unwrap();
        overlay
            .insert_position(
                position,
                tenrai_primitives::params::staking::MAX_STAKE_POSITIONS,
            )
            .unwrap();
    }
    let update = overlay.finish().unwrap();
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();
    (state, store)
}

fn request_exits(
    state: &PosState,
    store: &mut PosMemoryNodeStore,
    ids: &[Hash384],
    height: u64,
    enqueue: bool,
) -> PosState {
    let mut current = state.clone();
    for chunk in ids.chunks(128) {
        current = request_exit_chunk(&current, store, chunk, height, enqueue);
    }
    current
}

fn request_exit_chunk(
    state: &PosState,
    store: &mut PosMemoryNodeStore,
    ids: &[Hash384],
    height: u64,
    enqueue: bool,
) -> PosState {
    let mut overlay = state.overlay(
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    for id in ids {
        let position = state
            .position(store.position_reader(), *id)
            .unwrap()
            .unwrap();
        let requested = position
            .request_exit(position.position_nonce(), height)
            .unwrap();
        overlay.replace_position(requested).unwrap();
        if enqueue {
            overlay
                .enqueue_exit(queued_exit_for(&requested).unwrap())
                .unwrap();
        }
    }
    let update = overlay.finish().unwrap();
    state.apply_to_memory_store(store, &update).unwrap()
}

fn validate_queue(
    state: &PosState,
    store: &PosMemoryNodeStore,
    limits: PendingExitValidationLimits,
) -> Result<(), PendingExitError> {
    let positions = state
        .position_records(store.position_reader(), WalkLimits::new(1_024, 64))
        .unwrap();
    state.pending_exits().validate_against_positions(
        store.pending_exit_reader(),
        &positions,
        limits,
    )
}

fn release(
    state: &PosState,
    store: &PosMemoryNodeStore,
    source_height: u64,
) -> Result<StakeReleaseTransition, StakeReleaseError> {
    release_retired_exit_positions(
        profile(),
        source_height,
        source_height,
        state,
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    )
}

#[test]
fn a_requested_exit_transitions_the_position_and_queues_it_together() {
    let (state, mut store) = staked(4);
    let id = position_id(1);
    let exiting = request_exits(&state, &mut store, &[id], 7, true);

    let position = exiting
        .position(store.position_reader(), id)
        .unwrap()
        .unwrap();
    assert_eq!(position.exit_request_height(), Some(7));
    assert!(
        exiting
            .pending_exits()
            .contains(store.pending_exit_reader(), PendingExit::new(7, id))
            .unwrap()
    );
    assert_ne!(exiting.pending_exit_root(), state.pending_exit_root());
    assert_eq!(
        validate_queue(&exiting, &store, PendingExitValidationLimits::default()),
        Ok(())
    );
}

#[test]
fn queue_validation_rejects_an_unqueued_exit_requested_position() {
    let (state, mut store) = staked(4);
    let exiting = request_exits(&state, &mut store, &[position_id(1)], 7, false);

    assert_eq!(
        validate_queue(&exiting, &store, PendingExitValidationLimits::default()),
        Err(PendingExitError::MissingQueuedPosition)
    );
}

#[test]
fn state_validation_rejects_an_unqueued_exit_requested_position() {
    let (state, mut store) = staked(4);
    let exiting = request_exits(&state, &mut store, &[position_id(1)], 7, false);

    assert_eq!(
        exiting.validate_structure(
            store.validator_reader(),
            store.position_reader(),
            store.pending_exit_reader(),
            ValidationLimits::default(),
        ),
        Err(PosStateError::PendingExit(
            PendingExitError::MissingQueuedPosition
        ))
    );
}

#[test]
fn queue_validation_rejects_an_unknown_queued_position() {
    let (state, mut store) = staked(4);
    let mut overlay = state.overlay(
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    overlay
        .enqueue_exit(PendingExit::new(7, Hash384([0xee; 48])))
        .unwrap();
    let update = overlay.finish().unwrap();
    let queued = state.apply_to_memory_store(&mut store, &update).unwrap();

    assert_eq!(
        validate_queue(&queued, &store, PendingExitValidationLimits::default()),
        Err(PendingExitError::QueuedPositionMissing)
    );
}

#[test]
fn queue_validation_rejects_a_queue_height_that_differs_from_the_position() {
    let (state, mut store) = staked(4);
    let id = position_id(1);
    let exiting = request_exits(&state, &mut store, &[id], 7, false);
    let mut overlay = exiting.overlay(
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    overlay.enqueue_exit(PendingExit::new(8, id)).unwrap();
    let update = overlay.finish().unwrap();
    let queued = exiting.apply_to_memory_store(&mut store, &update).unwrap();

    assert_eq!(
        validate_queue(&queued, &store, PendingExitValidationLimits::default()),
        Err(PendingExitError::QueuedPositionMismatch)
    );
}

#[test]
fn queue_validation_rejects_a_duplicate_position_at_another_height() {
    let (state, mut store) = staked(4);
    let id = position_id(1);
    let exiting = request_exits(&state, &mut store, &[id], 7, true);
    let mut overlay = exiting.overlay(
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    overlay.enqueue_exit(PendingExit::new(8, id)).unwrap();
    let update = overlay.finish().unwrap();
    let duplicated = exiting.apply_to_memory_store(&mut store, &update).unwrap();

    assert_eq!(
        validate_queue(&duplicated, &store, PendingExitValidationLimits::default()),
        Err(PendingExitError::DuplicateQueuedPosition)
    );
}

#[test]
fn queue_validation_rejects_duplicate_supplied_positions() {
    let (state, store) = staked(1);
    let mut positions = state
        .position_records(store.position_reader(), WalkLimits::new(1_024, 64))
        .unwrap();
    positions.push(positions[0]);

    assert_eq!(
        state.pending_exits().validate_against_positions(
            store.pending_exit_reader(),
            &positions,
            PendingExitValidationLimits::default()
        ),
        Err(PendingExitError::DuplicatePositionRecord)
    );
}

#[test]
fn queue_validation_rejects_entries_beyond_its_fixed_bound() {
    let (state, mut store) = staked(4);
    let exiting = request_exits(
        &state,
        &mut store,
        &[position_id(1), position_id(2)],
        7,
        true,
    );

    assert_eq!(
        validate_queue(
            &exiting,
            &store,
            PendingExitValidationLimits::new(1_024, 1, 4)
        ),
        Err(PendingExitError::EntryLimit)
    );
}

#[test]
fn a_queue_entry_whose_position_never_moved_is_an_error_not_a_skip() {
    let (state, mut store) = staked(4);
    let id = position_id(2);

    let mut overlay = state.overlay(
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    overlay.enqueue_exit(PendingExit::new(3, id)).unwrap();
    let update = overlay.finish().unwrap();
    let orphaned = state.apply_to_memory_store(&mut store, &update).unwrap();

    assert_eq!(
        release(&orphaned, &store, u64::MAX),
        Err(StakeReleaseError::QueuedPositionMismatch)
    );
}

#[test]
fn a_queue_entry_for_an_unknown_position_is_an_error_not_a_skip() {
    let (state, mut store) = staked(4);

    let mut overlay = state.overlay(
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    overlay
        .enqueue_exit(PendingExit::new(3, Hash384([0xee; 48])))
        .unwrap();
    let update = overlay.finish().unwrap();
    let orphaned = state.apply_to_memory_store(&mut store, &update).unwrap();

    assert_eq!(
        release(&orphaned, &store, u64::MAX),
        Err(StakeReleaseError::QueuedPositionMissing)
    );
}

#[test]
fn a_queue_entry_at_the_wrong_height_is_an_error_not_a_skip() {
    let (state, mut store) = staked(4);
    let id = position_id(1);
    let exiting = request_exits(&state, &mut store, &[id], 7, false);

    let mut overlay = exiting.overlay(
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    overlay.enqueue_exit(PendingExit::new(9, id)).unwrap();
    let update = overlay.finish().unwrap();
    let skewed = exiting.apply_to_memory_store(&mut store, &update).unwrap();

    assert_eq!(
        release(&skewed, &store, u64::MAX),
        Err(StakeReleaseError::QueuedPositionMismatch)
    );
}

#[test]
fn a_position_without_a_queue_entry_is_never_released() {
    let (state, mut store) = staked(4);
    let id = position_id(1);
    let unqueued = request_exits(&state, &mut store, &[id], 7, false);

    assert_eq!(
        release(&unqueued, &store, u64::MAX).unwrap(),
        StakeReleaseTransition::NoChange,
        "an unqueued exit is never released"
    );
    assert_eq!(
        unqueued
            .position(store.position_reader(), id)
            .unwrap()
            .unwrap()
            .exit_request_height(),
        Some(7)
    );
}

#[test]
fn an_empty_queue_costs_one_head_read_and_changes_nothing() {
    let (state, store) = staked(64);
    assert!(state.pending_exits().is_empty());
    assert_eq!(
        release(&state, &store, u64::MAX).unwrap(),
        StakeReleaseTransition::NoChange
    );
}

#[test]
fn nothing_is_released_before_the_snapshot_source_reaches_the_request() {
    let (state, mut store) = staked(4);
    let exiting = request_exits(&state, &mut store, &[position_id(1)], 12, true);

    for source in [0_u64, 5, 11] {
        assert_eq!(
            release(&exiting, &store, source).unwrap(),
            StakeReleaseTransition::NoChange,
            "source {source} is before the request height"
        );
    }
    assert!(matches!(
        release(&exiting, &store, 12).unwrap(),
        StakeReleaseTransition::Applied(_)
    ));
}

#[test]
fn the_unbonding_clock_starts_at_the_request_and_waits_for_release() {
    let (state, mut store) = staked(4);
    let id = position_id(1);
    let request_height = 3_u64;
    let exiting = request_exits(&state, &mut store, &[id], request_height, true);

    let transition = release(&exiting, &store, request_height).unwrap();
    let update = transition.into_update().unwrap();
    let released = exiting.apply_to_memory_store(&mut store, &update).unwrap();

    let policy = profile().unbonding_policy();
    let position = released
        .position(store.position_reader(), id)
        .unwrap()
        .unwrap();
    assert_eq!(
        position.lifecycle(),
        StakePositionLifecycle::Unbonding(policy.schedule(request_height, request_height).unwrap())
    );
    assert!(position.is_withdrawable_at(request_height + policy.delay_finalized_cuts()));
    assert!(!position.is_withdrawable_at(request_height + policy.delay_finalized_cuts() - 1));
}

#[test]
fn many_requests_at_one_height_release_in_position_order() {
    let (state, mut store) = staked(16);
    let ids: Vec<Hash384> = (0..16_u16).map(position_id).collect();
    let exiting = request_exits(&state, &mut store, &ids, 5, true);

    let queued = exiting
        .pending_exits()
        .page(store.pending_exit_reader(), None, 32)
        .unwrap();
    let mut expected: Vec<Hash384> = ids.clone();
    expected.sort();
    assert_eq!(
        queued
            .iter()
            .map(|entry| entry.position_id())
            .collect::<Vec<_>>(),
        expected
    );
    for entry in &queued {
        assert_eq!(entry.exit_request_height(), 5);
    }
}

#[test]
fn a_second_exit_request_for_one_position_changes_nothing_and_adds_no_key() {
    let (state, mut store) = staked(4);
    let id = position_id(1);
    let first = request_exits(&state, &mut store, &[id], 7, true);

    let position = first
        .position(store.position_reader(), id)
        .unwrap()
        .unwrap();
    assert_eq!(
        position.lifecycle(),
        StakePositionLifecycle::ExitRequested {
            exit_request_height: 7
        }
    );

    assert_eq!(
        position.request_exit(position.position_nonce(), 9),
        Err(StakePositionError::NotBonded),
        "a second exit request is refused"
    );

    let mut overlay = first.overlay(
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    assert_eq!(
        overlay.enqueue_exit(PendingExit::new(7, id)),
        Err(PosStateError::PendingExit(PendingExitError::DuplicateExit)),
        "the same queue key cannot be added twice"
    );

    let queued = first
        .pending_exits()
        .page(store.pending_exit_reader(), None, 8)
        .unwrap();
    assert_eq!(queued, vec![PendingExit::new(7, id)]);
    assert!(
        queued
            .iter()
            .all(|entry| entry.position_id() == id && entry.exit_request_height() == 7),
        "one position never holds two queue keys at different heights"
    );
}
