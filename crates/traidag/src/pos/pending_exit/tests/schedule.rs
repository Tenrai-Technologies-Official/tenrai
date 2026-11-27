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
fn the_backlog_drains_across_ordinary_cuts_and_then_stops() {
    let (state, mut store) = staked(64);
    let ids: Vec<Hash384> = (0..64_u16).map(position_id).collect();
    let mut current = request_exits(&state, &mut store, &ids, 2, true);

    let budget = usize::try_from(
        profile()
            .epoch_snapshot_limits()
            .max_stake_releases_per_cut(),
    )
    .unwrap();
    let mut released = 0_usize;
    let mut cuts = 0_u64;
    while released < ids.len() {
        let transition = release(&current, &store, 2).unwrap();
        let StakeReleaseTransition::Applied(applied) = transition else {
            panic!("the backlog must keep draining while entries remain eligible");
        };
        let count = applied.released_position_count() as usize;
        assert!(count <= budget);
        released += count;
        let update = applied.into_state_update();
        current = current.apply_to_memory_store(&mut store, &update).unwrap();
        cuts += 1;
        assert!(cuts < 128, "the backlog must terminate");
    }

    assert_eq!(released, ids.len());
    assert!(current.pending_exits().is_empty());
    assert_eq!(
        release(&current, &store, u64::MAX).unwrap(),
        StakeReleaseTransition::NoChange,
        "a drained queue stops releasing"
    );
    for id in ids {
        let position = current
            .position(store.position_reader(), id)
            .unwrap()
            .unwrap();
        assert!(!position.principal_is_bonded());
    }
}

#[test]
fn replaying_a_release_against_the_same_state_is_deterministic() {
    let (state, mut store) = staked(8);
    let ids: Vec<Hash384> = (0..8_u16).map(position_id).collect();
    let exiting = request_exits(&state, &mut store, &ids, 1, true);

    let first = release(&exiting, &store, 1).unwrap();
    let second = release(&exiting, &store, 1).unwrap();
    assert_eq!(
        first.released_position_count(),
        second.released_position_count()
    );
    assert_eq!(
        first.update().unwrap().stake_root(),
        second.update().unwrap().stake_root()
    );
    assert_eq!(
        first.update().unwrap().pending_exit_root(),
        second.update().unwrap().pending_exit_root()
    );

    let update = first.into_update().unwrap();
    let released = exiting.apply_to_memory_store(&mut store, &update).unwrap();
    assert_eq!(
        release(&released, &store, 1).unwrap(),
        StakeReleaseTransition::NoChange,
        "a replay after the release landed must release nothing"
    );
}

#[test]
fn an_extension_does_not_move_the_source_height_so_nothing_drains() {
    let (state, mut store) = staked(8);
    let exiting = request_exits(&state, &mut store, &[position_id(1)], 30, true);

    for extension in 0..5_u64 {
        assert_eq!(
            release(&exiting, &store, 20).unwrap(),
            StakeReleaseTransition::NoChange,
            "extension {extension} keeps the same snapshot source height"
        );
    }
    assert!(matches!(
        release(&exiting, &store, 30).unwrap(),
        StakeReleaseTransition::Applied(_)
    ));
}

#[test]
fn the_queue_root_is_part_of_the_state_and_survives_a_reload() {
    let (state, mut store) = staked(8);
    let exiting = request_exits(&state, &mut store, &[position_id(3)], 6, true);

    let reloaded = PosState::from_roots(
        exiting.validator_registry_root(),
        exiting.stake_state_root(),
        exiting.pending_exit_root(),
    )
    .unwrap();
    assert_eq!(reloaded.pending_exit_root(), exiting.pending_exit_root());
    assert_eq!(
        reloaded
            .pending_exits()
            .head(store.pending_exit_reader())
            .unwrap(),
        Some(PendingExit::new(6, position_id(3)))
    );
}

#[test]
#[ignore = "local pending-exit backlog cost probe"]
fn pending_exit_backlog_cost_probe() {
    use std::time::Instant;

    for population in [1_u16, 256, 4_096] {
        let (state, mut store) = staked(population);
        let ids: Vec<Hash384> = (0..population).map(position_id).collect();
        let started = Instant::now();
        let exiting = request_exits(&state, &mut store, &ids, 1, true);
        let enqueue = started.elapsed();

        let started = Instant::now();
        let idle = release(&exiting, &store, 0).unwrap();
        let idle_cost = started.elapsed();
        assert_eq!(idle, StakeReleaseTransition::NoChange);

        let started = Instant::now();
        let transition = release(&exiting, &store, 1).unwrap();
        let drain = started.elapsed();

        eprintln!(
            "{population:>5} queued | enqueue {enqueue:>10.1?} | idle cut {idle_cost:>9.1?} \
             | one release cut {drain:>10.1?} ({} released)",
            transition.released_position_count()
        );
    }
}

#[test]
fn an_exit_requested_in_a_cut_is_already_queued_when_that_cut_services_the_queue() {
    let (state, mut store) = staked(4);
    let id = position_id(1);
    let height = 30_u64;
    let exiting = request_exits(&state, &mut store, &[id], height, true);

    assert_eq!(
        exiting
            .pending_exits()
            .head(store.pending_exit_reader())
            .unwrap(),
        Some(PendingExit::new(height, id)),
        "the request is visible in its own cut"
    );
}

#[test]
fn a_same_height_snapshot_source_releases_but_an_earlier_one_does_not() {
    let (state, mut store) = staked(4);
    let id = position_id(1);
    let height = 30_u64;
    let exiting = request_exits(&state, &mut store, &[id], height, true);

    assert_eq!(
        release(&exiting, &store, height - 1).unwrap(),
        StakeReleaseTransition::NoChange,
        "a snapshot sourced before the request still carries this weight"
    );
    assert!(
        matches!(
            release(&exiting, &store, height).unwrap(),
            StakeReleaseTransition::Applied(_)
        ),
        "a snapshot sourced at the request height already excludes the position"
    );
}

#[test]
fn the_active_snapshot_during_a_cut_is_always_sourced_at_least_two_cuts_earlier() {
    let rules = profile().epoch_rules();
    for epoch in 1..64_u64 {
        let source = rules.snapshot_source_height(epoch).unwrap();
        let activation = source + 2;
        assert!(
            rules.is_epoch_activation_boundary(activation),
            "a snapshot sourced at {source} first becomes active at {activation}"
        );
        assert_eq!(rules.epoch_at_finalized_height(activation), epoch);
        assert!(
            !rules.is_epoch_activation_boundary(activation - 1)
                || rules.epoch_at_finalized_height(activation - 1) != epoch
        );
    }

    let requested_at = 100_u64;
    assert!(
        profile()
            .epoch_rules()
            .snapshot_source_height(
                profile()
                    .epoch_rules()
                    .epoch_at_finalized_height(requested_at)
            )
            .map(|source| source < requested_at)
            .unwrap_or(true),
        "an exit requested at H is not released in the cut at H"
    );
}
