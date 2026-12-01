use super::*;
use crate::patricia::{
    MapError, MapValue, MemoryNodeStore, StateMap, ValidationLimits, WalkLimits,
};
use tenrai_primitives::{Hash384, MLDSA65_PUBLIC_KEY_BYTES, SpendLock};

fn lock(marker: u8) -> SpendLock {
    SpendLock::key_mldsa65([marker; 40]).unwrap()
}

fn validator() -> ValidatorRecord {
    ValidatorRecord::new(
        Hash384([1; 48]),
        lock(2),
        3,
        4,
        [5; MLDSA65_PUBLIC_KEY_BYTES],
        crate::test_support::validator_endpoint(5),
        Hash384([6; 48]),
        ValidatorLifecycle::Eligible,
        0,
        None,
    )
    .unwrap()
}

fn position() -> StakePositionRecord {
    StakePositionRecord::new(
        Hash384([6; 48]),
        lock(2),
        lock(7),
        Hash384([1; 48]),
        0,
        50_000,
        8,
        StakePositionKind::SelfBond,
        StakePositionLifecycle::Bonded,
    )
    .unwrap()
}

fn indexed_validator(
    record: ValidatorRecord,
    store: &PosMemoryNodeStore,
) -> (ValidatorRecord, ValidatorPositionIndexUpdate) {
    let index_update = ValidatorPositionIndex::empty(record.validator_id())
        .insert(store.position_reader(), record.self_bond_position_id(), 1)
        .unwrap();
    let indexed = ValidatorRecord::new_with_position_index(
        record.validator_id(),
        record.owner_lock(),
        record.owner_nonce(),
        record.consensus_key_version(),
        *record.consensus_public_key(),
        record.endpoint().clone(),
        record.self_bond_position_id(),
        index_update.root(),
        record.lifecycle(),
        record.penalty_generation(),
        record.pending_consensus_key().cloned(),
    )
    .unwrap();
    (
        indexed,
        ValidatorPositionIndexUpdate::new(record.validator_id(), index_update),
    )
}

#[test]
fn authenticated_pos_state_commits_validator_and_principal() {
    let state = PosState::empty();
    let mut store = PosMemoryNodeStore::default();
    let validator = validator();
    let position = position();
    let (validator, index_update) = indexed_validator(validator, &store);

    let mut overlay = state.overlay(
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    overlay.insert_validator(validator.clone()).unwrap();
    overlay
        .insert_position(
            position,
            tenrai_primitives::params::staking::MAX_STAKE_POSITIONS,
        )
        .unwrap();
    let update = overlay
        .finish()
        .unwrap()
        .with_validator_position_updates(vec![index_update]);

    assert_eq!(
        update.validator_base_root(),
        state.validator_registry_root()
    );
    assert_eq!(update.stake_base_root(), state.stake_state_root());
    let next = state.apply_to_memory_store(&mut store, &update).unwrap();

    assert_ne!(
        next.validator_registry_root(),
        state.validator_registry_root()
    );
    assert_ne!(next.stake_state_root(), state.stake_state_root());
    assert_eq!(
        next.validator(store.validator_reader(), validator.validator_id()),
        Ok(Some(validator))
    );
    assert_eq!(
        next.position(store.position_reader(), position.position_id()),
        Ok(Some(position))
    );
    assert_eq!(next.validator_count(store.validator_reader()), Ok(1));
    assert_eq!(next.position_count(store.position_reader()), Ok(1));
    assert_eq!(next.stake_principal(store.position_reader()), Ok(50_000));
    assert!(store.validator_node_count() > 0);
    assert!(store.position_node_count() > 0);
    assert_eq!(
        next.validate_structure(
            store.validator_reader(),
            store.position_reader(),
            store.pending_exit_reader(),
            ValidationLimits::default(),
        ),
        Ok(())
    );
}

#[test]
fn unbonding_principal_tracks_release_detachment_and_withdrawal() {
    let mut state = PosState::empty();
    let mut store = PosMemoryNodeStore::default();
    let held = position();
    let stake = StakePositionRecord::new(
        Hash384([19; 48]),
        lock(2),
        lock(7),
        Hash384([1; 48]),
        0,
        5_600,
        1,
        StakePositionKind::Delegated,
        StakePositionLifecycle::Bonded,
    )
    .unwrap();
    let exit = stake.request_exit(stake.position_nonce(), 2).unwrap();
    let policy = UnbondingPolicy::new(10, 1).unwrap();
    let released = exit.release(2, 4, policy).unwrap().unwrap();
    let detached = released.detach_from_validator(12).unwrap();
    let limits = WalkLimits::new(64, 2);
    let mut previous_unbonding = 0;
    for (index, (position, expected)) in [
        (Some(stake), 0),
        (Some(exit), 0),
        (Some(released), 5_600),
        (Some(detached), 5_600),
        (None, 0),
    ]
    .into_iter()
    .enumerate()
    {
        let previous = (state.stake_state_root(), previous_unbonding);
        let mut overlay = state.overlay(
            store.validator_reader(),
            store.position_reader(),
            store.pending_exit_reader(),
        );
        match position {
            Some(record) if index == 0 => {
                overlay.insert_position(held, 2).unwrap();
                overlay.insert_position(record, 2).unwrap();
            }
            Some(record) => {
                overlay.replace_position(record).unwrap();
            }
            None => {
                overlay.remove_position(stake.position_id()).unwrap();
            }
        }
        let update = overlay.finish().unwrap();
        state = state.apply_to_memory_store(&mut store, &update).unwrap();
        let reader = store.position_reader();
        for previous in [None, Some(previous), Some((Hash384([255; 48]), 0))] {
            assert_eq!(
                state.unbonding_principal(reader, limits, previous),
                Ok(expected)
            );
        }
        assert_eq!(
            state.unbonding_principal(
                reader,
                WalkLimits::new(0, 0),
                Some((state.stake_state_root(), expected)),
            ),
            Ok(expected)
        );
        let total = state.stake_principal(reader).unwrap();
        assert_eq!(
            total,
            held.principal_atoms() + position.map_or(0, |p| p.principal_atoms())
        );
        assert_eq!(
            total - expected,
            held.principal_atoms()
                + position
                    .filter(|record| record.principal_is_bonded())
                    .map_or(0, |p| p.principal_atoms())
        );
        previous_unbonding = expected;
    }
}

#[test]
fn empty_pos_state_has_no_position_counter() {
    let state = PosState::empty();
    let store = PosMemoryNodeStore::default();

    assert_eq!(state.position_count(store.position_reader()), Ok(0));
    assert_eq!(
        state.position_records(store.position_reader(), WalkLimits::new(16, 1)),
        Ok(Vec::<StakePositionRecord>::new())
    );
}

#[test]
fn position_counter_does_not_consume_position_walk_capacity() {
    let state = PosState::empty();
    let mut store = PosMemoryNodeStore::default();
    let first = position();
    let second = StakePositionRecord::new(
        Hash384([9; 48]),
        lock(2),
        lock(7),
        Hash384([1; 48]),
        0,
        7,
        0,
        StakePositionKind::Delegated,
        StakePositionLifecycle::Bonded,
    )
    .unwrap();
    let first_id = first.position_id();
    let second_id = second.position_id();

    let mut overlay = state.overlay(
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    overlay.insert_position(first, 2).unwrap();
    overlay.insert_position(second, 2).unwrap();
    let update = overlay.finish().unwrap();
    let next = state.apply_to_memory_store(&mut store, &update).unwrap();

    let records = next
        .position_records(store.position_reader(), WalkLimits::new(64, 2))
        .unwrap();
    assert_eq!(records.len(), 2);
    assert!(
        records
            .iter()
            .any(|record| record.position_id() == first_id)
    );
    assert!(
        records
            .iter()
            .any(|record| record.position_id() == second_id)
    );
    assert_eq!(next.position_count(store.position_reader()), Ok(2));
    assert_eq!(next.stake_principal(store.position_reader()), Ok(50_007));
}

#[test]
fn a_position_root_without_its_counter_fails_closed() {
    let positions = StateMap::new(crate::patricia::maps::STAKE_STATE_MAP);
    let mut store = MemoryNodeStore::default();
    let update = positions
        .insert(&store, [0x42; 48], MapValue::new(vec![1], 0))
        .unwrap();
    let without_counter = positions.apply(&update).unwrap();
    store.apply(&positions, update).unwrap();
    let state = PosState::from_roots(
        StateMap::new(crate::patricia::maps::VALIDATOR_REGISTRY_MAP).root(),
        without_counter.root(),
        PendingExitQueue::empty().root(),
    )
    .unwrap();

    assert_eq!(
        state.position_count(&store),
        Err(PosStateError::PositionCountMissing)
    );
}

#[test]
fn staged_pos_state_rejects_duplicate_ids() {
    let state = PosState::empty();
    let store = PosMemoryNodeStore::default();
    let validator = validator();
    let position = position();
    let mut overlay = state.overlay(
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );

    overlay.insert_validator(validator.clone()).unwrap();
    assert_eq!(
        overlay.insert_validator(validator),
        Err(PosStateError::StateMap(MapError::DuplicateKey))
    );
    overlay
        .insert_position(
            position,
            tenrai_primitives::params::staking::MAX_STAKE_POSITIONS,
        )
        .unwrap();
    assert_eq!(
        overlay.insert_position(
            position,
            tenrai_primitives::params::staking::MAX_STAKE_POSITIONS,
        ),
        Err(PosStateError::StateMap(MapError::DuplicateKey))
    );
}

#[test]
fn stale_pos_update_cannot_mutate_the_memory_store() {
    let state = PosState::empty();
    let mut store = PosMemoryNodeStore::default();
    let mut overlay = state.overlay(
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    let validator = validator();
    let position = position();
    let (validator, index_update) = indexed_validator(validator, &store);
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
        .with_validator_position_updates(vec![index_update]);
    let next = state.apply_to_memory_store(&mut store, &update).unwrap();
    let before = store.clone();

    assert_eq!(
        next.apply_to_memory_store(&mut store, &update),
        Err(PosStateError::StateMap(MapError::StaleUpdate))
    );
    assert_eq!(store, before);
}

#[test]
fn generic_unbonding_cannot_outlive_a_missing_validator() {
    let state = PosState::empty();
    let mut store = PosMemoryNodeStore::default();
    let position = StakePositionRecord::new(
        Hash384([8; 48]),
        lock(9),
        lock(10),
        Hash384([11; 48]),
        0,
        50_000,
        0,
        StakePositionKind::Delegated,
        StakePositionLifecycle::Unbonding(
            UnbondingPolicy::new(2, 1).unwrap().schedule(1, 1).unwrap(),
        ),
    )
    .unwrap();
    let mut overlay = state.overlay(
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    overlay
        .insert_position(
            position,
            tenrai_primitives::params::staking::MAX_STAKE_POSITIONS,
        )
        .unwrap();
    let update = overlay.finish().unwrap();
    let next = state.apply_to_memory_store(&mut store, &update).unwrap();

    assert_eq!(
        next.validate_structure(
            store.validator_reader(),
            store.position_reader(),
            store.pending_exit_reader(),
            ValidationLimits::default(),
        ),
        Err(PosStateError::ValidatorPositionIndexMembership)
    );
}

fn index_with(positions: &[Hash384]) -> (ValidatorRecord, crate::patricia::MemoryNodeStore) {
    let mut nodes = crate::patricia::MemoryNodeStore::default();
    let base = validator();
    let mut record: Option<ValidatorRecord> = None;
    let mut root = None;
    for position_id in positions {
        let index = root.map_or_else(
            || ValidatorPositionIndex::empty(base.validator_id()),
            |root| ValidatorPositionIndex::from_root(base.validator_id(), root),
        );
        let update = ValidatorPositionIndexUpdate::new(
            base.validator_id(),
            index.insert(&nodes, *position_id, 256).unwrap(),
        );
        update.apply_to_memory_store(&mut nodes).unwrap();
        root = Some(update.root());
        record = Some(match record {
            None => ValidatorRecord::new_with_position_index(
                base.validator_id(),
                base.owner_lock(),
                base.owner_nonce(),
                base.consensus_key_version(),
                *base.consensus_public_key(),
                base.endpoint().clone(),
                base.self_bond_position_id(),
                update.root(),
                base.lifecycle(),
                base.penalty_generation(),
                None,
            )
            .unwrap(),
            Some(record) => record.add_live_position(update.root(), 256).unwrap(),
        });
    }
    (record.unwrap(), nodes)
}

#[test]
fn a_validator_lists_its_live_positions_in_identifier_order() {
    let (record, nodes) = index_with(&[Hash384([6; 48]), Hash384([9; 48]), Hash384([3; 48])]);
    assert_eq!(record.live_position_count(), 3);
    assert_eq!(
        PosState::validator_position_ids(&nodes, &record, 256),
        Ok(vec![Hash384([3; 48]), Hash384([6; 48]), Hash384([9; 48])])
    );
    assert!(PosState::validator_position_ids(&nodes, &record, 2).is_err());

    let miscounted = ValidatorRecord::new_with_position_index(
        record.validator_id(),
        record.owner_lock(),
        record.owner_nonce(),
        record.consensus_key_version(),
        *record.consensus_public_key(),
        record.endpoint().clone(),
        record.self_bond_position_id(),
        record.live_position_index_root(),
        record.lifecycle(),
        record.penalty_generation(),
        None,
    )
    .unwrap();
    assert_eq!(
        PosState::validator_position_ids(&nodes, &miscounted, 256),
        Err(PosStateError::ValidatorPositionIndexCount)
    );
}
