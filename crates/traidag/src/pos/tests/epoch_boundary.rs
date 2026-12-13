use super::*;

#[path = "epoch_boundary/extension.rs"]
mod extension;
#[path = "epoch_boundary/successor.rs"]
mod successor;

fn stake_state_with(members: u8, valid_self_bond: bool) -> (PosState, PosMemoryNodeStore) {
    stake_state_with_heartbeat(u16::from(members), valid_self_bond, 0)
}

fn stake_state_with_heartbeat(
    members: u16,
    valid_self_bond: bool,
    last_heartbeat_epoch: u64,
) -> (PosState, PosMemoryNodeStore) {
    let state = PosState::empty();
    let mut store = PosMemoryNodeStore::default();
    let mut overlay = state.overlay(
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    let mut index_updates = Vec::with_capacity(usize::from(members));
    for index in 0..members {
        let member = u8::try_from(index).unwrap();
        let identifier = |base: u8| {
            let mut id = Hash384([base.wrapping_add(member); 48]);
            id.0[0] = base;
            id
        };
        let position_id = identifier(100);
        let validator_id = identifier(120);
        let mut public_key = [160u8.wrapping_add(member); MLDSA65_PUBLIC_KEY_BYTES];
        public_key[0] = 160;
        let index_update = ValidatorPositionIndex::empty(validator_id)
            .insert(store.position_reader(), position_id, 1)
            .unwrap();
        let validator = ValidatorRecord::new_with_position_index(
            validator_id,
            lock(140u8.wrapping_add(member)),
            0,
            0,
            public_key,
            crate::test_support::validator_endpoint(160u8.wrapping_add(member)),
            if valid_self_bond {
                position_id
            } else {
                identifier(200)
            },
            index_update.root(),
            ValidatorLifecycle::Eligible,
            0,
            None,
        )
        .unwrap()
        .with_last_heartbeat_epoch(last_heartbeat_epoch);
        let position = StakePositionRecord::new(
            position_id,
            validator.owner_lock(),
            lock(180u8.wrapping_add(member)),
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
        index_updates.push(ValidatorPositionIndexUpdate::new(
            validator_id,
            index_update,
        ));
    }
    let update = overlay
        .finish()
        .unwrap()
        .with_validator_position_updates(index_updates);
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();
    (state, store)
}

fn seated_state(
    profile: crate::ConsensusProfile,
) -> (EpochState, MemoryNodeStore, PosState, PosMemoryNodeStore) {
    initialize_epoch(profile, stake_state())
}

fn initialize_epoch(
    profile: crate::ConsensusProfile,
    (stake, stake_store): (PosState, PosMemoryNodeStore),
) -> (EpochState, MemoryNodeStore, PosState, PosMemoryNodeStore) {
    let (genesis, _genesis_members) = EpochSnapshot::derive_genesis(
        profile,
        &stake,
        stake_store.validator_reader(),
        stake_store.position_reader(),
    )
    .unwrap();
    let state = EpochState::empty();
    let mut epoch_store = MemoryNodeStore::default();
    let mut overlay = state.overlay(profile.into(), &epoch_store);
    overlay.insert(genesis).unwrap();
    let update = overlay.finish().unwrap();
    let state = state
        .apply_to_memory_store(&mut epoch_store, &update)
        .unwrap();
    (state, epoch_store, stake, stake_store)
}

#[derive(Clone, Copy)]
struct Successor<'a> {
    stake: &'a PosState,
    store: &'a PosMemoryNodeStore,
    attendance: &'a ActiveCommittee,
}

fn advance_boundary_update(
    profile: crate::ConsensusProfile,
    state: &EpochState,
    epoch_store: &mut MemoryNodeStore,
    successor: Successor<'_>,
    next_epoch: u64,
    marker: u8,
) -> Result<(EpochState, EpochStateUpdate), EpochStateError> {
    let boundary_height = profile
        .epoch_rules()
        .snapshot_source_height(next_epoch)
        .unwrap();
    let (attendance, attendance_reader) = attendance_for_snapshot_epoch_with_committees(
        next_epoch,
        successor.attendance,
        successor.attendance,
    );
    let source = resolved(
        profile,
        commitment_with_attendance(
            profile,
            boundary_height,
            successor.stake,
            state.root(),
            marker,
            attendance.root(),
        ),
        marker.wrapping_add(1),
    );
    let reader = CombinedReader {
        primary: &*epoch_store,
        fallback: &attendance_reader,
    };
    let update = state.advance(
        profile.into(),
        source,
        successor.stake,
        &reader,
        successor.store.validator_reader(),
        successor.store.position_reader(),
    )?;
    let applied = state.apply_to_memory_store(epoch_store, &update)?;
    Ok((applied, update))
}
