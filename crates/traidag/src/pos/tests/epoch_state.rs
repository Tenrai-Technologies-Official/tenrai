use super::*;
use crate::test_support::attendance_for_snapshot_epoch_with_committees;
use crate::{
    ActiveCommittee, ActiveValidator, CommitteeLimits, FinalizedHead, ResolvedFinalizedState,
    StateCommitment, ValueRoot,
    patricia::{MapError, MapValue, MemoryNodeStore, NodeReader, StateMap},
};
use tenrai_primitives::{Hash384, MLDSA65_PUBLIC_KEY_BYTES, SpendLock};

#[path = "epoch_state/activation.rs"]
mod activation;
#[path = "epoch_state/records.rs"]
mod records;

struct CombinedReader<'a, Primary, Fallback> {
    primary: &'a Primary,
    fallback: &'a Fallback,
}

impl<Primary: NodeReader, Fallback: NodeReader> NodeReader
    for CombinedReader<'_, Primary, Fallback>
{
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        Ok(self.primary.read_node(id)?.or(self.fallback.read_node(id)?))
    }
}

fn profile() -> crate::ConsensusProfile {
    crate::cut::profile_tests::profile(CommitteeLimits {
        max_active_validators: 1,
        required_coverage_bps: 10_000,
    })
}

fn lock(marker: u8) -> SpendLock {
    SpendLock::key_mldsa65([marker; 40]).unwrap()
}

fn stake_state_with_last_heartbeat(last_heartbeat_epoch: u64) -> (PosState, PosMemoryNodeStore) {
    let state = PosState::empty();
    let position_id = Hash384([11; 48]);
    let mut store = PosMemoryNodeStore::default();
    let index_update = ValidatorPositionIndex::empty(Hash384([12; 48]))
        .insert(store.position_reader(), position_id, 1)
        .unwrap();
    let validator = ValidatorRecord::new_with_position_index(
        Hash384([12; 48]),
        lock(13),
        0,
        0,
        [14; MLDSA65_PUBLIC_KEY_BYTES],
        crate::test_support::validator_endpoint(14),
        position_id,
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
        lock(15),
        validator.validator_id(),
        validator.penalty_generation(),
        100,
        0,
        StakePositionKind::SelfBond,
        StakePositionLifecycle::Bonded,
    )
    .unwrap();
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
            Hash384([12; 48]),
            index_update,
        )]);
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();
    (state, store)
}

fn stake_state() -> (PosState, PosMemoryNodeStore) {
    stake_state_with_last_heartbeat(0)
}

fn committee_for_stake(
    profile: crate::ConsensusProfile,
    stake: &PosState,
    store: &PosMemoryNodeStore,
) -> ActiveCommittee {
    let (snapshot, members) = EpochSnapshot::derive_genesis(
        profile,
        stake,
        store.validator_reader(),
        store.position_reader(),
    )
    .unwrap();
    ActiveCommittee::resolve(
        profile.execution_rules().chain_id(),
        profile.execution_rules().protocol_version(),
        *snapshot.committee(),
        &members,
        profile.committee_limits(),
    )
    .unwrap()
}

fn commitment(
    profile: crate::ConsensusProfile,
    height: u64,
    stake: &PosState,
    epoch_state_root: Hash384,
    marker: u8,
) -> StateCommitment {
    StateCommitment::new(
        profile.execution_rules().protocol_version(),
        height,
        ValueRoot::new(Hash384([marker; 48]), 0),
        Hash384([marker.wrapping_add(1); 48]),
        crate::AvailabilityQueue::empty_root(),
        Hash384([marker.wrapping_add(2); 48]),
        stake.validator_registry_root(),
        Hash384([marker.wrapping_add(8); 48]),
        stake.stake_state_root(),
        stake.pending_exit_root(),
        Hash384([marker.wrapping_add(3); 48]),
        epoch_state_root,
        Hash384([marker.wrapping_add(4); 48]),
        Hash384([marker.wrapping_add(9); 48]),
        Hash384([marker.wrapping_add(5); 48]),
        Hash384([marker.wrapping_add(6); 48]),
        Hash384([marker.wrapping_add(7); 48]),
        profile.params_hash(),
    )
}

fn commitment_with_attendance(
    profile: crate::ConsensusProfile,
    height: u64,
    stake: &PosState,
    epoch_state_root: Hash384,
    marker: u8,
    attendance_root: Hash384,
) -> StateCommitment {
    commitment(profile, height, stake, epoch_state_root, marker)
        .with_attendance_root(attendance_root)
}

fn resolved(
    profile: crate::ConsensusProfile,
    state: StateCommitment,
    cut_marker: u8,
) -> ResolvedFinalizedState {
    let rules = profile.execution_rules();
    let head = FinalizedHead::test_head(
        rules.chain_id(),
        rules.protocol_version(),
        state.height(),
        Hash384([cut_marker; 48]),
        state.root(),
        Hash384([cut_marker.wrapping_add(1); 48]),
        profile.params_hash(),
    );
    ResolvedFinalizedState::new(profile.into(), head, state).unwrap()
}

#[path = "epoch_boundary.rs"]
mod boundary;
