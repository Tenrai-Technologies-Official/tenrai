use super::super::PosMemoryNodeStore;
use super::*;
use crate::patricia::MemoryNodeStore;
use crate::pos::{ValidatorPositionIndex, ValidatorPositionIndexUpdate};
use crate::{
    ActiveCommittee, ActiveValidator, CommitteeLimits, CutCommitment, EpochSnapshot,
    EpochSnapshotOrigin, FinalizedHead, ResolvedFinalizedState, StakePositionKind,
    StakePositionLifecycle, StakePositionRecord, StateCommitment, ValidatorLifecycle,
    ValidatorRecord, ValueRoot, no_transition_id,
};
use tenrai_primitives::{Hash384, MLDSA65_PUBLIC_KEY_BYTES, SpendLock};

fn profile() -> crate::ConsensusProfile {
    crate::cut::profile_tests::profile(CommitteeLimits {
        max_active_validators: 1,
        required_coverage_bps: 10_000,
    })
}

fn lock(marker: u8) -> SpendLock {
    SpendLock::key_mldsa65([marker; 40]).unwrap()
}

fn validator(marker: u8, key: [u8; MLDSA65_PUBLIC_KEY_BYTES]) -> ValidatorRecord {
    ValidatorRecord::new(
        Hash384([marker; 48]),
        lock(marker.wrapping_add(1)),
        9,
        3,
        key,
        crate::test_support::validator_endpoint(key[0]),
        Hash384([marker.wrapping_add(2); 48]),
        ValidatorLifecycle::Eligible,
        0,
        None,
    )
    .unwrap()
}

fn state_with_validator(record: ValidatorRecord) -> (PosState, PosMemoryNodeStore) {
    let state = PosState::empty();
    let mut store = PosMemoryNodeStore::default();
    let index_update = ValidatorPositionIndex::empty(record.validator_id())
        .insert(store.position_reader(), record.self_bond_position_id(), 1)
        .unwrap();
    let record = ValidatorRecord::new_with_position_index(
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
    let position = StakePositionRecord::new(
        record.self_bond_position_id(),
        record.owner_lock(),
        lock(91),
        record.validator_id(),
        record.penalty_generation(),
        100,
        0,
        StakePositionKind::SelfBond,
        StakePositionLifecycle::Bonded,
    )
    .unwrap();
    let validator_id = record.validator_id();
    let mut overlay = state.overlay(
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    overlay.insert_validator(record).unwrap();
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

fn committee(
    profile: crate::ConsensusProfile,
    validator_id: Hash384,
    key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
) -> ActiveCommittee {
    ActiveCommittee::new(
        profile.execution_rules().chain_id(),
        profile.execution_rules().protocol_version(),
        100,
        vec![ActiveValidator {
            validator_id,
            consensus_public_key: key,
            endpoint: crate::test_support::validator_endpoint(key[0]),
            weight: 100,
        }],
        profile.committee_limits(),
    )
    .unwrap()
}

fn epoch_state_with_snapshot(
    profile: crate::ConsensusProfile,
    snapshot: EpochSnapshot,
) -> (EpochState, MemoryNodeStore) {
    epoch_state_with_snapshots(profile, [snapshot])
}

fn epoch_state_with_snapshots(
    profile: crate::ConsensusProfile,
    snapshots: impl IntoIterator<Item = EpochSnapshot>,
) -> (EpochState, MemoryNodeStore) {
    let state = EpochState::empty();
    let mut store = MemoryNodeStore::default();
    let mut overlay = state.overlay(profile.into(), &store);
    for snapshot in snapshots {
        overlay.insert(snapshot).unwrap();
    }
    let update = overlay.finish().unwrap();
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();
    (state, store)
}

fn commitment(
    profile: crate::ConsensusProfile,
    height: u64,
    stake: &PosState,
    priority_root: Hash384,
    epoch_state_root: Hash384,
    marker: u8,
) -> StateCommitment {
    StateCommitment::new(
        profile.execution_rules().protocol_version(),
        height,
        ValueRoot::new(Hash384([marker; 48]), 1),
        Hash384([marker.wrapping_add(1); 48]),
        crate::AvailabilityQueue::empty_root(),
        Hash384([marker.wrapping_add(2); 48]),
        stake.validator_registry_root(),
        Hash384([marker.wrapping_add(3); 48]),
        stake.stake_state_root(),
        stake.pending_exit_root(),
        priority_root,
        epoch_state_root,
        Hash384([marker.wrapping_add(4); 48]),
        Hash384([marker.wrapping_add(8); 48]),
        Hash384([marker.wrapping_add(5); 48]),
        Hash384([marker.wrapping_add(6); 48]),
        Hash384([marker.wrapping_add(7); 48]),
        profile.params_hash(),
    )
}

fn predecessor(
    profile: crate::ConsensusProfile,
    state: StateCommitment,
    committee: &ActiveCommittee,
    marker: u8,
) -> ResolvedFinalizedState {
    let rules = profile.execution_rules();
    ResolvedFinalizedState::new(
        profile.into(),
        FinalizedHead::test_head(
            rules.chain_id(),
            rules.protocol_version(),
            state.height(),
            Hash384([marker; 48]),
            state.root(),
            committee.validator_set_id(),
            profile.params_hash(),
        ),
        state,
    )
    .unwrap()
}

fn candidate(
    profile: crate::ConsensusProfile,
    predecessor: ResolvedFinalizedState,
    incoming: &ActiveCommittee,
    state: StateCommitment,
) -> CutCandidate {
    let previous = predecessor.head();
    CutCandidate::new(
        CutCommitment::new(
            previous.chain_id(),
            previous.protocol_version(),
            state.height(),
            previous.pacing_slot() + 1,
            previous.cut_id(),
            Hash384([61; 48]),
            Hash384([62; 48]),
            state.root(),
            incoming.validator_set_id(),
            profile.params_hash(),
            no_transition_id(),
            Hash384([63; 48]),
            Hash384([64; 48]),
            crate::ParentPrecommitReceipt::not_sampled().id(),
        ),
        state,
    )
    .unwrap()
}

struct NormalFixture {
    profile: crate::ConsensusProfile,
    stake: PosState,
    stake_store: PosMemoryNodeStore,
    epoch_state: EpochState,
    epoch_store: MemoryNodeStore,
    committee: ActiveCommittee,
    priority: ProposerPriorityState,
    predecessor: ResolvedFinalizedState,
    candidate: CutCandidate,
}

fn normal_fixture() -> NormalFixture {
    let profile = profile();
    let record = validator(10, [11; MLDSA65_PUBLIC_KEY_BYTES]);
    let (stake, stake_store) = state_with_validator(record);
    let (snapshot, members) = EpochSnapshot::derive_genesis(
        profile,
        &stake,
        stake_store.validator_reader(),
        stake_store.position_reader(),
    )
    .unwrap();
    let committee = snapshot
        .resolve_committee(profile.into(), &members)
        .unwrap();
    let (epoch_state, epoch_store) = epoch_state_with_snapshot(profile, snapshot);
    let priority = ProposerPriorityState::for_activated_committee(&committee).unwrap();
    let predecessor_state = commitment(profile, 0, &stake, priority.root(), epoch_state.root(), 20);
    let predecessor = predecessor(profile, predecessor_state, &committee, 21);
    let epoch_update = epoch_state
        .advance(
            profile.into(),
            predecessor,
            &stake,
            &epoch_store,
            stake_store.validator_reader(),
            stake_store.position_reader(),
        )
        .unwrap();
    let next_priority = priority.advance(&committee).unwrap();
    let candidate_state = commitment(
        profile,
        1,
        &stake,
        next_priority.next().root(),
        epoch_update.root(),
        30,
    );
    let candidate = candidate(profile, predecessor, &committee, candidate_state);

    NormalFixture {
        profile,
        stake,
        stake_store,
        epoch_state,
        epoch_store,
        committee,
        priority,
        predecessor,
        candidate,
    }
}

#[test]
fn normal_cut_prepares_one_canonical_priority_write() {
    let fixture = normal_fixture();
    let expected_epoch = fixture
        .epoch_state
        .advance(
            fixture.profile.into(),
            fixture.predecessor,
            &fixture.stake,
            &fixture.epoch_store,
            fixture.stake_store.validator_reader(),
            fixture.stake_store.position_reader(),
        )
        .unwrap();
    let expected_priority = fixture.priority.advance(&fixture.committee).unwrap();

    let prepared = PreparedPosFinalization::prepare(PosFinalizationInput {
        rules: fixture.profile.into(),
        predecessor: fixture.predecessor,
        candidate: fixture.candidate,
        predecessor_epoch_state: &fixture.epoch_state,
        predecessor_stake: &fixture.stake,
        post_validator_update_stake: &fixture.stake,
        predecessor_priority: &fixture.priority,
        outgoing_committee: &fixture.committee,
        incoming_committee: &fixture.committee,
        epoch_reader: &fixture.epoch_store,
        predecessor_validator_reader: fixture.stake_store.validator_reader(),
        predecessor_position_reader: fixture.stake_store.position_reader(),
        post_validator_update_validator_reader: fixture.stake_store.validator_reader(),
        post_validator_update_position_reader: fixture.stake_store.position_reader(),
        post_validator_update_pending_exit_reader: fixture.stake_store.pending_exit_reader(),
    })
    .unwrap();

    assert_eq!(prepared.epoch_state_update(), &expected_epoch);
    assert_eq!(prepared.priority().leader(), expected_priority.leader());
    assert_eq!(prepared.priority().successor(), expected_priority.next());
    assert_eq!(
        prepared.priority_write().root(),
        expected_priority.next().root()
    );
    assert_eq!(
        prepared.priority_write().value(),
        expected_priority.next().to_bytes()
    );
    assert_eq!(
        prepared.priority_write().decode(&fixture.committee),
        Ok(expected_priority.into_next())
    );
}

#[test]
fn snapshot_freeze_cut_uses_the_predecessor_epoch_snapshot() {
    let profile = profile();
    let rules = profile.epoch_rules();
    let boundary = rules.cuts_per_epoch();
    let original = validator(32, [33; MLDSA65_PUBLIC_KEY_BYTES]);
    let next_key = [34; MLDSA65_PUBLIC_KEY_BYTES];
    let scheduled = original
        .schedule_key_rotation(
            original.owner_nonce(),
            next_key,
            crate::test_support::validator_endpoint(next_key[0]),
            1,
        )
        .unwrap();
    let (stake, stake_store) = state_with_validator(scheduled.clone());
    let outgoing = committee(
        profile,
        scheduled.validator_id(),
        *scheduled.consensus_public_key(),
    );
    let incoming = committee(profile, scheduled.validator_id(), next_key);
    let genesis_snapshot = EpochSnapshot::derive_genesis(
        profile,
        &stake,
        stake_store.validator_reader(),
        stake_store.position_reader(),
    )
    .unwrap();
    let (genesis_snapshot, _genesis_members) = genesis_snapshot;
    assert_eq!(
        genesis_snapshot.committee(),
        &outgoing.descriptor().unwrap()
    );
    let (epoch_state, mut epoch_store) = epoch_state_with_snapshot(profile, genesis_snapshot);
    let priority = ProposerPriorityState::for_activated_committee(&outgoing).unwrap();
    let predecessor_state = commitment(
        profile,
        boundary - 2,
        &stake,
        priority.root(),
        epoch_state.root(),
        35,
    );
    let predecessor = predecessor(profile, predecessor_state, &outgoing, 36);
    let epoch_update = epoch_state
        .advance(
            profile.into(),
            predecessor,
            &stake,
            &epoch_store,
            stake_store.validator_reader(),
            stake_store.position_reader(),
        )
        .unwrap();
    let expected_priority = priority.advance(&outgoing).unwrap();
    let candidate_state = commitment(
        profile,
        boundary - 1,
        &stake,
        expected_priority.next().root(),
        epoch_update.root(),
        37,
    );
    let candidate = candidate(profile, predecessor, &outgoing, candidate_state);

    let prepared = PreparedPosFinalization::prepare(PosFinalizationInput {
        rules: profile.into(),
        predecessor,
        candidate,
        predecessor_epoch_state: &epoch_state,
        predecessor_stake: &stake,
        post_validator_update_stake: &stake,
        predecessor_priority: &priority,
        outgoing_committee: &outgoing,
        incoming_committee: &outgoing,
        epoch_reader: &epoch_store,
        predecessor_validator_reader: stake_store.validator_reader(),
        predecessor_position_reader: stake_store.position_reader(),
        post_validator_update_validator_reader: stake_store.validator_reader(),
        post_validator_update_position_reader: stake_store.position_reader(),
        post_validator_update_pending_exit_reader: stake_store.pending_exit_reader(),
    })
    .unwrap();

    assert!(!prepared.priority().is_epoch_activation());
    let successor = epoch_state
        .apply_to_memory_store(&mut epoch_store, prepared.epoch_state_update())
        .unwrap();
    assert_eq!(
        successor
            .snapshot(profile.into(), &epoch_store, 0)
            .unwrap()
            .unwrap()
            .committee(),
        &outgoing.descriptor().unwrap()
    );
    assert_eq!(
        successor
            .snapshot(profile.into(), &epoch_store, 1)
            .unwrap()
            .unwrap()
            .committee(),
        &incoming.descriptor().unwrap()
    );
}

#[test]
fn epoch_boundary_requires_the_post_validator_update_candidate_state() {
    let profile = profile();
    let rules = profile.epoch_rules();
    let boundary = rules.cuts_per_epoch();
    let original = validator(40, [41; MLDSA65_PUBLIC_KEY_BYTES]);
    let next_key = [42; MLDSA65_PUBLIC_KEY_BYTES];
    let scheduled = original
        .schedule_key_rotation(
            original.owner_nonce(),
            next_key,
            crate::test_support::validator_endpoint(next_key[0]),
            1,
        )
        .unwrap();
    let (source_stake, mut stake_store) = state_with_validator(scheduled.clone());
    let outgoing = committee(
        profile,
        scheduled.validator_id(),
        *scheduled.consensus_public_key(),
    );
    let incoming = committee(profile, scheduled.validator_id(), next_key);
    let snapshot = EpochSnapshot::from_record(
        profile.into(),
        crate::pos::snapshot_record::DecodedSnapshotFields {
            epoch: 1,
            extension_index: 0,
            origin: EpochSnapshotOrigin::Finalized {
                height: rules.snapshot_source_height(1).unwrap(),
                cut_id: Hash384([43; 48]),
                state_root: Hash384([44; 48]),
            },
            validator_registry_root: source_stake.validator_registry_root(),
            stake_state_root: source_stake.stake_state_root(),
            attendance_root: crate::AttendanceState::empty().root(),
            validator_set_id: incoming.validator_set_id(),
            total_eligible_weight: incoming.total_eligible_weight(),
            active_weight: incoming.descriptor().unwrap().active_weight(),
            quorum_weight: incoming.quorum_weight(),
            member_count: incoming.descriptor().unwrap().member_count(),
            members_root: incoming.members_root().unwrap(),
        },
    )
    .unwrap();
    let (outgoing_snapshot, _) = EpochSnapshot::derive_genesis(
        profile,
        &source_stake,
        stake_store.validator_reader(),
        stake_store.position_reader(),
    )
    .unwrap();
    assert_eq!(
        outgoing_snapshot.committee(),
        &outgoing.descriptor().unwrap()
    );
    let (epoch_state, epoch_store) =
        epoch_state_with_snapshots(profile, [outgoing_snapshot, snapshot]);
    let priority = ProposerPriorityState::for_activated_committee(&outgoing).unwrap();
    let predecessor_state = commitment(
        profile,
        boundary - 1,
        &source_stake,
        priority.root(),
        epoch_state.root(),
        45,
    );
    let predecessor = predecessor(profile, predecessor_state, &outgoing, 46);
    let epoch_update = epoch_state
        .advance(
            profile.into(),
            predecessor,
            &source_stake,
            &epoch_store,
            stake_store.validator_reader(),
            stake_store.position_reader(),
        )
        .unwrap();
    let expected_priority = ProposerPriorityState::for_activated_committee(&incoming)
        .unwrap()
        .advance(&incoming)
        .unwrap();

    let unrotated_state = commitment(
        profile,
        boundary,
        &source_stake,
        expected_priority.next().root(),
        epoch_update.root(),
        47,
    );
    let unrotated_candidate = candidate(profile, predecessor, &incoming, unrotated_state);
    assert_eq!(
        PreparedPosFinalization::prepare(PosFinalizationInput {
            rules: profile.into(),
            predecessor,
            candidate: unrotated_candidate,
            predecessor_epoch_state: &epoch_state,
            predecessor_stake: &source_stake,
            post_validator_update_stake: &source_stake,
            predecessor_priority: &priority,
            outgoing_committee: &outgoing,
            incoming_committee: &incoming,
            epoch_reader: &epoch_store,
            predecessor_validator_reader: stake_store.validator_reader(),
            predecessor_position_reader: stake_store.position_reader(),
            post_validator_update_validator_reader: stake_store.validator_reader(),
            post_validator_update_position_reader: stake_store.position_reader(),
            post_validator_update_pending_exit_reader: stake_store.pending_exit_reader(),
        }),
        Err(PosFinalizationError::PendingValidatorActivation)
    );

    let validator_update = activate_scheduled_validator_updates(
        profile,
        boundary,
        &source_stake,
        stake_store.validator_reader(),
        stake_store.position_reader(),
        stake_store.pending_exit_reader(),
    )
    .unwrap()
    .into_update()
    .unwrap();
    let post_validator_update_stake = source_stake
        .apply_to_memory_store(&mut stake_store, &validator_update)
        .unwrap();
    let candidate_state = commitment(
        profile,
        boundary,
        &post_validator_update_stake,
        expected_priority.next().root(),
        epoch_update.root(),
        48,
    );
    let candidate = candidate(profile, predecessor, &incoming, candidate_state);
    let prepared = PreparedPosFinalization::prepare(PosFinalizationInput {
        rules: profile.into(),
        predecessor,
        candidate,
        predecessor_epoch_state: &epoch_state,
        predecessor_stake: &source_stake,
        post_validator_update_stake: &post_validator_update_stake,
        predecessor_priority: &priority,
        outgoing_committee: &outgoing,
        incoming_committee: &incoming,
        epoch_reader: &epoch_store,
        predecessor_validator_reader: stake_store.validator_reader(),
        predecessor_position_reader: stake_store.position_reader(),
        post_validator_update_validator_reader: stake_store.validator_reader(),
        post_validator_update_position_reader: stake_store.position_reader(),
        post_validator_update_pending_exit_reader: stake_store.pending_exit_reader(),
    })
    .unwrap();

    assert!(prepared.priority().is_epoch_activation());
    assert_eq!(prepared.priority().successor(), expected_priority.next());
    assert_eq!(
        prepared.priority_write().decode(&incoming),
        Ok(expected_priority.into_next())
    );
}

#[test]
fn candidate_epoch_root_must_match_the_prepared_epoch_update() {
    let fixture = normal_fixture();
    let wrong_state = commitment(
        fixture.profile,
        fixture.candidate.state().height(),
        &fixture.stake,
        fixture.candidate.state().proposer_priority_root(),
        Hash384([99; 48]),
        63,
    );
    let candidate = candidate(
        fixture.profile,
        fixture.predecessor,
        &fixture.committee,
        wrong_state,
    );

    assert_eq!(
        PreparedPosFinalization::prepare(PosFinalizationInput {
            rules: fixture.profile.into(),
            predecessor: fixture.predecessor,
            candidate,
            predecessor_epoch_state: &fixture.epoch_state,
            predecessor_stake: &fixture.stake,
            post_validator_update_stake: &fixture.stake,
            predecessor_priority: &fixture.priority,
            outgoing_committee: &fixture.committee,
            incoming_committee: &fixture.committee,
            epoch_reader: &fixture.epoch_store,
            predecessor_validator_reader: fixture.stake_store.validator_reader(),
            predecessor_position_reader: fixture.stake_store.position_reader(),
            post_validator_update_validator_reader: fixture.stake_store.validator_reader(),
            post_validator_update_position_reader: fixture.stake_store.position_reader(),
            post_validator_update_pending_exit_reader: fixture.stake_store.pending_exit_reader(),
        }),
        Err(PosFinalizationError::EpochStateRoot)
    );
}
