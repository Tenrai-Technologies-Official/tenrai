use super::*;
use crate::{
    PendingConsensusKey, ValidatorOverlayEndpoint, ValidatorOverlayHost, ValidatorOverlayRoute,
    pos::{VALIDATOR_JAIL_EPOCHS, ValidatorPositionIndexUpdate},
};
use tenrai_primitives::{MLDSA65_PUBLIC_KEY_BYTES, SpendLock};

fn lock(marker: u8) -> SpendLock {
    SpendLock::key_mldsa65([marker; 40]).unwrap()
}

fn peer_id(marker: u8) -> Vec<u8> {
    let mut peer_id = vec![0, 32];
    peer_id.extend([marker; 32]);
    peer_id
}

fn endpoint(marker: u8) -> ValidatorOverlayEndpoint {
    ValidatorOverlayEndpoint::new(
        vec![marker; 32],
        peer_id(marker.wrapping_add(1)),
        vec![
            ValidatorOverlayRoute::tcp(
                ValidatorOverlayHost::ipv4([10, 0, 0, marker]),
                4_000 + u16::from(marker),
            )
            .unwrap(),
        ],
    )
    .unwrap()
}

fn validator(
    marker: u8,
    self_bond_position_id: Hash384,
    pending: Option<PendingConsensusKey>,
) -> ValidatorRecord {
    validator_with_position_count(marker, self_bond_position_id, pending, 1)
}

fn validator_with_position_count(
    marker: u8,
    self_bond_position_id: Hash384,
    pending: Option<PendingConsensusKey>,
    live_position_count: u32,
) -> ValidatorRecord {
    validator_with_key_and_position_count(
        marker,
        self_bond_position_id,
        pending,
        live_position_count,
        marker,
    )
}

fn validator_with_key_and_position_count(
    marker: u8,
    self_bond_position_id: Hash384,
    pending: Option<PendingConsensusKey>,
    live_position_count: u32,
    key_marker: u8,
) -> ValidatorRecord {
    ValidatorRecord::new_with_position_index_and_live_position_count(
        Hash384([marker; 48]),
        lock(marker),
        0,
        0,
        [key_marker; MLDSA65_PUBLIC_KEY_BYTES],
        endpoint(key_marker),
        self_bond_position_id,
        crate::patricia::StateMap::new(crate::patricia::maps::VALIDATOR_POSITION_INDEX_MAP).root(),
        live_position_count,
        ValidatorLifecycle::Eligible,
        0,
        pending,
    )
    .unwrap()
}

fn position(
    marker: u8,
    validator: &ValidatorRecord,
    amount: u128,
    kind: StakePositionKind,
) -> StakePositionRecord {
    StakePositionRecord::new(
        Hash384([marker; 48]),
        validator.owner_lock(),
        lock(marker.wrapping_add(20)),
        validator.validator_id(),
        validator.penalty_generation(),
        amount,
        0,
        kind,
        StakePositionLifecycle::Bonded,
    )
    .unwrap()
}

fn limits() -> crate::CommitteeLimits {
    crate::CommitteeLimits {
        max_active_validators: 2,
        required_coverage_bps: 8_000,
    }
}

fn committee_rules(max_positions_per_validator: u32) -> CommitteeRules {
    CommitteeRules {
        chain_id: Hash384([8; 48]),
        protocol_version: 1,
        committee_limits: limits(),
        max_positions_per_validator,
        heartbeat_grace_epochs: tenrai_primitives::RuleSetParameters::v1()
            .validator_heartbeat_grace_epochs(),
    }
}

#[test]
fn committee_uses_bonded_weight_and_epoch_effective_keys() {
    let first_position = Hash384([11; 48]);
    let second_position = Hash384([21; 48]);
    let first = validator_with_position_count(
        1,
        first_position,
        Some(PendingConsensusKey::new(
            [9; MLDSA65_PUBLIC_KEY_BYTES],
            endpoint(9),
            1,
        )),
        2,
    );
    let second = validator(2, second_position, None);
    let first_self_bond = position(11, &first, 10, StakePositionKind::SelfBond);
    let first_delegation = position(12, &first, 20, StakePositionKind::Delegated);
    let second_self_bond = position(21, &second, 20, StakePositionKind::SelfBond);

    let committee = derive_committee(
        committee_rules(2),
        1,
        vec![second.clone(), first.clone()],
        vec![second_self_bond, first_delegation, first_self_bond],
    )
    .unwrap();
    assert_eq!(committee.total_eligible_weight(), 50);
    assert_eq!(committee.active()[0].validator_id, first.validator_id());
    assert_eq!(committee.active()[0].weight, 30);
    assert_eq!(
        committee.active()[0].consensus_public_key,
        [9; MLDSA65_PUBLIC_KEY_BYTES]
    );
    assert_eq!(committee.active()[0].endpoint, endpoint(9));
}

#[test]
fn expired_heartbeat_excludes_a_validator_from_the_next_committee() {
    let self_bond_id = Hash384([11; 48]);
    let stale = validator(1, self_bond_id, None).with_last_heartbeat_epoch(0);
    let refreshed = stale.clone().with_last_heartbeat_epoch(4);

    let at_grace_boundary = derive_committee(
        committee_rules(1),
        2,
        vec![stale.clone()],
        vec![position(11, &stale, 100, StakePositionKind::SelfBond)],
    )
    .unwrap();
    assert_eq!(at_grace_boundary.total_eligible_weight(), 100);

    assert_eq!(
        derive_committee(
            committee_rules(1),
            3,
            vec![stale.clone()],
            vec![position(11, &stale, 100, StakePositionKind::SelfBond)],
        ),
        Err(EpochSnapshotError::Committee(CommitteeError::Empty))
    );

    let refreshed_committee = derive_committee(
        committee_rules(1),
        5,
        vec![refreshed.clone()],
        vec![position(11, &refreshed, 100, StakePositionKind::SelfBond)],
    )
    .unwrap();

    assert_eq!(refreshed_committee.total_eligible_weight(), 100);
    assert_eq!(
        refreshed_committee.active()[0].validator_id,
        refreshed.validator_id()
    );

    let delayed = refreshed.with_eligible_after_epoch(6);
    assert_eq!(
        derive_committee(
            committee_rules(1),
            5,
            vec![delayed.clone()],
            vec![position(11, &delayed, 100, StakePositionKind::SelfBond)],
        ),
        Err(EpochSnapshotError::Committee(CommitteeError::Empty))
    );
    assert_eq!(
        derive_committee(
            committee_rules(1),
            6,
            vec![delayed.clone()],
            vec![position(11, &delayed, 100, StakePositionKind::SelfBond)],
        )
        .unwrap()
        .total_eligible_weight(),
        100
    );
}

#[test]
fn a_jail_excludes_a_live_validator_until_its_fixed_epoch() {
    let self_bond_id = Hash384([11; 48]);
    let live = validator(1, self_bond_id, None).with_last_heartbeat_epoch(5);
    let jailed = live
        .record_attendance(4, false, VALIDATOR_JAIL_EPOCHS)
        .unwrap()
        .unwrap();

    assert_eq!(jailed.jailed_until_epoch(), 7);
    assert_eq!(
        derive_committee(
            committee_rules(1),
            6,
            vec![jailed.clone()],
            vec![position(11, &jailed, 100, StakePositionKind::SelfBond)],
        ),
        Err(EpochSnapshotError::Committee(CommitteeError::Empty))
    );
    assert_eq!(
        derive_committee(
            committee_rules(1),
            7,
            vec![jailed.clone()],
            vec![position(11, &jailed, 100, StakePositionKind::SelfBond)],
        )
        .unwrap()
        .total_eligible_weight(),
        100
    );
}

#[test]
fn unqualified_incumbents_are_excluded_from_the_next_snapshot() {
    let first = validator(1, Hash384([11; 48]), None).with_last_heartbeat_epoch(3);
    let second = validator(2, Hash384([21; 48]), None).with_last_heartbeat_epoch(3);
    let attendance = SnapshotAttendanceEligibility {
        unqualified_incumbents: BTreeSet::from([first.validator_id()]),
    };

    let committee = derive_committee_with_attendance(
        committee_rules(1),
        3,
        &attendance,
        vec![first.clone(), second.clone()],
        vec![
            position(11, &first, 100, StakePositionKind::SelfBond),
            position(21, &second, 100, StakePositionKind::SelfBond),
        ],
    )
    .unwrap();

    assert_eq!(committee.total_eligible_weight(), 100);
    assert_eq!(committee.active()[0].validator_id, second.validator_id());
}

#[test]
fn absent_validators_are_not_penalized_by_an_older_committee_summary() {
    let incumbent = validator(1, Hash384([11; 48]), None).with_last_heartbeat_epoch(3);
    let entrant = validator(2, Hash384([21; 48]), None).with_last_heartbeat_epoch(3);
    let attendance = SnapshotAttendanceEligibility {
        unqualified_incumbents: BTreeSet::from([incumbent.validator_id()]),
    };

    let committee = derive_committee_with_attendance(
        committee_rules(1),
        3,
        &attendance,
        vec![incumbent.clone(), entrant.clone()],
        vec![
            position(11, &incumbent, 100, StakePositionKind::SelfBond),
            position(21, &entrant, 100, StakePositionKind::SelfBond),
        ],
    )
    .unwrap();

    assert_eq!(committee.active()[0].validator_id, entrant.validator_id());
}

#[test]
fn a_missing_closed_summary_cannot_select_a_later_epoch() {
    let profile = crate::cut::profile_tests::profile(limits());
    let reader = crate::patricia::MemoryNodeStore::default();

    assert_eq!(
        SnapshotAttendanceEligibility::from_state(
            profile,
            2,
            AttendanceState::empty().root(),
            &reader,
        ),
        Err(EpochSnapshotError::AttendanceSchedule)
    );
}

#[test]
fn initial_snapshot_requires_a_readable_attendance_closure() {
    let profile = crate::cut::profile_tests::profile(limits());
    let reader = crate::patricia::MemoryNodeStore::default();

    assert!(matches!(
        SnapshotAttendanceEligibility::from_state(profile, 1, Hash384([77; 48]), &reader),
        Err(EpochSnapshotError::Attendance(_))
    ));
}

#[test]
fn non_selected_candidates_count_toward_committee_coverage() {
    let first_position = Hash384([11; 48]);
    let second_position = Hash384([21; 48]);
    let candidate_position = Hash384([31; 48]);
    let first = validator(1, first_position, None);
    let second = validator(2, second_position, None);
    let candidate = validator(3, candidate_position, None);

    assert_eq!(
        derive_committee(
            committee_rules(1),
            0,
            vec![candidate.clone(), second.clone(), first.clone()],
            vec![
                position(31, &candidate, 60, StakePositionKind::SelfBond),
                position(21, &second, 90, StakePositionKind::SelfBond),
                position(11, &first, 100, StakePositionKind::SelfBond),
            ],
        ),
        Err(EpochSnapshotError::Committee(
            CommitteeError::InsufficientCoverage
        ))
    );
}

#[test]
fn equal_weight_candidates_use_validator_id_as_the_seat_tiebreaker() {
    let first_position = Hash384([11; 48]);
    let second_position = Hash384([21; 48]);
    let third_position = Hash384([31; 48]);
    let first = validator(1, first_position, None);
    let second = validator(2, second_position, None);
    let third = validator(3, third_position, None);

    let committee = derive_committee(
        committee_rules(1),
        0,
        vec![third.clone(), first.clone(), second.clone()],
        vec![
            position(31, &third, 1, StakePositionKind::SelfBond),
            position(11, &first, 100, StakePositionKind::SelfBond),
            position(21, &second, 100, StakePositionKind::SelfBond),
        ],
    )
    .unwrap();

    assert_eq!(committee.total_eligible_weight(), 201);
    assert_eq!(committee.active()[0].validator_id, first.validator_id());
    assert_eq!(committee.active()[1].validator_id, second.validator_id());
}

#[test]
fn duplicate_consensus_keys_do_not_stop_snapshot_derivation() {
    let first_position = Hash384([11; 48]);
    let second_position = Hash384([21; 48]);
    let first = validator_with_key_and_position_count(1, first_position, None, 1, 7);
    let second = validator_with_key_and_position_count(2, second_position, None, 1, 7);

    let committee = derive_committee(
        committee_rules(1),
        0,
        vec![second.clone(), first.clone()],
        vec![
            position(11, &first, 100, StakePositionKind::SelfBond),
            position(21, &second, 100, StakePositionKind::SelfBond),
        ],
    )
    .unwrap();

    assert_eq!(committee.total_eligible_weight(), 100);
    assert_eq!(committee.active().len(), 1);
    assert_eq!(committee.active()[0].validator_id, first.validator_id());
}

#[test]
fn dangling_or_generation_mismatched_positions_fail_closed() {
    let position_id = Hash384([11; 48]);
    let validator = validator(1, position_id, None);
    let mut mismatch = position(11, &validator, 10, StakePositionKind::SelfBond);
    mismatch = StakePositionRecord::new(
        mismatch.position_id(),
        mismatch.owner_lock(),
        mismatch.reward_lock(),
        mismatch.validator_id(),
        1,
        mismatch.principal_atoms(),
        mismatch.position_nonce(),
        mismatch.kind(),
        mismatch.lifecycle(),
    )
    .unwrap();
    assert_eq!(
        derive_committee(committee_rules(1), 0, vec![validator], vec![mismatch],),
        Err(EpochSnapshotError::PositionGeneration)
    );
}

#[test]
fn only_an_explicit_mature_detached_delegation_can_outlive_its_validator() {
    let unbonding = StakePositionRecord::new(
        Hash384([11; 48]),
        lock(1),
        lock(2),
        Hash384([3; 48]),
        0,
        10,
        1,
        StakePositionKind::Delegated,
        StakePositionLifecycle::Unbonding(
            crate::UnbondingPolicy::new(2, 1)
                .unwrap()
                .schedule(1, 8)
                .unwrap(),
        ),
    )
    .unwrap();
    let store = crate::patricia::MemoryNodeStore::default();
    let detached = unbonding.detach_from_validator(9).unwrap();

    assert_eq!(
        validate_position_indexes(&store, &[], &[unbonding], 1),
        Err(EpochSnapshotError::DanglingPosition)
    );
    assert_eq!(
        validate_position_indexes(&store, &[], &[detached], 1),
        Ok(())
    );
}

#[test]
fn snapshot_rejects_a_live_position_count_mismatch() {
    let self_bond_id = Hash384([11; 48]);
    let validator = validator(1, self_bond_id, None);
    let self_bond = position(11, &validator, 10, StakePositionKind::SelfBond);
    let delegation = position(12, &validator, 10, StakePositionKind::Delegated);

    assert_eq!(
        derive_committee(
            committee_rules(2),
            0,
            vec![validator],
            vec![self_bond, delegation],
        ),
        Err(EpochSnapshotError::PositionCountMismatch)
    );
}

#[test]
fn snapshot_is_derived_from_the_committed_authenticated_maps() {
    let profile = crate::cut::profile_tests::profile(limits());
    let source_height = profile.epoch_rules().snapshot_source_height(1).unwrap();
    let self_bond_id = Hash384([11; 48]);
    let validator_id = Hash384([1; 48]);
    let mut index_store = crate::patricia::MemoryNodeStore::default();
    let index = ValidatorPositionIndex::empty(validator_id);
    let self_bond_index = ValidatorPositionIndexUpdate::new(
        validator_id,
        index.insert(&index_store, self_bond_id, 2).unwrap(),
    );
    self_bond_index
        .apply_to_memory_store(&mut index_store)
        .unwrap();
    let delegation_id = Hash384([12; 48]);
    let delegation_index = ValidatorPositionIndexUpdate::new(
        validator_id,
        ValidatorPositionIndex::from_root(validator_id, self_bond_index.root())
            .insert(&index_store, delegation_id, 2)
            .unwrap(),
    );
    let template = validator_with_position_count(1, self_bond_id, None, 2);
    let validator = ValidatorRecord::new_with_position_index_and_live_position_count(
        template.validator_id(),
        template.owner_lock(),
        template.owner_nonce(),
        template.consensus_key_version(),
        *template.consensus_public_key(),
        template.endpoint().clone(),
        template.self_bond_position_id(),
        delegation_index.root(),
        template.live_position_count(),
        template.lifecycle(),
        template.penalty_generation(),
        template.pending_consensus_key().cloned(),
    )
    .unwrap();
    let self_bond = position(11, &validator, 10, StakePositionKind::SelfBond);
    let delegation = position(12, &validator, 20, StakePositionKind::Delegated);
    let state = PosState::empty();
    let mut store = super::super::PosMemoryNodeStore::default();
    let mut overlay = state.overlay(
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    overlay.insert_validator(validator.clone()).unwrap();
    overlay
        .insert_position(
            self_bond,
            tenrai_primitives::params::staking::MAX_STAKE_POSITIONS,
        )
        .unwrap();
    overlay
        .insert_position(
            delegation,
            tenrai_primitives::params::staking::MAX_STAKE_POSITIONS,
        )
        .unwrap();
    let update = overlay
        .finish()
        .unwrap()
        .with_validator_position_updates(vec![self_bond_index, delegation_index]);
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();

    let commitment = crate::StateCommitment::new(
        profile.execution_rules().protocol_version(),
        source_height,
        crate::ValueRoot::new(Hash384([20; 48]), 0),
        Hash384([21; 48]),
        crate::AvailabilityQueue::empty_root(),
        Hash384([22; 48]),
        state.validator_registry_root(),
        Hash384([29; 48]),
        state.stake_state_root(),
        state.pending_exit_root(),
        Hash384([23; 48]),
        Hash384([24; 48]),
        Hash384([25; 48]),
        Hash384([30; 48]),
        Hash384([26; 48]),
        Hash384([27; 48]),
        Hash384([28; 48]),
        profile.params_hash(),
    );
    let head = crate::FinalizedHead::test_head(
        profile.execution_rules().chain_id(),
        profile.execution_rules().protocol_version(),
        source_height,
        Hash384([29; 48]),
        commitment.root(),
        Hash384([30; 48]),
        profile.params_hash(),
    );
    let finalized = crate::ResolvedFinalizedState::new(profile.into(), head, commitment).unwrap();
    let (snapshot, snapshot_members) = EpochSnapshot::derive_for_epoch(
        profile.into(),
        finalized,
        &state,
        store.validator_reader(),
        store.position_reader(),
        store.validator_reader(),
        1,
    )
    .unwrap();

    assert_eq!(snapshot.epoch(), 1);
    assert_eq!(snapshot.source_state_root(), Some(commitment.root()));
    assert_eq!(snapshot.committee().total_eligible_weight(), 30);
    assert_eq!(
        snapshot_members.as_slice()[0].validator_id,
        validator.validator_id()
    );
    assert_eq!(
        snapshot
            .validate_membership_against_state(
                profile.into(),
                &state,
                store.validator_reader(),
                store.position_reader(),
                store.validator_reader(),
                &snapshot_members,
            )
            .unwrap()
            .members()
            .unwrap(),
        snapshot_members
    );

    let mut altered_members = snapshot_members.as_slice().to_vec();
    altered_members[0].weight += 1;
    let altered_members = crate::CommitteeMembers::new(altered_members).unwrap();
    assert_eq!(
        snapshot.validate_membership_against_state(
            profile.into(),
            &state,
            store.validator_reader(),
            store.position_reader(),
            store.validator_reader(),
            &altered_members,
        ),
        Err(EpochSnapshotError::CommitteeStateMismatch)
    );
    assert_eq!(
        EpochSnapshot::derive_for_epoch(
            profile.into(),
            finalized,
            &PosState::empty(),
            store.validator_reader(),
            store.position_reader(),
            store.validator_reader(),
            1,
        ),
        Err(EpochSnapshotError::ValidatorRootMismatch)
    );
}
