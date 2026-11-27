use super::super::PosMemoryNodeStore;
use super::*;
use crate::pos::{ValidatorPositionIndex, ValidatorPositionIndexUpdate};
use crate::test_support::attendance_for_snapshot_epoch_with_committees;
use crate::{
    ActiveCommittee, ActiveValidator, CommitteeLimits, EpochSnapshot, EpochSnapshotError,
    FinalizedHead, PendingConsensusKey, ResolvedFinalizedState, StakePositionKind,
    StakePositionLifecycle, StakePositionRecord, StakeRewardEligibility, StateCommitment,
    ValidatorLifecycle, ValidatorRecord, ValueRoot, apply_delegator_commissions,
    distribute_stake_rewards, patricia::MapError,
};
use tenrai_primitives::{Hash384, MLDSA65_PUBLIC_KEY_BYTES, SpendLock};

fn profile() -> ConsensusProfile {
    crate::cut::profile_tests::profile(CommitteeLimits {
        max_active_validators: 1,
        required_coverage_bps: 10_000,
    })
}

fn lock(marker: u8) -> SpendLock {
    SpendLock::key_mldsa65([marker; 40]).unwrap()
}

fn validator(
    marker: u8,
    key_version: u64,
    pending: Option<PendingConsensusKey>,
) -> ValidatorRecord {
    ValidatorRecord::new(
        Hash384([marker; 48]),
        lock(marker.wrapping_add(1)),
        9,
        key_version,
        [marker.wrapping_add(2); MLDSA65_PUBLIC_KEY_BYTES],
        crate::test_support::validator_endpoint(marker.wrapping_add(2)),
        Hash384([marker.wrapping_add(3); 48]),
        ValidatorLifecycle::Eligible,
        0,
        pending,
    )
    .unwrap()
}

fn committee(profile: ConsensusProfile, validator: &ValidatorRecord) -> ActiveCommittee {
    ActiveCommittee::new(
        profile.execution_rules().chain_id(),
        profile.execution_rules().protocol_version(),
        100,
        vec![ActiveValidator {
            validator_id: validator.validator_id(),
            consensus_public_key: *validator.consensus_public_key(),
            endpoint: validator.endpoint().clone(),
            weight: 100,
        }],
        profile.committee_limits(),
    )
    .unwrap()
}

fn state_with_validator(validator: ValidatorRecord) -> (PosState, PosMemoryNodeStore) {
    let state = PosState::empty();
    let mut store = PosMemoryNodeStore::default();
    let index_update = ValidatorPositionIndex::empty(validator.validator_id())
        .insert(
            store.position_reader(),
            validator.self_bond_position_id(),
            1,
        )
        .unwrap();
    let validator = ValidatorRecord::new_with_position_index_and_commission(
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
        validator.pending_consensus_key().cloned(),
        validator.commission_bps(),
    )
    .unwrap()
    .with_last_heartbeat_epoch(validator.last_heartbeat_epoch())
    .with_eligible_after_epoch(validator.eligible_after_epoch())
    .with_pending_commission(validator.pending_commission().copied())
    .and_then(|record| record.with_pending_endpoint(validator.pending_endpoint().cloned()))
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

fn source(
    profile: ConsensusProfile,
    state: &PosState,
    height: u64,
    marker: u8,
    attendance_root: Hash384,
) -> ResolvedFinalizedState {
    let commitment = StateCommitment::new(
        profile.execution_rules().protocol_version(),
        height,
        ValueRoot::new(Hash384([marker; 48]), 0),
        Hash384([marker.wrapping_add(1); 48]),
        crate::AvailabilityQueue::empty_root(),
        Hash384([marker.wrapping_add(2); 48]),
        state.validator_registry_root(),
        Hash384([marker.wrapping_add(9); 48]),
        state.stake_state_root(),
        state.pending_exit_root(),
        Hash384([marker.wrapping_add(3); 48]),
        Hash384([marker.wrapping_add(4); 48]),
        Hash384([marker.wrapping_add(5); 48]),
        Hash384([marker.wrapping_add(10); 48]),
        Hash384([marker.wrapping_add(6); 48]),
        Hash384([marker.wrapping_add(7); 48]),
        Hash384([marker.wrapping_add(8); 48]),
        profile.params_hash(),
    )
    .with_attendance_root(attendance_root);
    let rules = profile.execution_rules();
    let head = FinalizedHead::test_head(
        rules.chain_id(),
        rules.protocol_version(),
        height,
        Hash384([marker.wrapping_add(9); 48]),
        commitment.root(),
        Hash384([marker.wrapping_add(10); 48]),
        profile.params_hash(),
    );
    ResolvedFinalizedState::new(profile.into(), head, commitment).unwrap()
}

#[test]
fn boundary_promotion_preserves_the_predecessor_frozen_committee_key() {
    let profile = profile();
    let rules = profile.epoch_rules();
    let activation_epoch = 2;
    let next_key = [99; MLDSA65_PUBLIC_KEY_BYTES];
    let initial = validator(10, 7, None).with_last_heartbeat_epoch(1);
    let scheduled = initial
        .schedule_key_rotation(
            initial.owner_nonce(),
            next_key,
            crate::test_support::validator_endpoint(next_key[0]),
            activation_epoch,
        )
        .unwrap();
    let frozen_committee = committee(profile, &initial);
    let pending_committee = committee(profile, &scheduled);
    let (scheduled_state, mut store) = state_with_validator(scheduled);
    let (frozen_attendance, frozen_attendance_reader) =
        attendance_for_snapshot_epoch_with_committees(
            activation_epoch,
            &frozen_committee,
            &pending_committee,
        );

    let frozen_source = source(
        profile,
        &scheduled_state,
        rules.snapshot_source_height(activation_epoch).unwrap(),
        20,
        frozen_attendance.root(),
    );
    let (frozen, frozen_members) = EpochSnapshot::derive_for_epoch(
        profile.into(),
        frozen_source,
        &scheduled_state,
        store.validator_reader(),
        store.position_reader(),
        &frozen_attendance_reader,
        activation_epoch,
    )
    .unwrap();
    assert_eq!(frozen_members.as_slice()[0].consensus_public_key, next_key);

    let certification_height = activation_epoch * rules.cuts_per_epoch();
    assert!(rules.is_epoch_activation_boundary(certification_height));
    let transition = activate_scheduled_validator_updates(
        profile,
        certification_height,
        &scheduled_state,
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    )
    .unwrap();
    let update = match transition {
        ValidatorUpdateTransition::Applied(update) => {
            assert_eq!(update.epoch(), activation_epoch);
            assert_eq!(update.activated_validator_count(), 1);
            (*update).into_state_update()
        }
        ValidatorUpdateTransition::NoChange => panic!("the scheduled key was not activated"),
    };
    let activated_state = scheduled_state
        .apply_to_memory_store(&mut store, &update)
        .unwrap();
    let activated = activated_state
        .validator(store.validator_reader(), initial.validator_id())
        .unwrap()
        .unwrap();
    assert_eq!(activated.consensus_public_key(), &next_key);
    assert_eq!(activated.consensus_key_version(), 8);
    assert_eq!(activated.pending_consensus_key(), None);

    // H=E*c is certified with `frozen`; its committed successor state carries this record.
    assert_eq!(
        frozen_members.as_slice()[0].consensus_public_key,
        *activated.consensus_public_key()
    );
    let activated_committee = committee(profile, &activated);
    let (next_attendance, next_attendance_reader) = attendance_for_snapshot_epoch_with_committees(
        activation_epoch + 1,
        &pending_committee,
        &activated_committee,
    );
    let (next_snapshot, next_snapshot_members) = EpochSnapshot::derive_for_epoch(
        profile.into(),
        source(
            profile,
            &activated_state,
            rules.snapshot_source_height(activation_epoch + 1).unwrap(),
            40,
            next_attendance.root(),
        ),
        &activated_state,
        store.validator_reader(),
        store.position_reader(),
        &next_attendance_reader,
        activation_epoch + 1,
    )
    .unwrap();
    assert_eq!(
        next_snapshot_members.as_slice()[0].consensus_public_key,
        next_key
    );
    assert_eq!(
        next_snapshot.committee().validator_set_id(),
        frozen.committee().validator_set_id()
    );
}

#[test]
fn stale_pending_keys_fail_closed_in_the_boundary_and_snapshot_paths() {
    let profile = profile();
    let rules = profile.epoch_rules();
    let activation_epoch = 2;
    let record = validator(
        30,
        1,
        Some(PendingConsensusKey::new(
            [44; MLDSA65_PUBLIC_KEY_BYTES],
            crate::test_support::validator_endpoint(44),
            activation_epoch - 1,
        )),
    );
    let committee = committee(profile, &record);
    let (state, store) = state_with_validator(record);
    let (attendance, attendance_reader) =
        attendance_for_snapshot_epoch_with_committees(activation_epoch, &committee, &committee);

    assert_eq!(
        activate_scheduled_validator_updates(
            profile,
            activation_epoch * rules.cuts_per_epoch(),
            &state,
            store.validator_reader(),
            store.position_reader(),
            store.pending_exit_reader(),
        ),
        Err(ValidatorUpdateError::Validator(
            ValidatorRecordError::StalePendingKey
        ))
    );
    assert_eq!(
        EpochSnapshot::derive_for_epoch(
            profile.into(),
            source(
                profile,
                &state,
                rules.snapshot_source_height(activation_epoch).unwrap(),
                50,
                attendance.root(),
            ),
            &state,
            store.validator_reader(),
            store.position_reader(),
            &attendance_reader,
            activation_epoch,
        ),
        Err(EpochSnapshotError::Validator(
            ValidatorRecordError::StalePendingKey
        ))
    );
}

#[test]
fn a_future_key_is_not_promoted_before_its_epoch() {
    let profile = profile();
    let rules = profile.epoch_rules();
    let next_key = [55; MLDSA65_PUBLIC_KEY_BYTES];
    let record = validator(45, 2, None)
        .schedule_key_rotation(
            9,
            next_key,
            crate::test_support::validator_endpoint(next_key[0]),
            2,
        )
        .unwrap();
    let active_key = *record.consensus_public_key();
    let (state, store) = state_with_validator(record);

    assert_eq!(
        activate_scheduled_validator_updates(
            profile,
            rules.cuts_per_epoch(),
            &state,
            store.validator_reader(),
            store.position_reader(),
            store.pending_exit_reader(),
        ),
        Ok(ValidatorUpdateTransition::NoChange)
    );
    let unchanged = state
        .validator(store.validator_reader(), Hash384([45; 48]))
        .unwrap()
        .unwrap();
    assert_eq!(unchanged.consensus_public_key(), &active_key);
    assert_eq!(
        unchanged.pending_consensus_key().unwrap().public_key(),
        &next_key
    );
}

#[test]
fn scheduled_commission_changes_payouts_only_after_its_boundary() {
    let profile = profile();
    let rules = profile.epoch_rules();
    let scheduled = validator(52, 2, None)
        .schedule_commission(9, 500, 2, profile.stake_admission_policy())
        .unwrap();
    let validator_id = scheduled.validator_id();
    let self_bond_position_id = scheduled.self_bond_position_id();
    let (state, mut store) = state_with_validator(scheduled);
    let self_bond = state
        .position(store.position_reader(), self_bond_position_id)
        .unwrap()
        .unwrap();
    let delegation = StakePositionRecord::new(
        Hash384([56; 48]),
        lock(57),
        lock(58),
        validator_id,
        0,
        900,
        0,
        StakePositionKind::Delegated,
        StakePositionLifecycle::Bonded,
    )
    .unwrap();
    let eligibility = StakeRewardEligibility::from_qualified_members(1, [validator_id]).unwrap();

    assert_eq!(
        activate_scheduled_validator_updates(
            profile,
            rules.cuts_per_epoch(),
            &state,
            store.validator_reader(),
            store.position_reader(),
            store.pending_exit_reader(),
        ),
        Ok(ValidatorUpdateTransition::NoChange)
    );
    let before_activation = state
        .validator(store.validator_reader(), validator_id)
        .unwrap()
        .unwrap();
    let before_commission_bps = before_activation.commission_bps();
    let mut before_payout = distribute_stake_rewards(
        1_000,
        &eligibility,
        &[before_activation],
        &[self_bond, delegation],
    )
    .unwrap();
    let before_self_bond = before_payout
        .iter()
        .find(|share| share.position_id == self_bond.position_id())
        .unwrap()
        .atoms;
    let before_delegation = before_payout
        .iter()
        .find(|share| share.position_id == delegation.position_id())
        .unwrap()
        .atoms;
    apply_delegator_commissions(&mut before_payout).unwrap();
    let before_fee = before_delegation
        .checked_mul(u128::from(before_commission_bps))
        .unwrap()
        / 10_000;
    assert_eq!(
        before_payout
            .iter()
            .find(|share| share.position_id == self_bond.position_id())
            .unwrap()
            .atoms,
        before_self_bond + before_fee
    );
    assert_eq!(
        before_payout
            .iter()
            .find(|share| share.position_id == delegation.position_id())
            .unwrap()
            .atoms,
        before_delegation - before_fee
    );

    let transition = activate_scheduled_validator_updates(
        profile,
        2 * rules.cuts_per_epoch(),
        &state,
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    )
    .unwrap();
    let update = match transition {
        ValidatorUpdateTransition::Applied(update) => {
            assert_eq!(update.activated_validator_count(), 1);
            (*update).into_state_update()
        }
        ValidatorUpdateTransition::NoChange => {
            panic!("the scheduled commission was not activated")
        }
    };
    let next = state.apply_to_memory_store(&mut store, &update).unwrap();
    let activated = next
        .validator(store.validator_reader(), validator_id)
        .unwrap()
        .unwrap();
    assert_eq!(activated.commission_bps(), 500);
    assert_eq!(activated.pending_commission(), None);
    let eligibility = StakeRewardEligibility::from_qualified_members(2, [validator_id]).unwrap();
    let mut activated_payout =
        distribute_stake_rewards(1_000, &eligibility, &[activated], &[self_bond, delegation])
            .unwrap();
    apply_delegator_commissions(&mut activated_payout).unwrap();
    assert_eq!(
        activated_payout
            .iter()
            .find(|share| share.position_id == self_bond.position_id())
            .unwrap()
            .atoms,
        145
    );
    assert_eq!(
        activated_payout
            .iter()
            .find(|share| share.position_id == delegation.position_id())
            .unwrap()
            .atoms,
        855
    );
}

#[test]
fn scheduled_endpoint_change_activates_without_changing_the_consensus_key() {
    let profile = profile();
    let rules = profile.epoch_rules();
    let initial = validator(57, 2, None);
    let initial_key = *initial.consensus_public_key();
    let initial_version = initial.consensus_key_version();
    let scheduled = initial
        .schedule_endpoint_update(
            initial.owner_nonce(),
            crate::test_support::validator_endpoint(58),
            2,
        )
        .unwrap();
    let validator_id = scheduled.validator_id();
    let (state, mut store) = state_with_validator(scheduled);

    assert_eq!(
        activate_scheduled_validator_updates(
            profile,
            rules.cuts_per_epoch(),
            &state,
            store.validator_reader(),
            store.position_reader(),
            store.pending_exit_reader(),
        ),
        Ok(ValidatorUpdateTransition::NoChange)
    );

    let transition = activate_scheduled_validator_updates(
        profile,
        2 * rules.cuts_per_epoch(),
        &state,
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    )
    .unwrap();
    let update = match transition {
        ValidatorUpdateTransition::Applied(update) => (*update).into_state_update(),
        ValidatorUpdateTransition::NoChange => {
            panic!("the scheduled endpoint was not activated")
        }
    };
    let next = state.apply_to_memory_store(&mut store, &update).unwrap();
    let activated = next
        .validator(store.validator_reader(), validator_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        activated.endpoint(),
        &crate::test_support::validator_endpoint(58)
    );
    assert_eq!(activated.consensus_public_key(), &initial_key);
    assert_eq!(activated.consensus_key_version(), initial_version);
    assert_eq!(activated.pending_endpoint(), None);
}

#[test]
fn activation_rejects_key_version_overflow() {
    let profile = profile();
    let rules = profile.epoch_rules();
    let (state, store) = state_with_validator(validator(
        60,
        u64::MAX,
        Some(PendingConsensusKey::new(
            [61; MLDSA65_PUBLIC_KEY_BYTES],
            crate::test_support::validator_endpoint(61),
            1,
        )),
    ));

    assert_eq!(
        activate_scheduled_validator_updates(
            profile,
            rules.cuts_per_epoch(),
            &state,
            store.validator_reader(),
            store.position_reader(),
            store.pending_exit_reader(),
        ),
        Err(ValidatorUpdateError::Validator(
            ValidatorRecordError::ConsensusKeyVersionOverflow
        ))
    );
}

struct PanicReader;

impl NodeReader for PanicReader {
    fn read_node(&self, _id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        panic!("normal cuts must not scan scheduled validator-update state")
    }
}

#[test]
fn normal_cuts_do_not_read_or_mutate_scheduled_validator_updates() {
    let profile = profile();
    let state = PosState::from_roots(
        Hash384([71; 48]),
        Hash384([72; 48]),
        crate::pos::PendingExitQueue::empty().root(),
    )
    .unwrap();
    let reader = PanicReader;

    assert_eq!(
        activate_scheduled_validator_updates(
            profile,
            1,
            &state,
            &reader,
            &reader,
            &crate::ordered_index::OrderedIndexMemoryNodeStore::default(),
        ),
        Ok(ValidatorUpdateTransition::NoChange)
    );
}
