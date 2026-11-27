use super::*;
use crate::economics::EmissionPolicyConfig;

#[test]
fn first_cut_schedule_is_evenly_split() {
    let policy = EmissionPolicy::tenrai_release().unwrap();
    let initial_subsidy = policy.initial_subsidy_atoms();
    let mut state = EmissionState::new(policy).unwrap();

    let scheduled_reward = state.next_cut_reward().unwrap();

    assert_eq!(scheduled_reward.height, 1);
    assert_eq!(scheduled_reward.interval, 0);
    assert_eq!(initial_subsidy, 1_562_500_000);
    assert_eq!(scheduled_reward.scheduled_atoms, initial_subsidy);
    assert_eq!(scheduled_reward.scheduled_work_atoms, 781_250_000);
    assert_eq!(scheduled_reward.scheduled_stake_atoms, 781_250_000);
    assert_eq!(state.scheduled_atoms(), initial_subsidy);
    assert_eq!(
        state.unscheduled_atoms(),
        policy.emission_budget_atoms() - initial_subsidy
    );
}

#[test]
fn reduction_applies_after_one_full_interval() {
    let policy = EmissionPolicy::tenrai_release().unwrap();
    let mut state = EmissionState::new(policy).unwrap();

    for _ in 0..policy.reduction_interval_heights() {
        state.next_cut_reward().unwrap();
    }
    let scheduled_reward = state.next_cut_reward().unwrap();

    assert_eq!(scheduled_reward.interval, 1);
    assert_eq!(scheduled_reward.scheduled_atoms, 1_557_812_500);
    assert_eq!(
        scheduled_reward.scheduled_atoms * policy.reduction_denominator(),
        policy.initial_subsidy_atoms() * policy.reduction_numerator()
    );
}

#[test]
fn carries_rounding_without_scheduling_past_the_budget() {
    let policy = EmissionPolicy::new(EmissionPolicyConfig {
        total_supply_atoms: 1_000,
        developer_allocation_atoms: 0,
        emission_budget_atoms: 1_000,
        initial_subsidy_atoms: 100,
        reduction_interval_heights: 1,
        reduction_numerator: 9,
        reduction_denominator: 10,
        work_share_numerator: 1,
        stake_share_numerator: 1,
        share_denominator: 2,
    })
    .unwrap();
    let mut state = EmissionState::new(policy).unwrap();

    let first = state.next_cut_reward().unwrap();
    let second = state.next_cut_reward().unwrap();
    let third = state.next_cut_reward().unwrap();
    let fourth = state.next_cut_reward().unwrap();
    let fifth = state.next_cut_reward().unwrap();
    assert_eq!(
        [
            first.scheduled_atoms,
            second.scheduled_atoms,
            third.scheduled_atoms,
            fourth.scheduled_atoms,
            fifth.scheduled_atoms,
        ],
        [100, 90, 81, 72, 66]
    );

    for _ in 0..2_000 {
        if state.unscheduled_atoms() == 0 {
            break;
        }
        state.next_cut_reward().unwrap();
        assert!(state.scheduled_atoms() <= policy.emission_budget_atoms());
    }
    assert_eq!(state.scheduled_atoms(), policy.emission_budget_atoms());
    assert_eq!(state.unscheduled_atoms(), 0);
    assert_eq!(state.next_cut_reward().unwrap().scheduled_atoms, 0);
}

#[test]
fn record_round_trips_the_next_emission_state() {
    let policy = EmissionPolicy::tenrai_release().unwrap();
    let mut state = EmissionState::new(policy).unwrap();
    state.next_cut_reward().unwrap();
    let record = state.record();

    assert_eq!(record.as_bytes().len(), EMISSION_STATE_RECORD_BYTES);
    assert_eq!(
        EmissionStateRecord::from_bytes(record.as_bytes()),
        Ok(record)
    );
    assert_eq!(record.state(policy), Ok(state));
    assert_eq!(record.require_height(1), Ok(()));
    assert_eq!(
        record.require_height(2),
        Err(EmissionStateRecordError::Height)
    );
}

#[test]
fn record_commitment_binds_every_encoded_byte() {
    let policy = EmissionPolicy::tenrai_release().unwrap();
    let state = EmissionState::new(policy).unwrap();
    let first = state.record();
    let mut bytes = *first.as_bytes();
    bytes[2] = 1;
    let second = EmissionStateRecord { bytes };

    assert_ne!(first.commitment(), second.commitment());
}

#[test]
fn successor_record_must_match_the_exact_transition() {
    let policy = EmissionPolicy::tenrai_release().unwrap();
    let previous = EmissionState::new(policy).unwrap();
    let (next, scheduled_reward) = previous.transition().unwrap();
    let record = next.record();

    assert_eq!(record.require_successor_of(&previous), Ok(scheduled_reward));

    let mut bytes = *record.as_bytes();
    bytes[25] ^= 1;
    let altered = EmissionStateRecord::from_bytes(&bytes).unwrap();
    assert_eq!(
        altered.require_successor_of(&previous),
        Err(EmissionStateRecordError::Successor)
    );
}

#[test]
fn exhausted_non_even_split_keeps_its_carry() {
    let policy = EmissionPolicy::new(EmissionPolicyConfig {
        total_supply_atoms: 2,
        developer_allocation_atoms: 0,
        emission_budget_atoms: 2,
        initial_subsidy_atoms: 1,
        reduction_interval_heights: 1,
        reduction_numerator: 1,
        reduction_denominator: 2,
        work_share_numerator: 1,
        stake_share_numerator: 2,
        share_denominator: 3,
    })
    .unwrap();
    let mut state = EmissionState::new(policy).unwrap();

    for _ in 0..8 {
        state.next_cut_reward().unwrap();
        state.validate().unwrap();
    }
    assert_eq!(state.unscheduled_atoms(), 0);
}
