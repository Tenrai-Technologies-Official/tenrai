use crate::economics::{EmissionPolicy, EmissionPolicyConfig, EmissionState};
use crate::{DayAnchor, DayCalendar};

static DAYS: [DayAnchor; 2] = [DayAnchor::new(0, 0, 10), DayAnchor::new(20, 2, 4)];

/// Releases a tenth of what is left in every interval of `cuts` cuts.
fn policy(cuts: u64) -> EmissionPolicy {
    EmissionPolicy::new(EmissionPolicyConfig {
        total_supply_atoms: 1_000_000,
        developer_allocation_atoms: 0,
        emission_budget_atoms: 1_000_000,
        initial_subsidy_atoms: 100_000 / u128::from(cuts),
        reduction_interval_heights: cuts,
        reduction_numerator: 9,
        reduction_denominator: 10,
        work_share_numerator: 1,
        stake_share_numerator: 1,
        share_denominator: 2,
    })
    .unwrap()
}

fn after(state: &mut EmissionState, cuts: u64) -> u128 {
    (0..cuts)
        .map(|_| state.next_cut_reward().unwrap().scheduled_atoms)
        .last()
        .unwrap()
}

#[test]
fn rules_with_another_day_length_finish_the_interval_in_progress_unchanged() {
    let before = policy(10).in_schedule(DayCalendar::in_schedule(DAYS[0], &DAYS));
    let later = policy(4).in_schedule(DayCalendar::in_schedule(DAYS[1], &DAYS));

    let mut state = EmissionState::new(before).unwrap();
    assert_eq!(after(&mut state, 13), 9_000);
    let mut alone = EmissionState::new(policy(10)).unwrap();
    after(&mut alone, 13);
    assert_eq!(
        state.record(),
        alone.record(),
        "a node without the upgrade agrees until it activates"
    );

    let mut state = state.record().state(later).unwrap();
    assert_eq!(
        (state.interval(), state.cuts_remaining_in_interval()),
        (1, 7)
    );
    assert_eq!(after(&mut state, 7), 9_000);
    assert_eq!(state.height(), 20);
    assert_eq!(state.cuts_remaining_in_interval(), 0);
    assert_eq!(state.scheduled_atoms(), 190_000);

    assert_eq!(after(&mut state, 1), 20_250);
    assert_eq!(
        (state.interval(), state.cuts_remaining_in_interval()),
        (2, 3)
    );
    after(&mut state, 3);
    assert_eq!(state.scheduled_atoms(), 271_000);
    assert_eq!(after(&mut state, 1), 18_225);
    assert_eq!((state.interval(), state.height()), (3, 25));
    state.record().state(later).unwrap();
}

#[test]
fn a_state_off_the_calendar_is_refused() {
    let later = policy(4).in_schedule(DayCalendar::in_schedule(DAYS[1], &DAYS));
    let mut state = EmissionState::new(policy(10)).unwrap();
    after(&mut state, 21);

    assert!(
        state.record().state(later).is_err(),
        "under the schedule the third interval has four cuts, not ten"
    );
}
