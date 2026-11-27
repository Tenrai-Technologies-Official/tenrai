use crate::api::unbonding::Clock;
use tenrai_traidag::{EpochRules, StakePositionLifecycle, UnbondingSchedule};

fn clock() -> Clock {
    Clock {
        head: 150,
        cut_interval_millis: 2_500,
        epochs: EpochRules::tenrai_daily(100).unwrap(),
        delay_cuts: 1_000,
        evidence_window_cuts: 10,
    }
}

fn exit(height: u64) -> StakePositionLifecycle {
    StakePositionLifecycle::ExitRequested {
        exit_request_height: height,
    }
}

#[test]
fn a_bonded_position_has_no_withdrawal_time() {
    assert_eq!(
        clock().withdrawable_height(StakePositionLifecycle::Bonded),
        None
    );
}

#[test]
fn an_unbonding_position_is_exact() {
    let schedule = UnbondingSchedule::new(140, 140, 1_000, 10).unwrap();
    let height = clock()
        .withdrawable_height(StakePositionLifecycle::Unbonding(schedule))
        .unwrap();
    assert_eq!(height, 1_140);
    assert_eq!(clock().cuts_until(height), 990);
    assert_eq!(clock().millis_for(990), 2_475_000);
}

#[test]
fn a_withdrawable_position_has_nothing_left_to_wait() {
    let schedule = UnbondingSchedule::new(10, 10, 100, 10).unwrap();
    let height = clock()
        .withdrawable_height(StakePositionLifecycle::Unbonding(schedule))
        .unwrap();
    assert_eq!(clock().cuts_until(height), 0);
}

#[test]
fn an_exit_keeps_its_request_anchored_unbonding_deadline() {
    assert_eq!(clock().withdrawable_height(exit(150)), Some(1_150));
    assert_eq!(clock().withdrawable_height(exit(198)), Some(1_198));
    assert_eq!(clock().withdrawable_height(exit(199)), Some(1_199));
}

#[test]
fn a_snapshot_release_estimate_uses_the_activation_cut() {
    let clock = Clock {
        delay_cuts: 1,
        evidence_window_cuts: 1,
        ..clock()
    };
    assert_eq!(clock.withdrawable_height(exit(198)), Some(201));
}

#[test]
fn an_overdue_exit_never_reports_a_past_withdrawal_height() {
    let late = Clock {
        head: 2_000,
        ..clock()
    };
    assert_eq!(late.withdrawable_height(exit(150)), Some(2_011));
}

#[test]
fn a_release_follows_the_days_of_an_upgraded_chain() {
    let (rules, _) = crate::chain::engine::tests::manifest_with_upgrade(40)
        .build()
        .unwrap();
    let epochs = rules.epochs();
    let first_long_day = epochs.epoch_start_height(1).unwrap();
    let clock = Clock {
        head: first_long_day,
        epochs,
        delay_cuts: 1,
        evidence_window_cuts: 1,
        ..clock()
    };
    assert_eq!(
        clock.withdrawable_height(exit(first_long_day + 40)),
        Some(epochs.epoch_start_height(2).unwrap() + 1),
        "the second day after the upgrade is longer than the first"
    );
    assert_ne!(
        epochs.epoch_length(1).unwrap(),
        epochs.epoch_length(0).unwrap()
    );
}
