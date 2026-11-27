use super::*;

#[test]
fn two_days_is_the_default_at_the_launch_cadence() {
    let policy = PruningPolicy::default_for_cadence(2_500).unwrap();
    assert_eq!(policy.days(), 2);
    assert_eq!(policy.retained_cuts(), 69_120);
}

#[test]
fn configured_retention_has_exact_cut_horizons() {
    assert_eq!(
        PruningPolicy::new(1, 2_500).unwrap().retained_cuts(),
        34_560
    );
    assert_eq!(
        PruningPolicy::new(999, 2_500).unwrap().retained_cuts(),
        34_525_440
    );
    assert_eq!(
        RetentionMode::pruned(3, 2_500),
        Ok(RetentionMode::Pruned(PruningPolicy::new(3, 2_500).unwrap()))
    );
}

#[test]
fn high_rate_testnet_keeps_the_same_wall_clock_horizon() {
    let release = PruningPolicy::new(3, 2_500).unwrap();
    let testnet_100 = PruningPolicy::new(3, 1_500).unwrap();

    assert_eq!(release.retained_cuts(), 103_680);
    assert_eq!(testnet_100.retained_cuts(), 172_800);
    assert_eq!(
        release.retained_cuts() * 2_500,
        testnet_100.retained_cuts() * 1_500
    );
}

#[test]
fn retention_floor_keeps_the_requested_number_of_finalized_cuts() {
    let policy = PruningPolicy::new(1, 2_500).unwrap();
    assert_eq!(policy.target_floor(0), 0);
    assert_eq!(policy.target_floor(34_559), 0);
    assert_eq!(policy.target_floor(34_560), 1);
}

#[test]
fn invalid_operator_values_are_rejected() {
    assert_eq!(
        PruningPolicy::new(0, 2_500),
        Err(PruningPolicyError::DayRange)
    );
    assert_eq!(
        PruningPolicy::new(1_000, 2_500),
        Err(PruningPolicyError::DayRange)
    );
    assert_eq!(
        PruningPolicy::new(3, 0),
        Err(PruningPolicyError::ZeroCadence)
    );
}

#[test]
fn non_dividing_cadence_rounds_up_to_preserve_the_horizon() {
    let policy = PruningPolicy::new(1, 3_000).unwrap();
    assert_eq!(policy.retained_cuts(), 28_800);

    let policy = PruningPolicy::new(1, 2_999).unwrap();
    assert_eq!(policy.retained_cuts(), 28_810);
}
