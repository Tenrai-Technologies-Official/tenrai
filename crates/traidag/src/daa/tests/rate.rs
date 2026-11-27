use super::*;

fn target(value: u64) -> Target {
    let mut bytes = [0; 32];
    bytes[24..].copy_from_slice(&value.to_be_bytes());
    Target::from_be_bytes(bytes).unwrap()
}

#[test]
fn release_profile_expects_a_hundred_and_twenty_five_blocks_a_cut() {
    let release = WorkRateProfile::release();
    assert_eq!(release.work_blocks_per_second(), 50);
    assert_eq!(release.target_cut_interval_millis(), 2_500);
    assert_eq!(
        release.expected_work_per_cut(),
        Ok(ExpectedWorkPerCut {
            numerator: 125,
            denominator: 1,
        })
    );
}

#[test]
fn testnet100_profile_expects_a_hundred_and_fifty_blocks_a_cut() {
    let testnet100 = WorkRateProfile::testnet_100();
    assert_eq!(testnet100.work_blocks_per_second(), 100);
    assert_eq!(testnet100.target_cut_interval_millis(), 1_500);
    assert_eq!(
        testnet100.expected_work_per_cut(),
        Ok(ExpectedWorkPerCut {
            numerator: 150,
            denominator: 1,
        })
    );
}

/// The rate over the cadence, with no rounding hidden in between.
#[test]
fn expected_work_is_the_rate_over_the_cadence() {
    for rate in [WorkRateProfile::release(), WorkRateProfile::testnet_100()] {
        let expected = rate.expected_work_per_cut().unwrap();
        assert_eq!(
            expected.numerator() * 1_000,
            u64::from(rate.work_blocks_per_second())
                * u64::from(rate.target_cut_interval_millis())
                * expected.denominator()
        );
    }
}

#[test]
fn testnet100_profile_preserves_per_second_capacity() {
    let release = OperatingWorkProfile::release();
    let rate_test = OperatingWorkProfile::testnet_100();

    assert_eq!(release.registration_block_cap(), 250);
    assert_eq!(release.execution_block_cap(), 256);
    assert_eq!(release.registration_window_heights(), 96);
    assert_eq!(release.daa_half_life_work_blocks(), 22_500);
    assert_eq!(release.daa_half_life_millis(), Ok(DAA_HALF_LIFE_MILLIS));
    assert_eq!(release.accounting_interval_cuts(), 34_560);
    assert_eq!(release.validate_timing(), Ok(()));
    assert_eq!(rate_test.registration_block_cap(), 300);
    assert_eq!(rate_test.execution_block_cap(), 300);
    assert_eq!(rate_test.registration_window_heights(), 96);
    assert_eq!(rate_test.daa_half_life_work_blocks(), 45_000);
    assert_eq!(rate_test.daa_half_life_millis(), Ok(DAA_HALF_LIFE_MILLIS));
    assert_eq!(rate_test.accounting_interval_cuts(), 57_600);
    assert_eq!(rate_test.validate_timing(), Ok(()));
    assert_eq!(rate_test.expected_work_per_cut().unwrap().numerator(), 150);
}

#[test]
fn operating_profiles_bind_the_transaction_target_to_the_work_rate() {
    let release = OperatingWorkProfile::release();
    let testnet100 = OperatingWorkProfile::testnet_100();

    assert_eq!(
        release
            .transaction_throughput()
            .transactions_per_work_block(),
        10
    );
    assert_eq!(release.target_transactions_per_second(), Ok(500));
    assert_eq!(
        release.expected_transactions_per_cut(),
        Ok(ExpectedTransactionsPerCut {
            numerator: 1_250,
            denominator: 1,
        })
    );
    assert_eq!(release.expected_work_per_cut().unwrap().ceil(), Ok(125));
    assert_eq!(release.registration_block_cap(), 250);
    assert_eq!(release.maximum_observed_blocks_per_anchor(), 250);

    assert_eq!(
        testnet100
            .transaction_throughput()
            .transactions_per_work_block(),
        10
    );
    assert_eq!(testnet100.target_transactions_per_second(), Ok(1_000));
    assert_eq!(
        testnet100.expected_transactions_per_cut(),
        Ok(ExpectedTransactionsPerCut {
            numerator: 1_500,
            denominator: 1,
        })
    );
    assert_eq!(testnet100.expected_work_per_cut().unwrap().ceil(), Ok(150));
    assert_eq!(testnet100.registration_block_cap(), 300);
    assert_eq!(testnet100.maximum_observed_blocks_per_anchor(), 300);
}

#[test]
fn profile_observation_caps_stay_below_three_nominal_work_batches() {
    for profile in [
        OperatingWorkProfile::release(),
        OperatingWorkProfile::testnet_100(),
    ] {
        let nominal = profile.expected_work_per_cut().unwrap().ceil().unwrap();
        assert!(
            profile.maximum_observed_blocks_per_anchor() < nominal * 3,
            "profile={profile:?}"
        );
    }
}

#[test]
fn profile_rejects_capacity_below_its_nominal_rate() {
    let release = OperatingWorkProfile::release();
    assert_eq!(
        release.validate_capacity(
            9,
            release.registration_block_cap(),
            release.execution_block_cap()
        ),
        Err(RateProfileError::TransactionCapacity)
    );
    assert_eq!(
        release.validate_capacity(10, 62, release.execution_block_cap()),
        Err(RateProfileError::RegistrationCapacity)
    );
    assert_eq!(
        release.validate_capacity(10, release.registration_block_cap(), 62),
        Err(RateProfileError::ExecutionCapacity)
    );
    assert_eq!(
        release.validate_capacity(
            10,
            release.registration_block_cap(),
            release.execution_block_cap(),
        ),
        Ok(())
    );
}

#[test]
fn profile_builds_daa_parameters_without_float_conversion() {
    let parameters = WorkRateProfile::release()
        .daa_parameters(target(1), target(2), 22_500)
        .unwrap();
    assert_eq!(parameters.target_count_numerator(), 125);
    assert_eq!(parameters.target_count_denominator(), 1);
}

#[test]
fn operating_profile_selects_its_own_daa_half_life() {
    let parameters = OperatingWorkProfile::testnet_100()
        .daa_parameters(target(1), target(2))
        .unwrap();
    assert_eq!(parameters.target_count_numerator(), 150);
    assert_eq!(parameters.target_count_denominator(), 1);
    assert_eq!(parameters.half_life_blocks(), 45_000);
}

#[test]
fn zero_rate_is_rejected() {
    assert_eq!(
        WorkRateProfile::new(0, consensus::MAINNET.cut_interval_millis).expected_work_per_cut(),
        Err(RateProfileError::ZeroRate)
    );
}
