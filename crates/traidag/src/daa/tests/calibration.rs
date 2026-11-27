use super::*;

fn target(bytes: [u8; 32]) -> Target {
    Target::from_be_bytes(bytes).unwrap()
}

#[test]
fn a_half_probability_target_is_exact() {
    let mut expected = [u8::MAX; 32];
    expected[0] = 0x7f;
    assert_eq!(
        calibrated_initial_target(WorkRateProfile::release(), 50, 100, target([u8::MAX; 32])),
        Ok(target(expected))
    );
}

#[test]
fn a_quarter_probability_target_is_exact() {
    let mut expected = [u8::MAX; 32];
    expected[0] = 0x3f;
    assert_eq!(
        calibrated_initial_target(WorkRateProfile::release(), 50, 200, target([u8::MAX; 32])),
        Ok(target(expected))
    );
}

#[test]
fn calibration_rejects_unsafe_or_unrepresentable_inputs() {
    let maximum = target([u8::MAX; 32]);
    assert_eq!(
        calibrated_initial_target(WorkRateProfile::release(), 0, 1_000, maximum),
        Err(DifficultyCalibrationError::StartingRate)
    );
    assert_eq!(
        calibrated_initial_target(WorkRateProfile::release(), 51, 1_000, maximum),
        Err(DifficultyCalibrationError::StartingRate)
    );
    assert_eq!(
        calibrated_initial_target(WorkRateProfile::release(), 50, 50, maximum),
        Err(DifficultyCalibrationError::InsufficientHashrate)
    );
    let mut minimum = [0_u8; 32];
    minimum[31] = 1;
    assert_eq!(
        calibrated_initial_target(WorkRateProfile::release(), 50, 100, target(minimum)),
        Err(DifficultyCalibrationError::PowLimit)
    );
}
