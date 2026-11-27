use super::*;
use crate::daa_int::I256;

fn target(value: u64) -> Target {
    let mut bytes = [0; 32];
    bytes[24..].copy_from_slice(&value.to_be_bytes());
    Target::from_be_bytes(bytes).unwrap()
}

fn target_value(target: Target) -> u64 {
    u64::from_be_bytes(target.to_be_bytes()[24..].try_into().unwrap())
}

fn parameters() -> DaaParameters {
    DaaParameters::new(target(1_000), target(8_000), 125, 2, 22_500).unwrap()
}

pub(super) fn reference_target(error: i64) -> u64 {
    const SCALE: i128 = 65_536;
    const DENOMINATOR: i128 = 45_000;
    let exponent = (i128::from(error) * SCALE).div_euclid(DENOMINATOR);
    let whole = exponent.div_euclid(SCALE);
    let fraction = (exponent - whole * SCALE) as u128;
    let factor = 65_536_u128
        + ((195_766_423_245_049_u128 * fraction
            + 971_821_376_u128 * fraction * fraction
            + 5_127_u128 * fraction * fraction * fraction
            + (1_u128 << 47))
            >> 48);
    let unshifted = 1_000_u128 * factor;
    let shift = whole - 16;
    let raw = if shift >= 0 {
        unshifted.checked_shl(shift as u32).unwrap_or(u128::MAX)
    } else {
        let right = shift.checked_neg().unwrap_or(i128::MAX);
        if right >= i128::from(u128::BITS) {
            0
        } else {
            unshifted >> right as u32
        }
    };
    u64::try_from(raw.clamp(1, 8_000)).unwrap()
}

#[test]
fn parameters_require_manifest_values() {
    assert_eq!(Target::from_be_bytes([0; 32]), Err(DaaError::ZeroTarget));
    assert_eq!(
        DaaParameters::new(target(2), target(1), 125, 2, 22_500),
        Err(DaaError::TargetRange)
    );
    assert_eq!(
        DaaParameters::new(target(1), target(2), 125, 0, 22_500),
        Err(DaaError::InvalidTargetCount)
    );
    assert_eq!(
        DaaParameters::new(target(1), target(2), 125, 2, 0),
        Err(DaaError::InvalidHalfLife)
    );
    assert_eq!(
        DaaParameters::new(target(1), target(2), 125, u64::MAX, 2),
        Err(DaaError::ParameterOverflow)
    );
}

#[test]
fn extreme_fixed_width_errors_fail_closed_without_wrapping() {
    let parameters = parameters();
    assert_eq!(
        parameters.target_from_error(I256::MAX),
        Err(DaaError::Arithmetic)
    );
    assert_eq!(
        parameters.target_from_error(I256::MIN),
        Err(DaaError::Arithmetic)
    );
}

#[test]
fn fixed_point_target_matches_half_life_edges() {
    let parameters = parameters();
    let denominator = parameters.target_count_denominator() * parameters.half_life_blocks();

    assert_eq!(
        target_value(parameters.target_from_error(I256::ZERO).unwrap()),
        1_000
    );
    assert_eq!(
        target_value(
            parameters
                .target_from_error(I256::from_i64(denominator as i64))
                .unwrap()
        ),
        2_000
    );
    assert_eq!(
        target_value(
            parameters
                .target_from_error(I256::from_i64(-(denominator as i64)))
                .unwrap()
        ),
        500
    );
    assert_eq!(
        target_value(
            parameters
                .target_from_error(I256::from_i64((denominator * 8) as i64))
                .unwrap()
        ),
        8_000
    );
}

#[test]
fn fixed_width_evaluation_matches_a_small_integer_reference() {
    let parameters = parameters();
    for error in [
        -900_000, -90_001, -45_001, -45_000, -44_999, -12_345, -1, 0, 1, 12_345, 44_999, 45_000,
        45_001, 90_001, 900_000,
    ] {
        let actual = parameters.target_from_error(I256::from_i64(error)).unwrap();
        assert_eq!(
            target_value(actual),
            reference_target(error),
            "error={error}"
        );
    }
}

#[test]
fn right_shift_overflow_clamps_to_the_maximum_target() {
    let maximum = Target::from_be_bytes([u8::MAX; 32]).unwrap();
    let parameters = DaaParameters::new(maximum, maximum, 125, 2, 22_500).unwrap();

    // The factor is 2^16 here; one right shift still exceeds 256 bits, so the protocol clamps.
    assert_eq!(
        parameters.target_from_error(I256::from_i64(675_000)),
        Ok(maximum)
    );
}

#[test]
fn capacity_filter_discards_only_positive_shortfall() {
    let parameters = parameters();
    assert_eq!(parameters.contribution(1, false), Ok(I256::from_i64(123)));
    assert_eq!(parameters.contribution(1, true), Ok(I256::ZERO));
    assert_eq!(parameters.contribution(100, false), Ok(I256::from_i64(-75)));
    assert_eq!(parameters.contribution(100, true), Ok(I256::from_i64(-75)));
}

#[test]
fn an_anchor_without_registered_work_contributes_nothing() {
    let parameters = parameters();
    assert_eq!(parameters.contribution(0, false), Ok(I256::ZERO));
    assert_eq!(parameters.contribution(0, true), Ok(I256::ZERO));
}

#[test]
fn a_run_of_full_anchors_adds_three_times_its_surplus() {
    let parameters = parameters();
    assert_eq!(
        parameters.full_run_contribution(63),
        Ok(Some(I256::from_i64(-3)))
    );
    assert_eq!(
        parameters.full_run_contribution(192),
        Ok(Some(I256::from_i64(3 * (125 - 2 * 192))))
    );
    assert_eq!(parameters.full_run_contribution(62), Ok(None));
}

#[test]
fn bounded_error_stops_where_the_target_reaches_a_limit() {
    let parameters = parameters();
    let ceiling = parameters.bounded_error(I256::from_i64(i64::MAX)).unwrap();
    assert_eq!(ceiling, I256::from_i64(135_000));
    assert_eq!(parameters.target_from_error(ceiling), Ok(target(8_000)));
    assert!(
        parameters
            .target_from_error(ceiling.checked_sub(I256::ONE).unwrap())
            .unwrap()
            < target(8_000)
    );

    let floor = parameters.bounded_error(I256::from_i64(i64::MIN)).unwrap();
    assert_eq!(
        target_value(parameters.target_from_error(floor).unwrap()),
        1
    );
    assert!(
        target_value(
            parameters
                .target_from_error(floor.checked_add(I256::ONE).unwrap())
                .unwrap()
        ) > 1
    );

    for error in [-100_000_i64, -1, 0, 1, 134_999] {
        assert_eq!(
            parameters.bounded_error(I256::from_i64(error)),
            Ok(I256::from_i64(error))
        );
    }
    assert_eq!(parameters.bounded_error(ceiling), Ok(ceiling));
    assert_eq!(parameters.bounded_error(floor), Ok(floor));
}
