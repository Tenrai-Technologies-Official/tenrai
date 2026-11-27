use super::{DaaError, Target, WorkRateProfile};
use crate::daa_int::{U256, U512};
use thiserror::Error;

/// Genesis target from a measured TenQ rate; release tooling only, never used at consensus time.
pub fn calibrated_initial_target(
    profile: WorkRateProfile,
    starting_blocks_per_second: u32,
    aggregate_hashes_per_second: u64,
    pow_limit: Target,
) -> Result<Target, DifficultyCalibrationError> {
    let nominal = profile.work_blocks_per_second();
    if starting_blocks_per_second == 0 || starting_blocks_per_second > nominal {
        return Err(DifficultyCalibrationError::StartingRate);
    }
    if aggregate_hashes_per_second <= u64::from(starting_blocks_per_second) {
        return Err(DifficultyCalibrationError::InsufficientHashrate);
    }

    let target = probability_target(
        u64::from(starting_blocks_per_second),
        aggregate_hashes_per_second,
    )?;
    if target > pow_limit {
        return Err(DifficultyCalibrationError::PowLimit);
    }
    Ok(target)
}

fn probability_target(
    starting_blocks_per_second: u64,
    aggregate_hashes_per_second: u64,
) -> Result<Target, DifficultyCalibrationError> {
    let two_to_256 = U512::from_limbs([0, 0, 0, 0, 1, 0, 0, 0]);
    let (whole, remainder) = two_to_256
        .div_rem_u64(aggregate_hashes_per_second)
        .ok_or(DifficultyCalibrationError::Arithmetic)?;
    let whole = whole
        .try_to_u256()
        .ok_or(DifficultyCalibrationError::Arithmetic)?;
    let whole = whole.mul_u64(starting_blocks_per_second);
    let fraction = U256::from_u64(remainder).mul_u64(starting_blocks_per_second);
    let (fraction, _) = fraction
        .div_rem_u64(aggregate_hashes_per_second)
        .ok_or(DifficultyCalibrationError::Arithmetic)?;
    let probability = whole
        .checked_add(fraction)
        .and_then(U512::try_to_u256)
        .ok_or(DifficultyCalibrationError::Arithmetic)?;
    let target = probability
        .checked_sub(U256::ONE)
        .ok_or(DifficultyCalibrationError::Arithmetic)?;
    Target::from_be_bytes(target.to_be_bytes()).map_err(DifficultyCalibrationError::Target)
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum DifficultyCalibrationError {
    #[error("starting block rate must be positive and no higher than the profile rate")]
    StartingRate,
    #[error("aggregate hashrate must exceed the requested starting block rate")]
    InsufficientHashrate,
    #[error("calculated target exceeds the configured proof-of-work limit")]
    PowLimit,
    #[error("difficulty calibration arithmetic overflowed")]
    Arithmetic,
    #[error(transparent)]
    Target(#[from] DaaError),
}

#[cfg(test)]
#[path = "tests/calibration.rs"]
mod tests;
