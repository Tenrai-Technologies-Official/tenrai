use crate::daa_int::{I256, U256, U512};
use thiserror::Error;

const FRACTION_SCALE: u64 = 65_536;
const FRACTION_SHIFT: i64 = 16;
const POLYNOMIAL_C1: u128 = 195_766_423_245_049;
const POLYNOMIAL_C2: u128 = 971_821_376;
const POLYNOMIAL_C3: u128 = 5_127;
const POLYNOMIAL_ROUNDING: u128 = 1_u128 << 47;
/// Any 256-bit target is reached within this many half-lives of error.
const LIMIT_SEARCH_HALF_LIVES: u64 = 300;
/// Full anchors in a row mean more hashrate, one slow cut fills only one: from the second full
/// anchor in a row each adds this many times its surplus at once, on top of its count at close.
const FULL_RUN_EXTRA_GAIN: u64 = 3;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Target(U256);

impl Target {
    pub fn from_be_bytes(bytes: [u8; 32]) -> Result<Self, DaaError> {
        let target = Self(U256::from_be_bytes(bytes));
        (!target.0.is_zero())
            .then_some(target)
            .ok_or(DaaError::ZeroTarget)
    }

    pub const fn to_be_bytes(self) -> [u8; 32] {
        self.0.to_be_bytes()
    }

    const fn one() -> Self {
        Self(U256::ONE)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DaaParameters {
    initial_target: Target,
    maximum_target: Target,
    target_count_numerator: u64,
    target_count_denominator: u64,
    half_life_blocks: u64,
    error_denominator: u64,
}

impl DaaParameters {
    pub fn new(
        initial_target: Target,
        maximum_target: Target,
        target_count_numerator: u64,
        target_count_denominator: u64,
        half_life_blocks: u64,
    ) -> Result<Self, DaaError> {
        if initial_target > maximum_target {
            return Err(DaaError::TargetRange);
        }
        if target_count_numerator == 0 || target_count_denominator == 0 {
            return Err(DaaError::InvalidTargetCount);
        }
        if half_life_blocks == 0 {
            return Err(DaaError::InvalidHalfLife);
        }
        let error_denominator = target_count_denominator
            .checked_mul(half_life_blocks)
            .ok_or(DaaError::ParameterOverflow)?;
        Ok(Self {
            initial_target,
            maximum_target,
            target_count_numerator,
            target_count_denominator,
            half_life_blocks,
            error_denominator,
        })
    }

    pub const fn initial_target(self) -> Target {
        self.initial_target
    }

    pub const fn maximum_target(self) -> Target {
        self.maximum_target
    }

    pub const fn target_count_numerator(self) -> u64 {
        self.target_count_numerator
    }

    pub const fn target_count_denominator(self) -> u64 {
        self.target_count_denominator
    }

    pub const fn half_life_blocks(self) -> u64 {
        self.half_life_blocks
    }

    pub(crate) fn contribution(
        self,
        registered_blocks: u64,
        capacity_limited: bool,
    ) -> Result<I256, DaaError> {
        if registered_blocks == 0 {
            return Ok(I256::ZERO);
        }
        let expected = I256::from_nonnegative(U256::from_u64(self.target_count_numerator))
            .ok_or(DaaError::Arithmetic)?;
        let actual = U256::from_u64(self.target_count_denominator)
            .mul_u64(registered_blocks)
            .try_to_u256()
            .ok_or(DaaError::Arithmetic)?;
        let actual = I256::from_nonnegative(actual).ok_or(DaaError::Arithmetic)?;
        let contribution = expected.checked_sub(actual).ok_or(DaaError::Arithmetic)?;
        if capacity_limited && !contribution.is_negative() && !contribution.is_zero() {
            Ok(I256::ZERO)
        } else {
            Ok(contribution)
        }
    }

    /// Added once an anchor reaches `cap` right after a full one; `None` if a full anchor would not
    /// make the target harder.
    pub(crate) fn full_run_contribution(self, cap: u32) -> Result<Option<I256>, DaaError> {
        let contribution = self.contribution(u64::from(cap), false)?;
        if !contribution.is_negative() {
            return Ok(None);
        }
        contribution
            .checked_mul_u64(FULL_RUN_EXTRA_GAIN)
            .map(Some)
            .ok_or(DaaError::Arithmetic)
    }

    /// The error that keeps the target a controller reached under `before`. With another
    /// starting target there is nothing to carry over and the new one applies.
    pub(crate) fn carried_error(self, before: Self, error: I256) -> Result<I256, DaaError> {
        if self.initial_target != before.initial_target
            || self.maximum_target != before.maximum_target
        {
            return Ok(I256::ZERO);
        }
        error
            .checked_mul_u64(self.error_denominator)
            .and_then(|scaled| scaled.div_floor_u64(before.error_denominator))
            .ok_or(DaaError::Arithmetic)
    }

    pub fn target_from_error(self, error: I256) -> Result<Target, DaaError> {
        let scaled_error = error
            .checked_mul_u64(FRACTION_SCALE)
            .ok_or(DaaError::Arithmetic)?;
        let exponent = scaled_error
            .div_floor_u64(self.error_denominator)
            .ok_or(DaaError::Arithmetic)?;
        let whole = exponent
            .div_floor_u64(FRACTION_SCALE)
            .ok_or(DaaError::Arithmetic)?;
        let fraction = exponent
            .checked_sub(
                whole
                    .checked_mul_u64(FRACTION_SCALE)
                    .ok_or(DaaError::Arithmetic)?,
            )
            .ok_or(DaaError::Arithmetic)?;
        let fraction = fraction
            .try_to_u256()
            .and_then(U256::try_to_u64)
            .filter(|value| *value < FRACTION_SCALE)
            .ok_or(DaaError::Arithmetic)?;
        let factor = fixed_factor(fraction)?;
        let unshifted = self.initial_target.0.mul_u64(factor);
        let shift = whole
            .checked_sub(I256::from_i64(FRACTION_SHIFT))
            .ok_or(DaaError::Arithmetic)?;
        self.shift_and_clamp(unshifted, shift)
    }

    /// Cuts the error back to where the target reaches its limit, so idle time banks no debt.
    pub(crate) fn bounded_error(self, error: I256) -> Result<I256, DaaError> {
        let span = I256::from_nonnegative(U256::from_u64(self.error_denominator))
            .and_then(|unit| unit.checked_mul_u64(LIMIT_SEARCH_HALF_LIVES))
            .ok_or(DaaError::Arithmetic)?;
        let lowest = span.checked_neg().ok_or(DaaError::Arithmetic)?;
        let target = self.target_from_error(error)?;
        if target == self.maximum_target {
            let at_maximum = |target: Target| target == self.maximum_target;
            let high = error.min(span);
            if at_maximum(self.target_from_error(lowest)?)
                || !at_maximum(self.target_from_error(high)?)
            {
                return Ok(error);
            }
            return self.first_error(lowest, high, at_maximum);
        }
        if target == Target::one() {
            let above_one = |target: Target| target != Target::one();
            let low = error.max(lowest);
            if above_one(self.target_from_error(low)?) || !above_one(self.target_from_error(span)?)
            {
                return Ok(error);
            }
            return self
                .first_error(low, span, above_one)?
                .checked_sub(I256::ONE)
                .ok_or(DaaError::Arithmetic);
        }
        Ok(error)
    }

    /// Binary search; `test` must fail at `low` and pass at `high`.
    fn first_error(
        self,
        mut low: I256,
        mut high: I256,
        test: impl Fn(Target) -> bool,
    ) -> Result<I256, DaaError> {
        loop {
            let gap = high.checked_sub(low).ok_or(DaaError::Arithmetic)?;
            if gap <= I256::ONE {
                return Ok(high);
            }
            let middle = gap
                .div_floor_u64(2)
                .and_then(|half| low.checked_add(half))
                .ok_or(DaaError::Arithmetic)?;
            if test(self.target_from_error(middle)?) {
                high = middle;
            } else {
                low = middle;
            }
        }
    }

    fn shift_and_clamp(self, value: U512, shift: I256) -> Result<Target, DaaError> {
        if !shift.is_negative() {
            let shift = shift.try_to_u256().ok_or(DaaError::Arithmetic)?;
            let maximum_bits = u64::from(self.maximum_target.0.bit_len());
            if shift.try_to_u64().is_none() || shift > U256::from_u64(maximum_bits) {
                return Ok(self.maximum_target);
            }
            let shift = shift.try_to_u64().ok_or(DaaError::Arithmetic)?;
            if shift >= maximum_bits {
                return Ok(self.maximum_target);
            }
            let shifted_limit = self
                .maximum_target
                .0
                .checked_shr(shift as u32)
                .ok_or(DaaError::Arithmetic)?;
            if value > U512::from_u256(shifted_limit) {
                return Ok(self.maximum_target);
            }
            let value = value
                .checked_shl(shift as u32)
                .ok_or(DaaError::Arithmetic)?;
            return target_from_raw(value.try_to_u256().ok_or(DaaError::Arithmetic)?);
        }

        let right_shift = match I256::ZERO.checked_sub(shift) {
            Some(value) => value,
            None => return Ok(Target::one()),
        };
        let right_shift = right_shift.try_to_u256().ok_or(DaaError::Arithmetic)?;
        let value_bits = u64::from(value.bit_len());
        if right_shift.try_to_u64().is_none() || right_shift >= U256::from_u64(value_bits) {
            return Ok(Target::one());
        }
        let right_shift = right_shift.try_to_u64().ok_or(DaaError::Arithmetic)?;
        let value = value
            .checked_shr(right_shift as u32)
            .ok_or(DaaError::Arithmetic)?;
        let Some(value) = value.try_to_u256() else {
            return Ok(self.maximum_target);
        };
        if value > self.maximum_target.0 {
            Ok(self.maximum_target)
        } else {
            target_from_raw(value)
        }
    }
}

fn fixed_factor(fraction: u64) -> Result<u64, DaaError> {
    let fraction = u128::from(fraction);
    let squared = fraction.checked_mul(fraction).ok_or(DaaError::Arithmetic)?;
    let cubed = squared.checked_mul(fraction).ok_or(DaaError::Arithmetic)?;
    let polynomial = POLYNOMIAL_C1
        .checked_mul(fraction)
        .and_then(|value| value.checked_add(POLYNOMIAL_C2.checked_mul(squared)?))
        .and_then(|value| value.checked_add(POLYNOMIAL_C3.checked_mul(cubed)?))
        .and_then(|value| value.checked_add(POLYNOMIAL_ROUNDING))
        .ok_or(DaaError::Arithmetic)?;
    let factor = u128::from(FRACTION_SCALE)
        .checked_add(polynomial >> 48)
        .ok_or(DaaError::Arithmetic)?;
    u64::try_from(factor).map_err(|_| DaaError::Arithmetic)
}

fn target_from_raw(value: U256) -> Result<Target, DaaError> {
    if value.is_zero() {
        Ok(Target::one())
    } else {
        Ok(Target(value))
    }
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum DaaError {
    #[error("proof-of-work target must be positive")]
    ZeroTarget,
    #[error("initial target exceeds the maximum target")]
    TargetRange,
    #[error("target count ratio is invalid")]
    InvalidTargetCount,
    #[error("difficulty half-life must be positive")]
    InvalidHalfLife,
    #[error("difficulty parameters overflow their fixed range")]
    ParameterOverflow,
    #[error("difficulty arithmetic exceeded its fixed range")]
    Arithmetic,
}
