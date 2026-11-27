use num_bigint::BigUint;
use num_traits::{One, ToPrimitive, Zero};
use std::{fmt, str::FromStr};
use thiserror::Error;

const FRACTION_BITS: usize = 32;
const MAX_DECIMAL_EXPONENT: i32 = 512;
const MAX_DECIMAL_BYTES: usize = 256;

/// Fixed-point share difficulty with 32 fractional bits.
#[derive(Clone, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ShareDifficulty(BigUint);

impl ShareDifficulty {
    pub fn one() -> Self {
        Self(scale())
    }

    pub fn maximum() -> Self {
        Self(maximum_raw())
    }

    pub fn from_u64(value: u64) -> Self {
        Self(BigUint::from(value) << FRACTION_BITS)
    }

    pub fn from_ratio(numerator: u64, denominator: u64) -> Option<Self> {
        (denominator != 0)
            .then(|| Self((BigUint::from(numerator) << FRACTION_BITS) / BigUint::from(denominator)))
    }

    /// Parses a positive decimal without floating point; fractions round up so a target never gets easier.
    pub fn parse_decimal(input: &str) -> Result<Self, DifficultyParseError> {
        let raw = parse_raw_decimal(input)?;
        if raw < scale() {
            return Err(DifficultyParseError::BelowOne);
        }
        Ok(Self(raw))
    }

    pub fn parse_positive_decimal(input: &str) -> Result<Self, DifficultyParseError> {
        let raw = parse_raw_decimal(input)?;
        if raw.is_zero() {
            return Err(DifficultyParseError::Invalid);
        }
        Ok(Self(raw))
    }

    fn from_raw(raw: BigUint) -> Result<Self, DifficultyParseError> {
        if raw > maximum_raw() {
            return Err(DifficultyParseError::TooLarge);
        }
        Ok(Self(raw))
    }

    /// Returns an approximate value for logs and JSON telemetry only.
    pub fn as_f64(&self) -> f64 {
        self.0.to_f64().unwrap_or(f64::MAX) / (1_u64 << FRACTION_BITS) as f64
    }

    pub fn scaled_u64(&self) -> Option<u64> {
        self.0.to_u64()
    }

    pub fn is_zero(&self) -> bool {
        self.0.is_zero()
    }

    pub fn checked_mul_u64(&self, factor: u64) -> Option<Self> {
        let raw = &self.0 * factor;
        (raw <= maximum_raw()).then_some(Self(raw))
    }

    pub fn clamp(&self, floor: &Self, ceiling: &Self) -> Self {
        if self < floor {
            floor.clone()
        } else if self > ceiling {
            ceiling.clone()
        } else {
            self.clone()
        }
    }

    pub fn scale_by(&self, factor: &Self) -> Self {
        let raw = (&self.0 * &factor.0) / scale();
        Self(raw.min(maximum_raw()))
    }

    pub fn add_assign(&mut self, other: &Self) {
        self.0 += &other.0;
    }
}

impl FromStr for ShareDifficulty {
    type Err = DifficultyParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse_decimal(value)
    }
}

impl fmt::Display for ShareDifficulty {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let whole = &self.0 / scale();
        let fraction = (&self.0 % scale()) * BigUint::from(1_000_000_000_u64) / scale();
        write!(formatter, "{whole}.{fraction:09}")
    }
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum DifficultyParseError {
    #[error("difficulty must be a positive decimal number")]
    Invalid,
    #[error("difficulty must be at least 1")]
    BelowOne,
    #[error("difficulty exceeds the supported share range")]
    TooLarge,
}

/// Returns the largest target that meets `difficulty`.
pub fn target_for(difficulty: &ShareDifficulty) -> [u8; 32] {
    if difficulty <= &ShareDifficulty::one() {
        return [u8::MAX; 32];
    }
    let target_plus_one = (BigUint::one() << (256 + FRACTION_BITS)) / &difficulty.0;
    if target_plus_one.is_zero() {
        return [0; 32];
    }
    let target = target_plus_one - BigUint::one();
    let bytes = target.to_bytes_be();
    debug_assert!(bytes.len() <= 32);
    let mut result = [0_u8; 32];
    result[32 - bytes.len()..].copy_from_slice(&bytes);
    result
}

/// Rounds Q224.32 difficulty down. Clamp issued work to the network target first.
pub fn difficulty_of(target: &[u8; 32]) -> ShareDifficulty {
    let denominator = BigUint::from_bytes_be(target) + BigUint::one();
    ShareDifficulty(((BigUint::one() << (256 + FRACTION_BITS)) / denominator).min(maximum_raw()))
}

pub fn format_difficulty(value: &ShareDifficulty) -> String {
    const UNITS: [(u64, &str); 5] = [
        (1_000_000_000_000_000, "P"),
        (1_000_000_000_000, "T"),
        (1_000_000_000, "G"),
        (1_000_000, "M"),
        (1_000, "k"),
    ];
    for (unit, suffix) in UNITS {
        let unit_raw = BigUint::from(unit) * scale();
        if value.0 >= unit_raw {
            return format_units(&value.0, &unit_raw, suffix);
        }
    }
    format_units(&value.0, &scale(), "")
}

/// Formats non-consensus telemetry values.
pub fn format_scaled(value: f64) -> String {
    let value = if value == 0.0 { 0.0 } else { value };
    const UNITS: [(f64, &str); 5] = [(1e15, "P"), (1e12, "T"), (1e9, "G"), (1e6, "M"), (1e3, "k")];
    UNITS.iter().find(|(scale, _)| value >= *scale).map_or_else(
        || format!("{value:.2}"),
        |(scale, unit)| format!("{:.2}{unit}", value / scale),
    )
}

fn decimal_parts(input: &str) -> Result<(BigUint, i32), DifficultyParseError> {
    let input = input.trim();
    if input.len() > MAX_DECIMAL_BYTES {
        return Err(DifficultyParseError::TooLarge);
    }
    let input = input.strip_prefix('+').unwrap_or(input);
    let (mantissa, exponent) = match input.find(['e', 'E']) {
        Some(index) => {
            if input[index + 1..].contains(['e', 'E']) {
                return Err(DifficultyParseError::Invalid);
            }
            let exponent = input[index + 1..]
                .parse::<i32>()
                .map_err(|_| DifficultyParseError::Invalid)?;
            (&input.as_bytes()[..index], exponent)
        }
        None => (input.as_bytes(), 0),
    };
    if exponent.unsigned_abs() > MAX_DECIMAL_EXPONENT as u32 {
        return Err(DifficultyParseError::TooLarge);
    }
    let mut digits = Vec::with_capacity(mantissa.len());
    let mut fraction = 0_i32;
    let mut dot = false;
    for byte in mantissa {
        match byte {
            b'0'..=b'9' => {
                digits.push(*byte);
                if dot {
                    fraction = fraction
                        .checked_add(1)
                        .ok_or(DifficultyParseError::TooLarge)?;
                }
            }
            b'.' if !dot => dot = true,
            _ => return Err(DifficultyParseError::Invalid),
        }
    }
    if digits.is_empty() {
        return Err(DifficultyParseError::Invalid);
    }
    let digits = BigUint::parse_bytes(&digits, 10).ok_or(DifficultyParseError::Invalid)?;
    let exponent = exponent
        .checked_sub(fraction)
        .ok_or(DifficultyParseError::TooLarge)?;
    Ok((digits, exponent))
}

fn parse_raw_decimal(input: &str) -> Result<BigUint, DifficultyParseError> {
    let (digits, exponent) = decimal_parts(input)?;
    let shifted = digits << FRACTION_BITS;
    let raw = if exponent >= 0 {
        shifted * pow10(exponent as u32)
    } else {
        div_ceil(shifted, pow10(exponent.unsigned_abs()))
    };
    ShareDifficulty::from_raw(raw).map(|value| value.0)
}

fn format_units(value: &BigUint, unit: &BigUint, suffix: &str) -> String {
    let scaled = value * BigUint::from(100_u8) / unit;
    let whole = &scaled / BigUint::from(100_u8);
    let fraction = (&scaled % BigUint::from(100_u8)).to_u8().unwrap_or(0);
    format!("{whole}.{fraction:02}{suffix}")
}

fn scale() -> BigUint {
    BigUint::one() << FRACTION_BITS
}

fn maximum_raw() -> BigUint {
    BigUint::one() << (256 + FRACTION_BITS)
}

fn pow10(exponent: u32) -> BigUint {
    BigUint::from(10_u8).pow(exponent)
}

fn div_ceil(numerator: BigUint, denominator: BigUint) -> BigUint {
    let quotient = &numerator / &denominator;
    if numerator % denominator == BigUint::zero() {
        quotient
    } else {
        quotient + BigUint::one()
    }
}

#[cfg(test)]
#[path = "tests/difficulty.rs"]
mod tests;
