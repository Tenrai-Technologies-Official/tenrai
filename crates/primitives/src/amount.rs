use crate::params::economics::{ATOMS_PER_TRAI, DECIMALS};
use thiserror::Error;

const ATOMS: u128 = ATOMS_PER_TRAI as u128;
const FRACTION_DIGITS: usize = DECIMALS as usize;
const MAX_DIGITS: usize = 39;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AmountParseError {
    #[error("amount is not a canonical unsigned decimal")]
    Decimal,
    #[error("amount has more than {DECIMALS} fractional places")]
    Precision,
    #[error("amount exceeds the supported range")]
    Overflow,
}

/// Parses a user-facing TRAI amount without floating-point arithmetic.
pub fn parse_trai_amount(value: &str) -> Result<u128, AmountParseError> {
    let (whole, fractional) = match value.split_once('.') {
        Some((whole, fractional)) => (whole, Some(fractional)),
        None => (value, None),
    };
    let whole = parse_canonical_unsigned(whole)?;
    let fractional = match fractional {
        Some("") => return Err(AmountParseError::Decimal),
        Some(value) if value.len() > FRACTION_DIGITS => return Err(AmountParseError::Precision),
        Some(value) if !value.bytes().all(|byte| byte.is_ascii_digit()) => {
            return Err(AmountParseError::Decimal);
        }
        Some(value) => value,
        None => "",
    };
    let mut fraction = fractional.to_owned();
    while fraction.len() < FRACTION_DIGITS {
        fraction.push('0');
    }
    let fraction = fraction
        .parse::<u128>()
        .map_err(|_| AmountParseError::Overflow)?;
    whole
        .checked_mul(ATOMS)
        .and_then(|amount| amount.checked_add(fraction))
        .ok_or(AmountParseError::Overflow)
}

/// Parses a canonical atomic-unit value from a wire/API representation.
pub fn parse_atomic_amount(value: &str) -> Result<u128, AmountParseError> {
    parse_canonical_unsigned(value)
}

pub fn format_trai_amount(atoms: u128) -> String {
    format!("{}.{:0FRACTION_DIGITS$}", atoms / ATOMS, atoms % ATOMS)
}

fn parse_canonical_unsigned(value: &str) -> Result<u128, AmountParseError> {
    let bytes = value.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_DIGITS
        || !bytes.iter().all(u8::is_ascii_digit)
        || (bytes.len() > 1 && bytes[0] == b'0')
    {
        return Err(AmountParseError::Decimal);
    }
    value.parse().map_err(|_| AmountParseError::Overflow)
}

#[cfg(test)]
mod tests;
