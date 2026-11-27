use crate::MachineError;

/// Divides with round-to-nearest, ties-to-even semantics for signed integers.
pub fn round_even_div(numerator: i128, denominator: i128) -> Result<i128, MachineError> {
    if denominator <= 0 {
        return Err(MachineError::InvalidDenominator);
    }
    let quotient = numerator.div_euclid(denominator);
    let remainder = numerator.rem_euclid(denominator);
    let half = denominator / 2;
    if remainder > half || (denominator % 2 == 0 && remainder == half && quotient % 2 != 0) {
        quotient.checked_add(1).ok_or(MachineError::Overflow)
    } else {
        Ok(quotient)
    }
}

pub fn requantize_i8(value: i64, multiplier: i64, denominator: i64) -> Result<i8, MachineError> {
    if multiplier < 0 || denominator <= 0 {
        return Err(MachineError::InvalidDenominator);
    }
    let product = i128::from(value)
        .checked_mul(i128::from(multiplier))
        .ok_or(MachineError::Overflow)?;
    let rounded = round_even_div(product, i128::from(denominator))?;
    Ok(rounded.clamp(i128::from(i8::MIN), i128::from(i8::MAX)) as i8)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ties_round_to_even_on_both_sides_of_zero() {
        assert_eq!(round_even_div(1, 2), Ok(0));
        assert_eq!(round_even_div(3, 2), Ok(2));
        assert_eq!(round_even_div(5, 2), Ok(2));
        assert_eq!(round_even_div(-1, 2), Ok(0));
        assert_eq!(round_even_div(-3, 2), Ok(-2));
        assert_eq!(round_even_div(-5, 2), Ok(-2));
    }
}
