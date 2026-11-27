use thiserror::Error;

#[derive(Debug, Error, Eq, PartialEq)]
pub enum DistributionError {
    #[error("a distribution weight total must be positive")]
    ZeroWeight,
    #[error("cumulative distribution weight overflowed")]
    WeightOverflow,
    #[error("a distribution share exceeds the amount being split")]
    ShareOverflow,
}

/// `floor(a * b / d)`, with the product widened first.
pub fn mul_div_floor(a: u128, b: u128, d: u128) -> Option<u128> {
    if d == 0 {
        return None;
    }
    let (high, low) = widening_mul(a, b);
    if high == 0 {
        return Some(low / d);
    }
    Some(divide_256(high, low, d)?.0)
}

fn widening_mul(a: u128, b: u128) -> (u128, u128) {
    const MASK: u128 = u64::MAX as u128;
    let (a_low, a_high) = (a & MASK, a >> 64);
    let (b_low, b_high) = (b & MASK, b >> 64);

    let low_low = a_low * b_low;
    let low_high = a_low * b_high;
    let high_low = a_high * b_low;
    let high_high = a_high * b_high;

    let middle = (low_low >> 64) + (low_high & MASK) + (high_low & MASK);
    let low = (low_low & MASK) | (middle << 64);
    let high = high_high + (low_high >> 64) + (high_low >> 64) + (middle >> 64);
    (high, low)
}

fn divide_256(high: u128, low: u128, divisor: u128) -> Option<(u128, u128)> {
    if high >= divisor {
        // The quotient would not fit in 128 bits.
        return None;
    }
    let mut remainder = high;
    let mut quotient = 0_u128;
    for bit in (0..128).rev() {
        let carry = remainder >> 127;
        remainder = (remainder << 1) | ((low >> bit) & 1);
        if carry == 1 || remainder >= divisor {
            remainder = remainder.wrapping_sub(divisor);
            quotient |= 1 << bit;
        }
    }
    Some((quotient, remainder))
}

/// Cumulative-floor split: shares telescope to exactly `amount`, no remainder.
pub fn cumulative_floor_split(
    amount: u128,
    weights: &[u128],
) -> Result<Vec<u128>, DistributionError> {
    let total = weights
        .iter()
        .try_fold(0_u128, |sum, weight| sum.checked_add(*weight))
        .ok_or(DistributionError::WeightOverflow)?;
    if total == 0 {
        return Err(DistributionError::ZeroWeight);
    }

    let mut shares = Vec::with_capacity(weights.len());
    let mut cumulative = 0_u128;
    let mut previous = 0_u128;
    for weight in weights {
        cumulative = cumulative
            .checked_add(*weight)
            .ok_or(DistributionError::WeightOverflow)?;
        let boundary =
            mul_div_floor(amount, cumulative, total).ok_or(DistributionError::ShareOverflow)?;
        shares.push(
            boundary
                .checked_sub(previous)
                .ok_or(DistributionError::ShareOverflow)?,
        );
        previous = boundary;
    }
    Ok(shares)
}

#[cfg(test)]
#[path = "tests/distribution.rs"]
mod tests;
