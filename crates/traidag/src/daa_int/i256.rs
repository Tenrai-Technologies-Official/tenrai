use core::cmp::Ordering;

use super::{U256, U512};

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct I256 {
    bits: U256,
}

impl I256 {
    pub const ZERO: Self = Self::from_bits(U256::ZERO);
    pub const ONE: Self = Self::from_bits(U256::ONE);
    pub const NEG_ONE: Self = Self::from_bits(U256::MAX);
    pub const MIN: Self = Self::from_bits(U256::from_limbs([0, 0, 0, 1_u64 << 63]));
    pub const MAX: Self = Self::from_bits(U256::from_limbs([
        u64::MAX,
        u64::MAX,
        u64::MAX,
        (1_u64 << 63) - 1,
    ]));

    pub const fn from_bits(bits: U256) -> Self {
        Self { bits }
    }

    pub const fn bits(self) -> U256 {
        self.bits
    }

    pub fn from_i64(value: i64) -> Self {
        if value >= 0 {
            Self::from_bits(U256::from_u64(value as u64))
        } else {
            let magnitude = value.unsigned_abs();
            Self::from_bits(U256::ZERO.wrapping_sub(U256::from_u64(magnitude)))
        }
    }

    pub fn from_nonnegative(value: U256) -> Option<Self> {
        if !Self::from_bits(value).is_negative() {
            Some(Self::from_bits(value))
        } else {
            None
        }
    }

    pub const fn is_negative(self) -> bool {
        (self.bits.limbs()[3] & (1_u64 << 63)) != 0
    }

    pub const fn is_zero(self) -> bool {
        self.bits.is_zero()
    }

    pub const fn to_be_bytes(self) -> [u8; U256::BYTES] {
        self.bits.to_be_bytes()
    }

    pub const fn from_be_bytes(bytes: [u8; U256::BYTES]) -> Self {
        Self::from_bits(U256::from_be_bytes(bytes))
    }

    pub fn from_be_slice(bytes: &[u8]) -> Option<Self> {
        Some(Self::from_bits(U256::from_be_slice(bytes)?))
    }

    pub const fn try_to_u256(self) -> Option<U256> {
        if self.is_negative() {
            None
        } else {
            Some(self.bits)
        }
    }

    pub fn try_to_i64(self) -> Option<i64> {
        if self.is_negative() {
            let magnitude = self.unsigned_abs();
            let magnitude = magnitude.try_to_u64()?;
            if magnitude == (1_u64 << 63) {
                Some(i64::MIN)
            } else if magnitude < (1_u64 << 63) {
                Some(-(magnitude as i64))
            } else {
                None
            }
        } else {
            let value = self.bits.try_to_u64()?;
            i64::try_from(value).ok()
        }
    }

    pub fn clamp_i64(self) -> i64 {
        match self.try_to_i64() {
            Some(value) => value,
            None if self.is_negative() => i64::MIN,
            None => i64::MAX,
        }
    }

    pub fn unsigned_abs(self) -> U256 {
        if self.is_negative() {
            U256::ZERO.wrapping_sub(self.bits)
        } else {
            self.bits
        }
    }

    pub fn checked_neg(self) -> Option<Self> {
        if self == Self::MIN {
            None
        } else {
            Some(Self::from_bits(U256::ZERO.wrapping_sub(self.bits)))
        }
    }

    pub fn checked_add(self, rhs: Self) -> Option<Self> {
        let bits = self.bits.wrapping_add(rhs.bits);
        let result = Self::from_bits(bits);
        if self.is_negative() == rhs.is_negative() && result.is_negative() != self.is_negative() {
            None
        } else {
            Some(result)
        }
    }

    pub fn checked_sub(self, rhs: Self) -> Option<Self> {
        let bits = self.bits.wrapping_sub(rhs.bits);
        let result = Self::from_bits(bits);
        if self.is_negative() != rhs.is_negative() && result.is_negative() != self.is_negative() {
            None
        } else {
            Some(result)
        }
    }

    pub fn checked_mul_u64(self, rhs: u64) -> Option<Self> {
        if rhs == 0 || self.is_zero() {
            return Some(Self::ZERO);
        }
        let product = self.unsigned_abs().mul_u64(rhs);
        Self::from_magnitude(product, self.is_negative())
    }

    pub fn div_floor_u64(self, divisor: u64) -> Option<Self> {
        let (quotient, remainder) = self.unsigned_abs().div_rem_u64(divisor)?;
        if !self.is_negative() {
            return Self::from_nonnegative(quotient);
        }
        let magnitude = if remainder == 0 {
            quotient
        } else {
            quotient.checked_add(U256::ONE)?
        };
        Self::from_magnitude(U512::from_u256(magnitude), true)
    }

    fn from_magnitude(magnitude: U512, negative: bool) -> Option<Self> {
        let magnitude = magnitude.try_to_u256()?;
        let limit = U256::ONE.checked_shl(255)?;
        if negative {
            if magnitude > limit {
                return None;
            }
            Some(Self::from_bits(U256::ZERO.wrapping_sub(magnitude)))
        } else if magnitude >= limit {
            None
        } else {
            Some(Self::from_bits(magnitude))
        }
    }
}

impl Ord for I256 {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self.is_negative(), other.is_negative()) {
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            _ => self.bits.cmp(&other.bits),
        }
    }
}

impl PartialOrd for I256 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
