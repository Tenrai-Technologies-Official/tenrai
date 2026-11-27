use core::cmp::Ordering;

use super::U256;

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct U512 {
    limbs: [u64; 8],
}

impl U512 {
    pub const BITS: u32 = 512;
    pub const BYTES: usize = 64;
    pub const ZERO: Self = Self::from_limbs([0; 8]);
    pub const MAX: Self = Self::from_limbs([u64::MAX; 8]);

    pub const fn from_limbs(limbs: [u64; 8]) -> Self {
        Self { limbs }
    }

    pub const fn limbs(self) -> [u64; 8] {
        self.limbs
    }

    pub const fn is_zero(self) -> bool {
        let mut index = 0;
        while index < 8 {
            if self.limbs[index] != 0 {
                return false;
            }
            index += 1;
        }
        true
    }

    pub const fn from_u256(value: U256) -> Self {
        let lower = value.limbs();
        Self::from_limbs([lower[0], lower[1], lower[2], lower[3], 0, 0, 0, 0])
    }

    pub const fn low_u256(self) -> U256 {
        U256::from_limbs([self.limbs[0], self.limbs[1], self.limbs[2], self.limbs[3]])
    }

    pub const fn high_u256(self) -> U256 {
        U256::from_limbs([self.limbs[4], self.limbs[5], self.limbs[6], self.limbs[7]])
    }

    pub const fn try_to_u256(self) -> Option<U256> {
        if self.limbs[4] == 0 && self.limbs[5] == 0 && self.limbs[6] == 0 && self.limbs[7] == 0 {
            Some(self.low_u256())
        } else {
            None
        }
    }

    pub const fn clamp_u256(self) -> U256 {
        match self.try_to_u256() {
            Some(value) => value,
            None => U256::MAX,
        }
    }

    pub const fn to_be_bytes(self) -> [u8; Self::BYTES] {
        let mut bytes = [0; Self::BYTES];
        let mut index = 0;
        while index < 8 {
            let offset = (7 - index) * 8;
            let limb = self.limbs[index].to_be_bytes();
            bytes[offset] = limb[0];
            bytes[offset + 1] = limb[1];
            bytes[offset + 2] = limb[2];
            bytes[offset + 3] = limb[3];
            bytes[offset + 4] = limb[4];
            bytes[offset + 5] = limb[5];
            bytes[offset + 6] = limb[6];
            bytes[offset + 7] = limb[7];
            index += 1;
        }
        bytes
    }

    pub const fn from_be_bytes(bytes: [u8; Self::BYTES]) -> Self {
        let mut limbs = [0; 8];
        let mut index = 0;
        while index < 8 {
            let offset = index * 8;
            let limb = u64::from_be_bytes([
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
                bytes[offset + 4],
                bytes[offset + 5],
                bytes[offset + 6],
                bytes[offset + 7],
            ]);
            limbs[7 - index] = limb;
            index += 1;
        }
        Self::from_limbs(limbs)
    }

    pub fn from_be_slice(bytes: &[u8]) -> Option<Self> {
        let bytes: [u8; Self::BYTES] = bytes.try_into().ok()?;
        Some(Self::from_be_bytes(bytes))
    }

    pub fn checked_add(self, rhs: Self) -> Option<Self> {
        let mut limbs = [0; 8];
        let mut carry = false;
        for (index, limb) in limbs.iter_mut().enumerate() {
            let (base, base_carry) = self.limbs[index].overflowing_add(rhs.limbs[index]);
            let (sum, extra_carry) = base.overflowing_add(u64::from(carry));
            *limb = sum;
            carry = base_carry || extra_carry;
        }
        if carry {
            None
        } else {
            Some(Self::from_limbs(limbs))
        }
    }

    pub fn checked_sub(self, rhs: Self) -> Option<Self> {
        let mut limbs = [0; 8];
        let mut borrow = false;
        for (index, limb) in limbs.iter_mut().enumerate() {
            let (base, base_borrow) = self.limbs[index].overflowing_sub(rhs.limbs[index]);
            let (difference, extra_borrow) = base.overflowing_sub(u64::from(borrow));
            *limb = difference;
            borrow = base_borrow || extra_borrow;
        }
        if borrow {
            None
        } else {
            Some(Self::from_limbs(limbs))
        }
    }

    pub const fn bit_len(self) -> u32 {
        let mut index = 8;
        while index > 0 {
            index -= 1;
            let limb = self.limbs[index];
            if limb != 0 {
                return (index as u32) * 64 + (64 - limb.leading_zeros());
            }
        }
        0
    }

    pub fn checked_shl(self, amount: u32) -> Option<Self> {
        if amount >= Self::BITS {
            return None;
        }
        let word_shift = (amount / 64) as usize;
        let bit_shift = amount % 64;
        let mut limbs = [0; 8];
        for source in 0..8 {
            let destination = source + word_shift;
            if destination < 8 {
                limbs[destination] |= self.limbs[source] << bit_shift;
            }
            if bit_shift != 0 && destination + 1 < 8 {
                limbs[destination + 1] |= self.limbs[source] >> (64 - bit_shift);
            }
        }
        Some(Self::from_limbs(limbs))
    }

    pub fn checked_shr(self, amount: u32) -> Option<Self> {
        if amount >= Self::BITS {
            return None;
        }
        let word_shift = (amount / 64) as usize;
        let bit_shift = amount % 64;
        let mut limbs = [0; 8];
        for (destination, limb) in limbs.iter_mut().enumerate() {
            let source = destination + word_shift;
            if source < 8 {
                *limb |= self.limbs[source] >> bit_shift;
            }
            if bit_shift != 0 && source + 1 < 8 {
                *limb |= self.limbs[source + 1] << (64 - bit_shift);
            }
        }
        Some(Self::from_limbs(limbs))
    }

    pub fn checked_shl_exact(self, amount: u32) -> Option<Self> {
        let shifted = self.checked_shl(amount)?;
        if shifted.checked_shr(amount) == Some(self) {
            Some(shifted)
        } else {
            None
        }
    }

    pub fn div_rem_u64(self, divisor: u64) -> Option<(Self, u64)> {
        if divisor == 0 {
            return None;
        }
        let mut quotient = [0; 8];
        let mut remainder = 0_u64;
        for index in (0..8).rev() {
            let dividend = ((remainder as u128) << 64) | self.limbs[index] as u128;
            quotient[index] = (dividend / divisor as u128) as u64;
            remainder = (dividend % divisor as u128) as u64;
        }
        Some((Self::from_limbs(quotient), remainder))
    }
}

impl Ord for U512 {
    fn cmp(&self, other: &Self) -> Ordering {
        for index in (0..8).rev() {
            match self.limbs[index].cmp(&other.limbs[index]) {
                Ordering::Equal => {}
                order => return order,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for U512 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
