use core::cmp::Ordering;

use super::U512;

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct U256 {
    limbs: [u64; 4],
}

impl U256 {
    pub const BITS: u32 = 256;
    pub const BYTES: usize = 32;
    pub const ZERO: Self = Self::from_limbs([0, 0, 0, 0]);
    pub const ONE: Self = Self::from_limbs([1, 0, 0, 0]);
    pub const MAX: Self = Self::from_limbs([u64::MAX, u64::MAX, u64::MAX, u64::MAX]);

    pub const fn from_limbs(limbs: [u64; 4]) -> Self {
        Self { limbs }
    }

    pub const fn from_u64(value: u64) -> Self {
        Self::from_limbs([value, 0, 0, 0])
    }

    pub const fn from_u128(value: u128) -> Self {
        Self::from_limbs([value as u64, (value >> 64) as u64, 0, 0])
    }

    pub const fn limbs(self) -> [u64; 4] {
        self.limbs
    }

    pub const fn is_zero(self) -> bool {
        self.limbs[0] == 0 && self.limbs[1] == 0 && self.limbs[2] == 0 && self.limbs[3] == 0
    }

    pub const fn low_u64(self) -> u64 {
        self.limbs[0]
    }

    pub const fn try_to_u64(self) -> Option<u64> {
        if self.limbs[1] == 0 && self.limbs[2] == 0 && self.limbs[3] == 0 {
            Some(self.limbs[0])
        } else {
            None
        }
    }

    pub const fn clamp_u64(self) -> u64 {
        match self.try_to_u64() {
            Some(value) => value,
            None => u64::MAX,
        }
    }

    pub const fn to_be_bytes(self) -> [u8; Self::BYTES] {
        let mut bytes = [0; Self::BYTES];
        let mut index = 0;
        while index < 4 {
            let offset = (3 - index) * 8;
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
        let mut limbs = [0; 4];
        let mut index = 0;
        while index < 4 {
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
            limbs[3 - index] = limb;
            index += 1;
        }
        Self::from_limbs(limbs)
    }

    pub fn from_be_slice(bytes: &[u8]) -> Option<Self> {
        let bytes: [u8; Self::BYTES] = bytes.try_into().ok()?;
        Some(Self::from_be_bytes(bytes))
    }

    pub fn checked_add(self, rhs: Self) -> Option<Self> {
        let (limb0, carry0) = self.limbs[0].overflowing_add(rhs.limbs[0]);
        let (limb1_base, carry1_base) = self.limbs[1].overflowing_add(rhs.limbs[1]);
        let (limb1, carry1_extra) = limb1_base.overflowing_add(u64::from(carry0));
        let (limb2_base, carry2_base) = self.limbs[2].overflowing_add(rhs.limbs[2]);
        let (limb2, carry2_extra) =
            limb2_base.overflowing_add(u64::from(carry1_base || carry1_extra));
        let (limb3_base, carry3_base) = self.limbs[3].overflowing_add(rhs.limbs[3]);
        let (limb3, carry3_extra) =
            limb3_base.overflowing_add(u64::from(carry2_base || carry2_extra));
        if carry3_base || carry3_extra {
            None
        } else {
            Some(Self::from_limbs([limb0, limb1, limb2, limb3]))
        }
    }

    pub fn checked_sub(self, rhs: Self) -> Option<Self> {
        let (limb0, borrow0) = self.limbs[0].overflowing_sub(rhs.limbs[0]);
        let (limb1_base, borrow1_base) = self.limbs[1].overflowing_sub(rhs.limbs[1]);
        let (limb1, borrow1_extra) = limb1_base.overflowing_sub(u64::from(borrow0));
        let (limb2_base, borrow2_base) = self.limbs[2].overflowing_sub(rhs.limbs[2]);
        let (limb2, borrow2_extra) =
            limb2_base.overflowing_sub(u64::from(borrow1_base || borrow1_extra));
        let (limb3_base, borrow3_base) = self.limbs[3].overflowing_sub(rhs.limbs[3]);
        let (limb3, borrow3_extra) =
            limb3_base.overflowing_sub(u64::from(borrow2_base || borrow2_extra));
        if borrow3_base || borrow3_extra {
            None
        } else {
            Some(Self::from_limbs([limb0, limb1, limb2, limb3]))
        }
    }

    pub fn wrapping_add(self, rhs: Self) -> Self {
        let (limb0, carry0) = self.limbs[0].overflowing_add(rhs.limbs[0]);
        let (limb1_base, carry1_base) = self.limbs[1].overflowing_add(rhs.limbs[1]);
        let (limb1, carry1_extra) = limb1_base.overflowing_add(u64::from(carry0));
        let (limb2_base, carry2_base) = self.limbs[2].overflowing_add(rhs.limbs[2]);
        let (limb2, carry2_extra) =
            limb2_base.overflowing_add(u64::from(carry1_base || carry1_extra));
        let (limb3_base, _) = self.limbs[3].overflowing_add(rhs.limbs[3]);
        let (limb3, _) = limb3_base.overflowing_add(u64::from(carry2_base || carry2_extra));
        Self::from_limbs([limb0, limb1, limb2, limb3])
    }

    pub fn wrapping_sub(self, rhs: Self) -> Self {
        let (limb0, borrow0) = self.limbs[0].overflowing_sub(rhs.limbs[0]);
        let (limb1_base, borrow1_base) = self.limbs[1].overflowing_sub(rhs.limbs[1]);
        let (limb1, borrow1_extra) = limb1_base.overflowing_sub(u64::from(borrow0));
        let (limb2_base, borrow2_base) = self.limbs[2].overflowing_sub(rhs.limbs[2]);
        let (limb2, borrow2_extra) =
            limb2_base.overflowing_sub(u64::from(borrow1_base || borrow1_extra));
        let (limb3_base, _) = self.limbs[3].overflowing_sub(rhs.limbs[3]);
        let (limb3, _) = limb3_base.overflowing_sub(u64::from(borrow2_base || borrow2_extra));
        Self::from_limbs([limb0, limb1, limb2, limb3])
    }

    pub fn saturating_add(self, rhs: Self) -> Self {
        self.checked_add(rhs).unwrap_or(Self::MAX)
    }

    pub fn saturating_sub(self, rhs: Self) -> Self {
        self.checked_sub(rhs).unwrap_or(Self::ZERO)
    }

    pub const fn bit_len(self) -> u32 {
        let mut index = 4;
        while index > 0 {
            index -= 1;
            let limb = self.limbs[index];
            if limb != 0 {
                return (index as u32) * 64 + (64 - limb.leading_zeros());
            }
        }
        0
    }

    pub const fn bit(self, index: u32) -> Option<bool> {
        if index >= Self::BITS {
            return None;
        }
        let limb = (index / 64) as usize;
        Some((self.limbs[limb] & (1_u64 << (index % 64))) != 0)
    }

    pub fn with_bit(self, index: u32) -> Option<Self> {
        if index >= Self::BITS {
            return None;
        }
        let mut limbs = self.limbs;
        let limb = (index / 64) as usize;
        limbs[limb] |= 1_u64 << (index % 64);
        Some(Self::from_limbs(limbs))
    }

    pub fn checked_shl(self, amount: u32) -> Option<Self> {
        if amount >= Self::BITS {
            return None;
        }
        let word_shift = (amount / 64) as usize;
        let bit_shift = amount % 64;
        let mut limbs = [0; 4];
        for source in 0..4 {
            let destination = source + word_shift;
            if destination < 4 {
                limbs[destination] |= self.limbs[source] << bit_shift;
            }
            if bit_shift != 0 && destination + 1 < 4 {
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
        let mut limbs = [0; 4];
        for (destination, limb) in limbs.iter_mut().enumerate() {
            let source = destination + word_shift;
            if source < 4 {
                *limb |= self.limbs[source] >> bit_shift;
            }
            if bit_shift != 0 && source + 1 < 4 {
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
        let mut quotient = [0; 4];
        let mut remainder = 0_u64;
        for index in (0..4).rev() {
            let dividend = ((remainder as u128) << 64) | self.limbs[index] as u128;
            quotient[index] = (dividend / divisor as u128) as u64;
            remainder = (dividend % divisor as u128) as u64;
        }
        Some((Self::from_limbs(quotient), remainder))
    }

    pub fn mul_u64(self, rhs: u64) -> U512 {
        let mut limbs = [0; 8];
        let mut carry = 0_u128;
        for (index, limb) in limbs.iter_mut().enumerate().take(4) {
            let product = self.limbs[index] as u128 * rhs as u128 + carry;
            *limb = product as u64;
            carry = product >> 64;
        }
        limbs[4] = carry as u64;
        U512::from_limbs(limbs)
    }

    pub fn mul_u256(self, rhs: Self) -> U512 {
        let mut limbs = [0; 8];
        for left in 0..4 {
            let mut carry = 0_u128;
            for right in 0..4 {
                let index = left + right;
                let value = self.limbs[left] as u128 * rhs.limbs[right] as u128
                    + limbs[index] as u128
                    + carry;
                limbs[index] = value as u64;
                carry = value >> 64;
            }
            let mut index = left + 4;
            let mut value = carry as u64;
            loop {
                let (sum, overflow) = limbs[index].overflowing_add(value);
                limbs[index] = sum;
                if !overflow || index == 7 {
                    break;
                }
                index += 1;
                value = 1;
            }
        }
        U512::from_limbs(limbs)
    }
}

impl From<u64> for U256 {
    fn from(value: u64) -> Self {
        Self::from_u64(value)
    }
}

impl From<u128> for U256 {
    fn from(value: u128) -> Self {
        Self::from_u128(value)
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> Ordering {
        for index in (0..4).rev() {
            match self.limbs[index].cmp(&other.limbs[index]) {
                Ordering::Equal => {}
                order => return order,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
