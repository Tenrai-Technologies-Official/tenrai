//! One bit per committee index. Words are encoded in increasing index order.
use crate::params::staking::MAX_VALIDATOR_RECORDS;

pub const MAX_MEMBERS: usize = MAX_VALIDATOR_RECORDS as usize;
pub const MEMBER_WORDS: usize = MAX_MEMBERS.div_ceil(64);
const _: () = assert!(MAX_MEMBERS == 256);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MemberBits([u64; MEMBER_WORDS]);

impl MemberBits {
    pub const EMPTY: Self = Self([0; MEMBER_WORDS]);

    pub const fn from_words(words: [u64; MEMBER_WORDS]) -> Self {
        Self(words)
    }

    pub const fn words(&self) -> &[u64; MEMBER_WORDS] {
        &self.0
    }

    pub fn below(size: usize) -> Self {
        Self(std::array::from_fn(|i| match size.saturating_sub(i * 64) {
            0 => 0,
            1..=63 => (1u64 << (size - i * 64)) - 1,
            _ => u64::MAX,
        }))
    }

    pub const fn contains(self, index: usize) -> bool {
        index < MAX_MEMBERS && self.0[index / 64] & (1 << (index % 64)) != 0
    }

    pub fn insert(&mut self, index: usize) {
        if index < MAX_MEMBERS {
            self.0[index / 64] |= 1 << (index % 64);
        }
    }

    pub fn remove(&mut self, index: usize) {
        if index < MAX_MEMBERS {
            self.0[index / 64] &= !(1 << (index % 64));
        }
    }

    pub const fn is_empty(self) -> bool {
        self.len() == 0
    }

    pub const fn len(self) -> usize {
        let mut i = 0;
        let mut n = 0;
        while i < MEMBER_WORDS {
            n += self.0[i].count_ones() as usize;
            i += 1;
        }
        n
    }

    pub fn without(self, other: Self) -> Self {
        Self(std::array::from_fn(|i| self.0[i] & !other.0[i]))
    }

    pub fn intersection(self, other: Self) -> Self {
        Self(std::array::from_fn(|i| self.0[i] & other.0[i]))
    }

    pub fn union(self, other: Self) -> Self {
        Self(std::array::from_fn(|i| self.0[i] | other.0[i]))
    }

    pub fn iter(self) -> impl Iterator<Item = usize> {
        self.0.into_iter().enumerate().flat_map(|(i, mut word)| {
            std::iter::from_fn(move || {
                if word == 0 {
                    return None;
                }
                let index = i * 64 + word.trailing_zeros() as usize;
                word &= word - 1;
                Some(index)
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn prefixes_and_differences_cover_all_members() {
        let mut bits = MemberBits::EMPTY;
        for i in 0..MAX_MEMBERS {
            let before = bits;
            bits.insert(i);
            assert_eq!(bits, MemberBits::below(i + 1));
            assert_eq!(bits.len(), i + 1);
            assert!(bits.without(before).iter().eq([i]));
            assert!(bits.iter().eq(0..=i));
            let mut fewer = bits;
            fewer.remove(i);
            assert_eq!(fewer, before);
        }
        assert!(!bits.contains(MAX_MEMBERS));
    }
}
