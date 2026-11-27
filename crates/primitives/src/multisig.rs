use crate::{MLDSA65_PUBLIC_KEY_BYTES, SPEND_LOCK_COMMITMENT_BYTES};
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use thiserror::Error;

const MULTISIG_LOCK_PROFILE: u8 = 2;
const MULTISIG_LOCK_DOMAIN: &[u8] = b"TRAI_LOCK_MULTISIG_V1";

/// Supported transparent threshold policies.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ThresholdPolicy {
    TwoOfThree,
    ThreeOfFive,
}

impl ThresholdPolicy {
    pub const fn threshold(self) -> u8 {
        match self {
            Self::TwoOfThree => 2,
            Self::ThreeOfFive => 3,
        }
    }

    pub const fn member_count(self) -> usize {
        match self {
            Self::TwoOfThree => 3,
            Self::ThreeOfFive => 5,
        }
    }

    pub const fn from_parts(threshold: u8, member_count: usize) -> Option<Self> {
        match (threshold, member_count) {
            (2, 3) => Some(Self::TwoOfThree),
            (3, 5) => Some(Self::ThreeOfFive),
            _ => None,
        }
    }
}

/// A canonical, direct-key descriptor for a threshold spend lock.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ThresholdDescriptor {
    policy: ThresholdPolicy,
    members: Vec<[u8; MLDSA65_PUBLIC_KEY_BYTES]>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum ThresholdDescriptorError {
    #[error("unsupported threshold policy")]
    UnsupportedPolicy,
    #[error("threshold member keys are not in canonical order")]
    NonCanonicalMembers,
    #[error("threshold member keys must be unique")]
    DuplicateMember,
}

impl ThresholdDescriptor {
    /// Sorts direct member keys before constructing the descriptor.
    pub fn new(
        threshold: u8,
        mut members: Vec<[u8; MLDSA65_PUBLIC_KEY_BYTES]>,
    ) -> Result<Self, ThresholdDescriptorError> {
        let policy = ThresholdPolicy::from_parts(threshold, members.len())
            .ok_or(ThresholdDescriptorError::UnsupportedPolicy)?;
        members.sort_unstable();
        Self::from_canonical_members(policy, members)
    }

    /// Accepts only the byte order used by threshold witnesses.
    pub fn from_canonical_members(
        policy: ThresholdPolicy,
        members: Vec<[u8; MLDSA65_PUBLIC_KEY_BYTES]>,
    ) -> Result<Self, ThresholdDescriptorError> {
        if members.len() != policy.member_count() {
            return Err(ThresholdDescriptorError::UnsupportedPolicy);
        }
        for pair in members.windows(2) {
            if pair[0] == pair[1] {
                return Err(ThresholdDescriptorError::DuplicateMember);
            }
            if pair[0] > pair[1] {
                return Err(ThresholdDescriptorError::NonCanonicalMembers);
            }
        }
        Ok(Self { policy, members })
    }

    pub const fn policy(&self) -> ThresholdPolicy {
        self.policy
    }

    pub fn members(&self) -> &[[u8; MLDSA65_PUBLIC_KEY_BYTES]] {
        &self.members
    }

    /// Returns the Lock41 commitment for this threshold descriptor.
    pub fn commitment(&self) -> [u8; SPEND_LOCK_COMMITMENT_BYTES] {
        let mut hasher = Shake256::default();
        hasher.update(MULTISIG_LOCK_DOMAIN);
        hasher.update(&[MULTISIG_LOCK_PROFILE, self.policy.threshold()]);
        hasher.update(&[u8::try_from(self.members.len()).expect("threshold member count fits")]);
        for member in &self.members {
            hasher.update(member);
        }
        let mut commitment = [0; SPEND_LOCK_COMMITMENT_BYTES];
        hasher.finalize_xof().read(&mut commitment);
        commitment
    }
}

#[cfg(test)]
mod tests;
