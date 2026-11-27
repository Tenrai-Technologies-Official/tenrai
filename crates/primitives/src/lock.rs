use crate::{
    codec::{CanonicalDecode, CanonicalEncode, DecodeError, Reader, Writer},
    multisig::ThresholdDescriptor,
};
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use thiserror::Error;

pub const MLDSA65_PUBLIC_KEY_BYTES: usize = 1_952;
pub const SPEND_LOCK_COMMITMENT_BYTES: usize = 40;
pub const SPEND_LOCK_BYTES: usize = 1 + SPEND_LOCK_COMMITMENT_BYTES;

const MLDSA65_LOCK_PROFILE: u8 = 1;
const THRESHOLD_MLDSA65_LOCK_PROFILE: u8 = 2;
const NATIVE_V1_LOCK_PROFILE: u8 = 3;
const MLDSA65_LOCK_DOMAIN: &[u8] = b"TRAI_LOCK_V1";

/// Authorisation profile carried by Lock41.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum AuthProfile {
    MlDsa65 = MLDSA65_LOCK_PROFILE,
    ThresholdMlDsa65 = THRESHOLD_MLDSA65_LOCK_PROFILE,
    NativeV1 = NATIVE_V1_LOCK_PROFILE,
}

impl AuthProfile {
    const fn from_byte(value: u8) -> Option<Self> {
        match value {
            MLDSA65_LOCK_PROFILE => Some(Self::MlDsa65),
            THRESHOLD_MLDSA65_LOCK_PROFILE => Some(Self::ThresholdMlDsa65),
            NATIVE_V1_LOCK_PROFILE => Some(Self::NativeV1),
            _ => None,
        }
    }
}

/// Canonical output and reward lock: profile plus a 40-byte commitment.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SpendLock([u8; SPEND_LOCK_BYTES]);

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SpendLockError {
    #[error("unsupported spend lock authentication profile")]
    UnsupportedAuthProfile,
}

impl SpendLock {
    /// The ML-DSA-65 lock with an all-zero commitment. No key opens it, so what is paid to it is burned.
    pub const BURN: Self = {
        let mut bytes = [0; SPEND_LOCK_BYTES];
        bytes[0] = MLDSA65_LOCK_PROFILE;
        Self(bytes)
    };

    pub fn for_mldsa65(public_key: &[u8; MLDSA65_PUBLIC_KEY_BYTES]) -> Self {
        Self::key_mldsa65(mldsa65_commitment(public_key))
            .expect("the fixed ML-DSA-65 lock profile is supported")
    }

    pub fn key_mldsa65(
        commitment: [u8; SPEND_LOCK_COMMITMENT_BYTES],
    ) -> Result<Self, SpendLockError> {
        Self::from_profile(AuthProfile::MlDsa65, commitment)
    }

    pub fn for_threshold_mldsa65(descriptor: &ThresholdDescriptor) -> Self {
        Self::from_profile(AuthProfile::ThresholdMlDsa65, descriptor.commitment())
            .expect("the fixed threshold ML-DSA-65 lock profile is supported")
    }

    /// Creates the versioned native-lock envelope from its descriptor commitment.
    pub fn native_v1(commitment: [u8; SPEND_LOCK_COMMITMENT_BYTES]) -> Self {
        Self::from_profile(AuthProfile::NativeV1, commitment)
            .expect("the fixed native V1 lock profile is supported")
    }

    pub fn from_bytes(bytes: [u8; SPEND_LOCK_BYTES]) -> Result<Self, SpendLockError> {
        let lock = Self(bytes);
        lock.validate()?;
        Ok(lock)
    }

    pub const fn as_bytes(&self) -> &[u8; SPEND_LOCK_BYTES] {
        &self.0
    }

    pub const fn profile(&self) -> u8 {
        self.0[0]
    }

    pub const fn auth_profile(&self) -> AuthProfile {
        match self.0[0] {
            MLDSA65_LOCK_PROFILE => AuthProfile::MlDsa65,
            THRESHOLD_MLDSA65_LOCK_PROFILE => AuthProfile::ThresholdMlDsa65,
            NATIVE_V1_LOCK_PROFILE => AuthProfile::NativeV1,
            _ => unreachable!(),
        }
    }

    pub fn commitment(&self) -> [u8; SPEND_LOCK_COMMITMENT_BYTES] {
        let mut commitment = [0; SPEND_LOCK_COMMITMENT_BYTES];
        commitment.copy_from_slice(&self.0[1..]);
        commitment
    }

    pub fn validate(&self) -> Result<(), SpendLockError> {
        if AuthProfile::from_byte(self.profile()).is_none() {
            return Err(SpendLockError::UnsupportedAuthProfile);
        }
        Ok(())
    }

    fn from_profile(
        profile: AuthProfile,
        commitment: [u8; SPEND_LOCK_COMMITMENT_BYTES],
    ) -> Result<Self, SpendLockError> {
        let mut bytes = [0; SPEND_LOCK_BYTES];
        bytes[0] = profile as u8;
        bytes[1..].copy_from_slice(&commitment);
        Self::from_bytes(bytes)
    }
}

/// Computes the fixed Lock41 commitment for an ML-DSA-65 public key.
pub fn mldsa65_commitment(
    public_key: &[u8; MLDSA65_PUBLIC_KEY_BYTES],
) -> [u8; SPEND_LOCK_COMMITMENT_BYTES] {
    let mut hasher = Shake256::default();
    hasher.update(MLDSA65_LOCK_DOMAIN);
    hasher.update(&[MLDSA65_LOCK_PROFILE]);
    hasher.update(public_key);
    let mut commitment = [0; SPEND_LOCK_COMMITMENT_BYTES];
    hasher.finalize_xof().read(&mut commitment);
    commitment
}

impl CanonicalEncode for SpendLock {
    fn encode(&self, writer: &mut Writer) {
        writer.bytes(&self.0);
    }
}

impl CanonicalDecode for SpendLock {
    fn decode(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Self::from_bytes(reader.fixed()?)
            .map_err(|_| DecodeError::InvalidField("spend lock auth profile"))
    }
}

#[cfg(test)]
mod tests;
