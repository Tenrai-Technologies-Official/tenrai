//! Bounded native UTXO conditions, committed through a versioned Lock41 profile.
//!
//! Heights are finalized-cut heights. Authorization constrains the entire signed
//! transaction validity interval, so no wall clock or machine-local state enters
//! the result. Descriptors contain only direct ML-DSA-65 owners: native V1 never
//! nests programs or accepts a secret in place of a signature.

use crate::{AuthProfile, SPEND_LOCK_BYTES, SPEND_LOCK_COMMITMENT_BYTES, SpendLock};
use sha2::{Digest, Sha256};
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use thiserror::Error;

pub const NATIVE_LOCK_MIN_PROTOCOL_VERSION: u16 = 2;
pub const MAX_NATIVE_PREIMAGE_BYTES: usize = 64;
/// Fixed secret size shared with SHA-256 atomic-swap HTLCs on other chains.
pub const HTLC_PREIMAGE_BYTES: usize = 32;
pub const MAX_NATIVE_LOCK_DESCRIPTOR_BYTES: usize = 2 + 2 * SPEND_LOCK_BYTES + 32 + 8;
const NATIVE_LOCK_VERSION: u8 = 1;
const NATIVE_LOCK_DOMAIN: &[u8] = b"TRAI_NATIVE_LOCK_V1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum NativeBranch {
    Claim = 0,
    Refund = 1,
}

impl NativeBranch {
    pub const fn from_byte(value: u8) -> Result<Self, NativeLockError> {
        match value {
            0 => Ok(Self::Claim),
            1 => Ok(Self::Refund),
            _ => Err(NativeLockError::InvalidBranch),
        }
    }

    pub const fn as_byte(self) -> u8 {
        self as u8
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeLock {
    Timelock {
        owner: SpendLock,
        not_before_height: u64,
    },
    Hashlock {
        owner: SpendLock,
        hash: [u8; 32],
    },
    Htlc {
        claim: SpendLock,
        refund: SpendLock,
        hash: [u8; 32],
        refund_height: u64,
    },
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum NativeLockError {
    #[error("unsupported native lock descriptor version")]
    UnsupportedVersion,
    #[error("unsupported native lock opcode")]
    UnsupportedOpcode,
    #[error("invalid native lock descriptor encoding")]
    InvalidEncoding,
    #[error("native lock owners must use direct ML-DSA-65")]
    InvalidOwner,
    #[error("native lock height must be nonzero")]
    ZeroHeight,
    #[error("unsupported native lock branch")]
    InvalidBranch,
    #[error("native lock transaction validity interval is empty")]
    InvalidValidityInterval,
    #[error("native lock has not matured for the signed validity interval")]
    Timelocked,
    #[error("HTLC claim validity interval reaches the refund height")]
    ClaimExpired,
    #[error("native lock preimage must contain 1 through 64 bytes")]
    PreimageLength,
    #[error("HTLC claim preimage must contain exactly 32 bytes")]
    HtlcPreimageLength,
    #[error("native lock preimage does not match the committed SHA-256 hash")]
    PreimageMismatch,
    #[error("this native lock branch requires an empty preimage")]
    UnexpectedPreimage,
}

impl NativeLock {
    pub fn validate(&self) -> Result<(), NativeLockError> {
        match self {
            Self::Timelock {
                owner,
                not_before_height,
            } => {
                validate_owner(*owner)?;
                validate_height(*not_before_height)
            }
            Self::Hashlock { owner, .. } => validate_owner(*owner),
            Self::Htlc {
                claim,
                refund,
                refund_height,
                ..
            } => {
                validate_owner(*claim)?;
                validate_owner(*refund)?;
                validate_height(*refund_height)
            }
        }
    }

    /// Exact wire descriptor: version, opcode, owners, hash (when present),
    /// then height (when present). Every height uses unsigned big endian bytes.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(MAX_NATIVE_LOCK_DESCRIPTOR_BYTES);
        bytes.push(NATIVE_LOCK_VERSION);
        match self {
            Self::Timelock {
                owner,
                not_before_height,
            } => {
                bytes.push(1);
                bytes.extend_from_slice(owner.as_bytes());
                bytes.extend_from_slice(&not_before_height.to_be_bytes());
            }
            Self::Hashlock { owner, hash } => {
                bytes.push(2);
                bytes.extend_from_slice(owner.as_bytes());
                bytes.extend_from_slice(hash);
            }
            Self::Htlc {
                claim,
                refund,
                hash,
                refund_height,
            } => {
                bytes.push(3);
                bytes.extend_from_slice(claim.as_bytes());
                bytes.extend_from_slice(refund.as_bytes());
                bytes.extend_from_slice(hash);
                bytes.extend_from_slice(&refund_height.to_be_bytes());
            }
        }
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, NativeLockError> {
        if bytes.len() < 2 || bytes.len() > MAX_NATIVE_LOCK_DESCRIPTOR_BYTES {
            return Err(NativeLockError::InvalidEncoding);
        }
        if bytes[0] != NATIVE_LOCK_VERSION {
            return Err(NativeLockError::UnsupportedVersion);
        }
        let descriptor = match bytes[1] {
            1 if bytes.len() == 2 + SPEND_LOCK_BYTES + 8 => Self::Timelock {
                owner: decode_owner(&bytes[2..2 + SPEND_LOCK_BYTES])?,
                not_before_height: decode_height(&bytes[2 + SPEND_LOCK_BYTES..])?,
            },
            2 if bytes.len() == 2 + SPEND_LOCK_BYTES + 32 => Self::Hashlock {
                owner: decode_owner(&bytes[2..2 + SPEND_LOCK_BYTES])?,
                hash: bytes[2 + SPEND_LOCK_BYTES..]
                    .try_into()
                    .map_err(|_| NativeLockError::InvalidEncoding)?,
            },
            3 if bytes.len() == MAX_NATIVE_LOCK_DESCRIPTOR_BYTES => Self::Htlc {
                claim: decode_owner(&bytes[2..2 + SPEND_LOCK_BYTES])?,
                refund: decode_owner(&bytes[2 + SPEND_LOCK_BYTES..2 + 2 * SPEND_LOCK_BYTES])?,
                hash: bytes[2 + 2 * SPEND_LOCK_BYTES..2 + 2 * SPEND_LOCK_BYTES + 32]
                    .try_into()
                    .map_err(|_| NativeLockError::InvalidEncoding)?,
                refund_height: decode_height(&bytes[2 + 2 * SPEND_LOCK_BYTES + 32..])?,
            },
            1..=3 => return Err(NativeLockError::InvalidEncoding),
            _ => return Err(NativeLockError::UnsupportedOpcode),
        };
        descriptor.validate()?;
        Ok(descriptor)
    }

    /// Commits to the descriptor, preserving the fixed 41-byte output envelope.
    /// Callers accepting a newly constructed descriptor must also validate it.
    pub fn lock(&self) -> SpendLock {
        let mut hasher = Shake256::default();
        hasher.update(NATIVE_LOCK_DOMAIN);
        hasher.update(&self.canonical_bytes());
        let mut commitment = [0; SPEND_LOCK_COMMITMENT_BYTES];
        hasher.finalize_xof().read(&mut commitment);
        SpendLock::native_v1(commitment)
    }

    /// Returns the direct owner that must sign the original anchored spend
    /// message once all conditions hold for every height in the signed interval.
    pub fn authorization_lock(
        &self,
        branch: NativeBranch,
        preimage: &[u8],
        valid_from: u64,
        valid_until: u64,
    ) -> Result<SpendLock, NativeLockError> {
        self.validate()?;
        if valid_from > valid_until {
            return Err(NativeLockError::InvalidValidityInterval);
        }
        match self {
            Self::Timelock {
                owner,
                not_before_height,
            } => {
                require_claim(branch)?;
                require_empty(preimage)?;
                if valid_from < *not_before_height {
                    return Err(NativeLockError::Timelocked);
                }
                Ok(*owner)
            }
            Self::Hashlock { owner, hash } => {
                require_claim(branch)?;
                verify_preimage(hash, preimage)?;
                Ok(*owner)
            }
            Self::Htlc {
                claim,
                refund,
                hash,
                refund_height,
            } => match branch {
                NativeBranch::Claim => {
                    if preimage.len() != HTLC_PREIMAGE_BYTES {
                        return Err(NativeLockError::HtlcPreimageLength);
                    }
                    if valid_until >= *refund_height {
                        return Err(NativeLockError::ClaimExpired);
                    }
                    verify_preimage(hash, preimage)?;
                    Ok(*claim)
                }
                NativeBranch::Refund => {
                    require_empty(preimage)?;
                    if valid_from < *refund_height {
                        return Err(NativeLockError::Timelocked);
                    }
                    Ok(*refund)
                }
            },
        }
    }
}

/// Plain SHA-256, without chain-specific framing, for cross-chain hashlocks.
pub fn native_hash(preimage: &[u8]) -> [u8; 32] {
    Sha256::digest(preimage).into()
}

fn decode_owner(bytes: &[u8]) -> Result<SpendLock, NativeLockError> {
    SpendLock::from_bytes(
        bytes
            .try_into()
            .map_err(|_| NativeLockError::InvalidEncoding)?,
    )
    .map_err(|_| NativeLockError::InvalidOwner)
}

fn decode_height(bytes: &[u8]) -> Result<u64, NativeLockError> {
    Ok(u64::from_be_bytes(
        bytes
            .try_into()
            .map_err(|_| NativeLockError::InvalidEncoding)?,
    ))
}

fn validate_owner(owner: SpendLock) -> Result<(), NativeLockError> {
    if owner.auth_profile() != AuthProfile::MlDsa65 {
        return Err(NativeLockError::InvalidOwner);
    }
    Ok(())
}

fn validate_height(height: u64) -> Result<(), NativeLockError> {
    if height == 0 {
        return Err(NativeLockError::ZeroHeight);
    }
    Ok(())
}

fn require_claim(branch: NativeBranch) -> Result<(), NativeLockError> {
    if branch != NativeBranch::Claim {
        return Err(NativeLockError::InvalidBranch);
    }
    Ok(())
}

fn require_empty(preimage: &[u8]) -> Result<(), NativeLockError> {
    if !preimage.is_empty() {
        return Err(NativeLockError::UnexpectedPreimage);
    }
    Ok(())
}

fn verify_preimage(hash: &[u8; 32], preimage: &[u8]) -> Result<(), NativeLockError> {
    if preimage.is_empty() || preimage.len() > MAX_NATIVE_PREIMAGE_BYTES {
        return Err(NativeLockError::PreimageLength);
    }
    if native_hash(preimage) != *hash {
        return Err(NativeLockError::PreimageMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
