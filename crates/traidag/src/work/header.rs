use super::{RewardLock, RewardLockError};
use ::tenq::tenq as engine;
use tenrai_primitives::{AuthProfile, Hash384, SPEND_LOCK_BYTES, sha384_domain_hash};
use thiserror::Error;

pub const WORK_HEADER_VERSION: u16 = 1;
pub const TENQ_ALGORITHM_ID: u8 = engine::ALGORITHM_ID;
pub const TENQ_SPEC_REVISION: u32 = engine::SPEC_REVISION;
pub const WORK_HEADER_BYTES: usize = 312;
pub const POW_PREIMAGE_BYTES: usize = engine::POW_PREIMAGE_BYTES;
pub const TENQ_POW_DOMAIN: &[u8; 11] = b"TRAI_POW_V1";
pub const BLOCK_ID_DOMAIN: &[u8] = b"TRAI_BLOCK_V1";

const CHAIN_ID_OFFSET: usize = 0;
const CHAIN_ID_BYTES: usize = 48;
const VERSION_OFFSET: usize = CHAIN_ID_OFFSET + CHAIN_ID_BYTES;
const VERSION_BYTES: usize = 2;
const ALGORITHM_OFFSET: usize = VERSION_OFFSET + VERSION_BYTES;
const ALGORITHM_BYTES: usize = 1;
const WORK_REF_OFFSET: usize = ALGORITHM_OFFSET + ALGORITHM_BYTES;
const WORK_REF_BYTES: usize = 48;
const PARENTS_ROOT_OFFSET: usize = WORK_REF_OFFSET + WORK_REF_BYTES;
const PARENTS_ROOT_BYTES: usize = 48;
const PAYLOAD_ROOT_OFFSET: usize = PARENTS_ROOT_OFFSET + PARENTS_ROOT_BYTES;
const PAYLOAD_ROOT_BYTES: usize = 48;
const PAYLOAD_LENGTH_OFFSET: usize = PAYLOAD_ROOT_OFFSET + PAYLOAD_ROOT_BYTES;
const PAYLOAD_LENGTH_BYTES: usize = 4;
const PAYLOAD_MASS_OFFSET: usize = PAYLOAD_LENGTH_OFFSET + PAYLOAD_LENGTH_BYTES;
const PAYLOAD_MASS_BYTES: usize = 8;
const REWARD_LOCK_OFFSET: usize = PAYLOAD_MASS_OFFSET + PAYLOAD_MASS_BYTES;
const REWARD_LOCK_BYTES: usize = SPEND_LOCK_BYTES;
const NONCE_OFFSET: usize = REWARD_LOCK_OFFSET + REWARD_LOCK_BYTES;
const NONCE_BYTES: usize = 32;
const EXTRANONCE_OFFSET: usize = NONCE_OFFSET + NONCE_BYTES;
const EXTRANONCE_BYTES: usize = 32;

const _: () = assert!(CHAIN_ID_OFFSET == 0 && CHAIN_ID_BYTES == 48);
const _: () = assert!(VERSION_OFFSET == 48 && VERSION_BYTES == 2);
const _: () = assert!(ALGORITHM_OFFSET == 50 && ALGORITHM_BYTES == 1);
const _: () = assert!(WORK_REF_OFFSET == 51 && WORK_REF_BYTES == 48);
const _: () = assert!(PARENTS_ROOT_OFFSET == 99 && PARENTS_ROOT_BYTES == 48);
const _: () = assert!(PAYLOAD_ROOT_OFFSET == 147 && PAYLOAD_ROOT_BYTES == 48);
const _: () = assert!(PAYLOAD_LENGTH_OFFSET == 195 && PAYLOAD_LENGTH_BYTES == 4);
const _: () = assert!(PAYLOAD_MASS_OFFSET == 199 && PAYLOAD_MASS_BYTES == 8);
const _: () = assert!(REWARD_LOCK_OFFSET == 207 && REWARD_LOCK_BYTES == 41);
const _: () = assert!(NONCE_OFFSET == 248 && NONCE_BYTES == 32);
const _: () = assert!(EXTRANONCE_OFFSET == 280 && EXTRANONCE_BYTES == 32);
const _: () = assert!(EXTRANONCE_OFFSET + EXTRANONCE_BYTES == WORK_HEADER_BYTES);
const _: () = assert!(TENQ_POW_DOMAIN.len() + WORK_HEADER_BYTES == POW_PREIMAGE_BYTES);
const _: () = assert!(TENQ_POW_DOMAIN.len() + CHAIN_ID_OFFSET == engine::OFF_CHAIN);
const _: () = assert!(TENQ_POW_DOMAIN.len() + ALGORITHM_OFFSET == engine::OFF_ALGO);
const _: () = assert!(TENQ_POW_DOMAIN.len() + WORK_REF_OFFSET == engine::OFF_WORKREF);
const _: () = assert!(TENQ_POW_DOMAIN.len() + NONCE_OFFSET == engine::OFF_NONCE);
const _: () = assert!(TENQ_POW_DOMAIN.len() + EXTRANONCE_OFFSET == engine::OFF_EXTRANONCE);

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum PowAlgorithm {
    TenQ = TENQ_ALGORITHM_ID,
}

impl PowAlgorithm {
    fn from_byte(value: u8) -> Result<Self, WorkHeaderError> {
        match value {
            TENQ_ALGORITHM_ID => Ok(Self::TenQ),
            _ => Err(WorkHeaderError::UnsupportedAlgorithm),
        }
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct WorkHeader {
    chain_id: Hash384,
    version: u16,
    algorithm: PowAlgorithm,
    work_ref: Hash384,
    parents_root: Hash384,
    payload_root: Hash384,
    payload_length: u32,
    payload_mass: u64,
    reward_lock: RewardLock,
    nonce: [u8; 32],
    extranonce: [u8; 32],
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WorkHeaderError {
    #[error("work header has the wrong length")]
    WrongLength,
    #[error("unsupported work header version")]
    UnsupportedVersion,
    #[error("unsupported proof-of-work algorithm")]
    UnsupportedAlgorithm,
    #[error("native lock profile is unavailable for work rewards")]
    NativeRewardLock,
    #[error(transparent)]
    InvalidRewardLock(#[from] RewardLockError),
}

impl WorkHeader {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        chain_id: Hash384,
        work_ref: Hash384,
        parents_root: Hash384,
        payload_root: Hash384,
        payload_length: u32,
        payload_mass: u64,
        reward_lock: RewardLock,
        nonce: [u8; 32],
        extranonce: [u8; 32],
    ) -> Result<Self, WorkHeaderError> {
        reward_lock.validate()?;
        if reward_lock.auth_profile() == AuthProfile::NativeV1 {
            return Err(WorkHeaderError::NativeRewardLock);
        }
        Ok(Self {
            chain_id,
            version: WORK_HEADER_VERSION,
            algorithm: PowAlgorithm::TenQ,
            work_ref,
            parents_root,
            payload_root,
            payload_length,
            payload_mass,
            reward_lock,
            nonce,
            extranonce,
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WorkHeaderError> {
        let bytes: &[u8; WORK_HEADER_BYTES] =
            bytes.try_into().map_err(|_| WorkHeaderError::WrongLength)?;

        let version =
            u16::from_be_bytes(bytes[VERSION_OFFSET..ALGORITHM_OFFSET].try_into().unwrap());
        if version != WORK_HEADER_VERSION {
            return Err(WorkHeaderError::UnsupportedVersion);
        }

        let algorithm = PowAlgorithm::from_byte(bytes[ALGORITHM_OFFSET])?;
        let reward_lock =
            RewardLock::from_bytes(bytes[REWARD_LOCK_OFFSET..NONCE_OFFSET].try_into().unwrap())?;
        if reward_lock.auth_profile() == AuthProfile::NativeV1 {
            return Err(WorkHeaderError::NativeRewardLock);
        }

        Ok(Self {
            chain_id: Hash384(bytes[CHAIN_ID_OFFSET..VERSION_OFFSET].try_into().unwrap()),
            version,
            algorithm,
            work_ref: Hash384(
                bytes[WORK_REF_OFFSET..PARENTS_ROOT_OFFSET]
                    .try_into()
                    .unwrap(),
            ),
            parents_root: Hash384(
                bytes[PARENTS_ROOT_OFFSET..PAYLOAD_ROOT_OFFSET]
                    .try_into()
                    .unwrap(),
            ),
            payload_root: Hash384(
                bytes[PAYLOAD_ROOT_OFFSET..PAYLOAD_LENGTH_OFFSET]
                    .try_into()
                    .unwrap(),
            ),
            payload_length: u32::from_be_bytes(
                bytes[PAYLOAD_LENGTH_OFFSET..PAYLOAD_MASS_OFFSET]
                    .try_into()
                    .unwrap(),
            ),
            payload_mass: u64::from_be_bytes(
                bytes[PAYLOAD_MASS_OFFSET..REWARD_LOCK_OFFSET]
                    .try_into()
                    .unwrap(),
            ),
            reward_lock,
            nonce: bytes[NONCE_OFFSET..EXTRANONCE_OFFSET].try_into().unwrap(),
            extranonce: bytes[EXTRANONCE_OFFSET..].try_into().unwrap(),
        })
    }

    pub fn encode(&self) -> [u8; WORK_HEADER_BYTES] {
        let mut bytes = [0; WORK_HEADER_BYTES];
        bytes[CHAIN_ID_OFFSET..VERSION_OFFSET].copy_from_slice(self.chain_id.as_bytes());
        bytes[VERSION_OFFSET..ALGORITHM_OFFSET].copy_from_slice(&self.version.to_be_bytes());
        bytes[ALGORITHM_OFFSET] = self.algorithm as u8;
        bytes[WORK_REF_OFFSET..PARENTS_ROOT_OFFSET].copy_from_slice(self.work_ref.as_bytes());
        bytes[PARENTS_ROOT_OFFSET..PAYLOAD_ROOT_OFFSET]
            .copy_from_slice(self.parents_root.as_bytes());
        bytes[PAYLOAD_ROOT_OFFSET..PAYLOAD_LENGTH_OFFSET]
            .copy_from_slice(self.payload_root.as_bytes());
        bytes[PAYLOAD_LENGTH_OFFSET..PAYLOAD_MASS_OFFSET]
            .copy_from_slice(&self.payload_length.to_be_bytes());
        bytes[PAYLOAD_MASS_OFFSET..REWARD_LOCK_OFFSET]
            .copy_from_slice(&self.payload_mass.to_be_bytes());
        bytes[REWARD_LOCK_OFFSET..NONCE_OFFSET].copy_from_slice(self.reward_lock.as_bytes());
        bytes[NONCE_OFFSET..EXTRANONCE_OFFSET].copy_from_slice(&self.nonce);
        bytes[EXTRANONCE_OFFSET..].copy_from_slice(&self.extranonce);
        bytes
    }

    pub fn pow_preimage(&self) -> [u8; POW_PREIMAGE_BYTES] {
        let mut bytes = [0; POW_PREIMAGE_BYTES];
        bytes[..TENQ_POW_DOMAIN.len()].copy_from_slice(TENQ_POW_DOMAIN);
        bytes[TENQ_POW_DOMAIN.len()..].copy_from_slice(&self.encode());
        bytes
    }

    pub fn block_id(&self) -> Hash384 {
        let encoded = self.encode();
        sha384_domain_hash(BLOCK_ID_DOMAIN, &[&encoded])
    }

    pub const fn chain_id(&self) -> Hash384 {
        self.chain_id
    }

    /// The layout of this header. Which rules a block follows comes from its anchor, so miners
    /// need nothing new when parameters change.
    pub const fn version(&self) -> u16 {
        self.version
    }

    pub const fn algorithm(&self) -> PowAlgorithm {
        self.algorithm
    }

    pub const fn work_ref(&self) -> Hash384 {
        self.work_ref
    }

    pub const fn parents_root(&self) -> Hash384 {
        self.parents_root
    }

    pub const fn payload_root(&self) -> Hash384 {
        self.payload_root
    }

    pub const fn payload_length(&self) -> u32 {
        self.payload_length
    }

    pub const fn payload_mass(&self) -> u64 {
        self.payload_mass
    }

    pub const fn reward_lock(&self) -> RewardLock {
        self.reward_lock
    }

    pub const fn nonce(&self) -> [u8; 32] {
        self.nonce
    }

    pub const fn extranonce(&self) -> [u8; 32] {
        self.extranonce
    }
}

#[cfg(test)]
#[path = "tests/header.rs"]
mod tests;
