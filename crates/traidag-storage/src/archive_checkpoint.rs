use crate::StoreIdentity;
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    DecodedFinalizedHeadRecord, FINALIZED_HEAD_RECORD_BYTES, FinalizedHead,
    FinalizedHeadRecordError,
};
use thiserror::Error;

pub const ARCHIVE_VERIFICATION_CHECKPOINT_VERSION: u16 = 1;
pub const ARCHIVE_VERIFICATION_CHECKPOINT_BYTES: usize = 404;

/// Binds archive verification metadata to one finalized head.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArchiveVerificationCheckpoint {
    chain_id: Hash384,
    genesis_id: Hash384,
    params_hash: Hash384,
    finalized_head: [u8; FINALIZED_HEAD_RECORD_BYTES],
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum ArchiveVerificationCheckpointError {
    #[error("archive verification checkpoint has the wrong length")]
    WrongLength,
    #[error("unsupported archive verification checkpoint version {0}")]
    UnsupportedVersion(u16),
    #[error("archive verification checkpoint does not match the configured chain ID")]
    ChainIdMismatch,
    #[error("archive verification checkpoint does not match the configured genesis ID")]
    GenesisIdMismatch,
    #[error("archive verification checkpoint head does not match its store identity")]
    HeadIdentityMismatch,
    #[error("archive verification checkpoint does not match the finalized head")]
    FinalizedHeadMismatch,
    #[error("archive verification checkpoint contains an invalid finalized head: {0}")]
    Head(#[from] FinalizedHeadRecordError),
}

impl ArchiveVerificationCheckpoint {
    pub fn new(
        identity: StoreIdentity,
        finalized: DecodedFinalizedHeadRecord,
    ) -> Result<Self, ArchiveVerificationCheckpointError> {
        if finalized.chain_id() != identity.chain_id() {
            return Err(ArchiveVerificationCheckpointError::ChainIdMismatch);
        }
        let checkpoint = Self {
            chain_id: identity.chain_id(),
            genesis_id: identity.genesis_hash(),
            params_hash: finalized.params_hash(),
            finalized_head: finalized.encode(),
        };
        checkpoint.require_identity(identity)?;
        Ok(checkpoint)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ArchiveVerificationCheckpointError> {
        let bytes: &[u8; ARCHIVE_VERIFICATION_CHECKPOINT_BYTES] = bytes
            .try_into()
            .map_err(|_| ArchiveVerificationCheckpointError::WrongLength)?;
        let version = u16::from_be_bytes(bytes[0..2].try_into().expect("fixed checkpoint field"));
        if version != ARCHIVE_VERIFICATION_CHECKPOINT_VERSION {
            return Err(ArchiveVerificationCheckpointError::UnsupportedVersion(
                version,
            ));
        }
        let checkpoint = Self {
            chain_id: Hash384(bytes[2..50].try_into().expect("fixed checkpoint field")),
            genesis_id: Hash384(bytes[50..98].try_into().expect("fixed checkpoint field")),
            params_hash: Hash384(bytes[98..146].try_into().expect("fixed checkpoint field")),
            finalized_head: bytes[146..].try_into().expect("fixed checkpoint field"),
        };
        checkpoint.validate()?;
        Ok(checkpoint)
    }

    pub fn encode(self) -> [u8; ARCHIVE_VERIFICATION_CHECKPOINT_BYTES] {
        let mut bytes = [0_u8; ARCHIVE_VERIFICATION_CHECKPOINT_BYTES];
        bytes[0..2].copy_from_slice(&ARCHIVE_VERIFICATION_CHECKPOINT_VERSION.to_be_bytes());
        bytes[2..50].copy_from_slice(self.chain_id.as_bytes());
        bytes[50..98].copy_from_slice(self.genesis_id.as_bytes());
        bytes[98..146].copy_from_slice(self.params_hash.as_bytes());
        bytes[146..].copy_from_slice(&self.finalized_head);
        bytes
    }

    pub fn require_identity(
        self,
        identity: StoreIdentity,
    ) -> Result<(), ArchiveVerificationCheckpointError> {
        if self.chain_id != identity.chain_id() {
            return Err(ArchiveVerificationCheckpointError::ChainIdMismatch);
        }
        if self.genesis_id != identity.genesis_hash() {
            return Err(ArchiveVerificationCheckpointError::GenesisIdMismatch);
        }
        self.validate()
    }

    pub fn require_finalized_head(
        self,
        finalized: DecodedFinalizedHeadRecord,
    ) -> Result<(), ArchiveVerificationCheckpointError> {
        (self.finalized_head == finalized.encode())
            .then_some(())
            .ok_or(ArchiveVerificationCheckpointError::FinalizedHeadMismatch)
    }

    fn validate(self) -> Result<(), ArchiveVerificationCheckpointError> {
        let finalized = FinalizedHead::decode_record(&self.finalized_head)?;
        if finalized.chain_id() != self.chain_id || finalized.params_hash() != self.params_hash {
            return Err(ArchiveVerificationCheckpointError::HeadIdentityMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/archive_checkpoint.rs"]
mod tests;
