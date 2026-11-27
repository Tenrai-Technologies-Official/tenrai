use crate::{
    FINALIZED_HEAD_RECORD_BYTES, FinalizedHead, FinalizedHeadRecordError, StateSnapshotManifest,
};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

pub const SNAPSHOT_ANCHOR_HEADER_DOMAIN: &[u8] = b"TRAI_SNAPSHOT_ANCHOR_HEADER_V1";
pub const SNAPSHOT_ANCHOR_HEADER_VERSION: u16 = 1;
pub const SNAPSHOT_ANCHOR_HEADER_BYTES: usize = 2 + FINALIZED_HEAD_RECORD_BYTES + 48;

/// Binds a snapshot manifest to a claimed finalized head.
/// It does not prove finality.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SnapshotAnchorHeader {
    head: FinalizedHead,
    manifest_commitment: Hash384,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum SnapshotAnchorHeaderError {
    #[error("snapshot anchor header has the wrong length")]
    WrongLength,
    #[error("unsupported snapshot anchor header version {0}")]
    UnsupportedVersion(u16),
    #[error("snapshot anchor header has a noncanonical pacing slot")]
    PacingSlot,
    #[error("snapshot anchor header does not bind this manifest")]
    ManifestCommitment,
    #[error("snapshot anchor header chain ID does not match its manifest")]
    ChainId,
    #[error("snapshot anchor header protocol version does not match its manifest")]
    ProtocolVersion,
    #[error("snapshot anchor header parameter hash does not match its manifest")]
    Parameters,
    #[error("snapshot anchor header height does not match its manifest")]
    Height,
    #[error("snapshot anchor header cut ID does not match its manifest")]
    CutId,
    #[error("snapshot anchor header state root does not match its manifest")]
    StateRoot,
    #[error(transparent)]
    Head(#[from] FinalizedHeadRecordError),
}

impl SnapshotAnchorHeader {
    pub fn new(
        manifest: &StateSnapshotManifest,
        head: FinalizedHead,
    ) -> Result<Self, SnapshotAnchorHeaderError> {
        let header = Self {
            head,
            manifest_commitment: manifest.commitment(),
        };
        header.validate(manifest)?;
        Ok(header)
    }

    pub fn decode(
        bytes: &[u8],
        manifest: &StateSnapshotManifest,
    ) -> Result<Self, SnapshotAnchorHeaderError> {
        if bytes.len() != SNAPSHOT_ANCHOR_HEADER_BYTES {
            return Err(SnapshotAnchorHeaderError::WrongLength);
        }

        let version = u16::from_be_bytes(bytes[0..2].try_into().expect("fixed header version"));
        if version != SNAPSHOT_ANCHOR_HEADER_VERSION {
            return Err(SnapshotAnchorHeaderError::UnsupportedVersion(version));
        }

        let head =
            FinalizedHead::decode_record(&bytes[2..2 + FINALIZED_HEAD_RECORD_BYTES])?.into_head();
        let manifest_commitment = Hash384(
            bytes[2 + FINALIZED_HEAD_RECORD_BYTES..]
                .try_into()
                .expect("fixed snapshot manifest commitment"),
        );
        let header = Self {
            head,
            manifest_commitment,
        };
        header.validate(manifest)?;
        Ok(header)
    }

    pub fn encode(self) -> [u8; SNAPSHOT_ANCHOR_HEADER_BYTES] {
        let mut bytes = [0_u8; SNAPSHOT_ANCHOR_HEADER_BYTES];
        bytes[0..2].copy_from_slice(&SNAPSHOT_ANCHOR_HEADER_VERSION.to_be_bytes());
        bytes[2..2 + FINALIZED_HEAD_RECORD_BYTES].copy_from_slice(&self.head.encode());
        bytes[2 + FINALIZED_HEAD_RECORD_BYTES..]
            .copy_from_slice(self.manifest_commitment.as_bytes());
        bytes
    }

    pub fn commitment(self) -> Hash384 {
        let encoded = self.encode();
        sha384_domain_hash(SNAPSHOT_ANCHOR_HEADER_DOMAIN, &[&encoded])
    }

    pub const fn head(self) -> FinalizedHead {
        self.head
    }

    pub const fn manifest_commitment(self) -> Hash384 {
        self.manifest_commitment
    }

    pub fn require_manifest(
        self,
        manifest: &StateSnapshotManifest,
    ) -> Result<(), SnapshotAnchorHeaderError> {
        self.validate(manifest)
    }

    fn validate(&self, manifest: &StateSnapshotManifest) -> Result<(), SnapshotAnchorHeaderError> {
        if self.manifest_commitment != manifest.commitment() {
            return Err(SnapshotAnchorHeaderError::ManifestCommitment);
        }
        if self.head.pacing_slot() != self.head.height() {
            return Err(SnapshotAnchorHeaderError::PacingSlot);
        }
        if self.head.chain_id() != manifest.chain_id() {
            return Err(SnapshotAnchorHeaderError::ChainId);
        }
        if self.head.protocol_version() != manifest.protocol_version() {
            return Err(SnapshotAnchorHeaderError::ProtocolVersion);
        }
        if self.head.params_hash() != manifest.params_hash() {
            return Err(SnapshotAnchorHeaderError::Parameters);
        }
        if self.head.height() != manifest.anchor_height() {
            return Err(SnapshotAnchorHeaderError::Height);
        }
        if self.head.cut_id() != manifest.anchor_cut_id() {
            return Err(SnapshotAnchorHeaderError::CutId);
        }
        if self.head.state_root() != manifest.state_root() {
            return Err(SnapshotAnchorHeaderError::StateRoot);
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/snapshot_anchor.rs"]
mod tests;
