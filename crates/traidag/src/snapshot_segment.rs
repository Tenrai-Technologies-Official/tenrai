use crate::snapshot::{MAX_SNAPSHOT_SEGMENT_BYTES, SegmentDescriptor, SnapshotNamespace};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

pub const STATE_SNAPSHOT_SEGMENT_DOMAIN: &[u8] = b"TRAI_STATE_SNAPSHOT_SEGMENT_V1";

/// Bytes for one manifest-described snapshot segment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SnapshotSegment {
    namespace: SnapshotNamespace,
    index: u32,
    bytes: Vec<u8>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum SnapshotSegmentError {
    #[error("snapshot segment exceeds the protocol byte limit")]
    TooLarge,
    #[error("snapshot segment namespace does not match its descriptor")]
    NamespaceMismatch,
    #[error("snapshot segment index does not match its descriptor")]
    IndexMismatch,
    #[error("snapshot segment length does not match its descriptor")]
    LengthMismatch,
    #[error("snapshot segment bytes do not match their descriptor commitment")]
    CommitmentMismatch,
}

impl SnapshotSegment {
    pub fn new(
        namespace: SnapshotNamespace,
        index: u32,
        bytes: Vec<u8>,
    ) -> Result<Self, SnapshotSegmentError> {
        if bytes.len() > MAX_SNAPSHOT_SEGMENT_BYTES as usize {
            return Err(SnapshotSegmentError::TooLarge);
        }
        Ok(Self {
            namespace,
            index,
            bytes,
        })
    }

    pub const fn namespace(&self) -> SnapshotNamespace {
        self.namespace
    }

    pub const fn index(&self) -> u32 {
        self.index
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// Binds the payload to its exact position in a snapshot namespace.
    pub fn commitment(&self) -> Hash384 {
        snapshot_segment_commitment(self.namespace, self.index, &self.bytes)
            .expect("validated snapshot segment commitment")
    }

    pub fn require_descriptor(
        &self,
        descriptor: SegmentDescriptor,
    ) -> Result<(), SnapshotSegmentError> {
        if self.namespace != descriptor.namespace() {
            return Err(SnapshotSegmentError::NamespaceMismatch);
        }
        if self.index != descriptor.index() {
            return Err(SnapshotSegmentError::IndexMismatch);
        }
        if u32::try_from(self.bytes.len()).ok() != Some(descriptor.encoded_bytes()) {
            return Err(SnapshotSegmentError::LengthMismatch);
        }
        if self.commitment() != descriptor.segment_root() {
            return Err(SnapshotSegmentError::CommitmentMismatch);
        }
        Ok(())
    }
}

/// Canonical commitment for serialized snapshot-segment bytes.
pub fn snapshot_segment_commitment(
    namespace: SnapshotNamespace,
    index: u32,
    bytes: &[u8],
) -> Result<Hash384, SnapshotSegmentError> {
    let length = u32::try_from(bytes.len()).map_err(|_| SnapshotSegmentError::TooLarge)?;
    if length > MAX_SNAPSHOT_SEGMENT_BYTES {
        return Err(SnapshotSegmentError::TooLarge);
    }
    Ok(sha384_domain_hash(
        STATE_SNAPSHOT_SEGMENT_DOMAIN,
        &[
            &[namespace.as_byte()],
            &index.to_be_bytes(),
            &length.to_be_bytes(),
            bytes,
        ],
    ))
}

#[cfg(test)]
#[path = "tests/snapshot_segment.rs"]
mod tests;
