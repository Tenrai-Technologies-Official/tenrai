use super::{SnapshotArtifactStoreError, TraiDagStore};
use crate::RetentionCheckpoint;
use tenrai_traidag::{
    GenesisDescriptor, MAX_SNAPSHOT_SEGMENT_BYTES, MAX_SNAPSHOT_SEGMENTS, SnapshotSegment,
    StateSnapshotManifest,
};
use thiserror::Error;

/// Largest artifact the manifest format can describe.
pub const MAX_SNAPSHOT_RESTORE_BYTES: u64 =
    MAX_SNAPSHOT_SEGMENTS as u64 * MAX_SNAPSHOT_SEGMENT_BYTES as u64;

/// Local resource limits for one isolated snapshot staging operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SnapshotRestoreLimits {
    maximum_segments: usize,
    maximum_encoded_bytes: u64,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum SnapshotRestoreLimitsError {
    #[error("snapshot restore must allow at least one segment")]
    ZeroSegments,
    #[error("snapshot restore segment limit exceeds the manifest format")]
    TooManySegments,
    #[error("snapshot restore must allow at least one encoded byte")]
    ZeroBytes,
    #[error("snapshot restore byte limit exceeds the manifest format")]
    TooManyBytes,
}

/// A structurally sealed artifact staged for isolated recovery.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedSnapshotArtifact {
    checkpoint: RetentionCheckpoint,
    manifest: StateSnapshotManifest,
    segments: Vec<SnapshotSegment>,
    encoded_bytes: u64,
}

/// An isolated, single-use destination for verified snapshot bytes.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SnapshotRestoreStaging {
    artifact: Option<VerifiedSnapshotArtifact>,
}

#[derive(Debug, Error)]
pub enum SnapshotRestoreError {
    #[error("snapshot restore storage lock was poisoned")]
    LockPoisoned,
    #[error("snapshot restore staging is not empty")]
    StagingNotEmpty,
    #[error("snapshot manifest has {actual} segments but this restore allows at most {maximum}")]
    SegmentLimit { actual: usize, maximum: usize },
    #[error(
        "snapshot manifest has {actual} encoded bytes but this restore allows at most {maximum}"
    )]
    ByteLimit { actual: u64, maximum: u64 },
    #[error("snapshot manifest segment lengths overflow")]
    ByteLengthOverflow,
    #[error(transparent)]
    Artifact(#[from] SnapshotArtifactStoreError),
}

impl SnapshotRestoreLimits {
    pub fn new(
        maximum_segments: usize,
        maximum_encoded_bytes: u64,
    ) -> Result<Self, SnapshotRestoreLimitsError> {
        if maximum_segments == 0 {
            return Err(SnapshotRestoreLimitsError::ZeroSegments);
        }
        if maximum_segments > MAX_SNAPSHOT_SEGMENTS {
            return Err(SnapshotRestoreLimitsError::TooManySegments);
        }
        if maximum_encoded_bytes == 0 {
            return Err(SnapshotRestoreLimitsError::ZeroBytes);
        }
        if maximum_encoded_bytes > MAX_SNAPSHOT_RESTORE_BYTES {
            return Err(SnapshotRestoreLimitsError::TooManyBytes);
        }
        Ok(Self {
            maximum_segments,
            maximum_encoded_bytes,
        })
    }

    pub const fn maximum_segments(self) -> usize {
        self.maximum_segments
    }

    pub const fn maximum_encoded_bytes(self) -> u64 {
        self.maximum_encoded_bytes
    }
}

impl VerifiedSnapshotArtifact {
    pub const fn checkpoint(&self) -> RetentionCheckpoint {
        self.checkpoint
    }

    pub const fn manifest(&self) -> &StateSnapshotManifest {
        &self.manifest
    }

    pub fn segments(&self) -> &[SnapshotSegment] {
        &self.segments
    }

    pub const fn encoded_bytes(&self) -> u64 {
        self.encoded_bytes
    }
}

impl SnapshotRestoreStaging {
    pub const fn new() -> Self {
        Self { artifact: None }
    }

    pub const fn is_empty(&self) -> bool {
        self.artifact.is_none()
    }

    pub const fn artifact(&self) -> Option<&VerifiedSnapshotArtifact> {
        self.artifact.as_ref()
    }

    fn install(&mut self, artifact: VerifiedSnapshotArtifact) {
        debug_assert!(self.artifact.is_none());
        self.artifact = Some(artifact);
    }
}

impl TraiDagStore {
    /// Verifies the active artifact and stages it into a fresh namespace.
    pub fn stage_snapshot_artifact_for_restore(
        &self,
        genesis: GenesisDescriptor,
        staging: &mut SnapshotRestoreStaging,
        limits: SnapshotRestoreLimits,
    ) -> Result<(), SnapshotRestoreError> {
        if !staging.is_empty() {
            return Err(SnapshotRestoreError::StagingNotEmpty);
        }

        let _guard = self
            .install_lock
            .lock()
            .map_err(|_| SnapshotRestoreError::LockPoisoned)?;
        let metadata = self.require_snapshot_artifact_context(genesis)?;
        let encoded_bytes = require_restore_limits(metadata.artifact_manifest(), limits)?;
        self.require_snapshot_artifact_seal(&metadata)?;
        let segments = self.load_snapshot_segments(&metadata)?;

        staging.install(VerifiedSnapshotArtifact {
            checkpoint: metadata.checkpoint(),
            manifest: metadata.artifact_manifest().clone(),
            segments,
            encoded_bytes,
        });
        Ok(())
    }
}

pub(super) fn require_restore_limits(
    manifest: &StateSnapshotManifest,
    limits: SnapshotRestoreLimits,
) -> Result<u64, SnapshotRestoreError> {
    let segment_count = manifest.segments().len();
    if segment_count > limits.maximum_segments() {
        return Err(SnapshotRestoreError::SegmentLimit {
            actual: segment_count,
            maximum: limits.maximum_segments(),
        });
    }

    let encoded_bytes = manifest
        .segments()
        .iter()
        .try_fold(0_u64, |total, descriptor| {
            total.checked_add(u64::from(descriptor.encoded_bytes()))
        })
        .ok_or(SnapshotRestoreError::ByteLengthOverflow)?;
    if encoded_bytes > limits.maximum_encoded_bytes() {
        return Err(SnapshotRestoreError::ByteLimit {
            actual: encoded_bytes,
            maximum: limits.maximum_encoded_bytes(),
        });
    }
    Ok(encoded_bytes)
}
