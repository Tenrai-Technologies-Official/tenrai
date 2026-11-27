use super::{
    FinalizedStateStoreError, RetentionMetadata, RetentionStoreError, StoreError, TraiDagStore,
    schema::CF_RETENTION,
};
use crate::{RetentionCheckpoint, RetentionDataKind};
use rocksdb::WriteBatch;
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    GenesisDescriptor, RuleSchedule, SegmentDescriptor, SnapshotPayloadError,
    SnapshotPayloadLayout, SnapshotSegment, SnapshotSegmentError, SnapshotSemanticError,
    SnapshotSemanticLimits, StateSnapshotManifestError, validate_snapshot_semantics,
};
use thiserror::Error;

const SNAPSHOT_ARTIFACT_PREFIX: &[u8] = b"retention/snapshot-artifact/v1/";
const SNAPSHOT_ARTIFACT_SEGMENT: &[u8] = b"segment/";
const SNAPSHOT_ARTIFACT_SEAL: &[u8] = b"seal/";
const SNAPSHOT_ARTIFACT_SEMANTIC_SEAL: &[u8] = b"semantic-seal/";
const SNAPSHOT_ARTIFACT_SEAL_VERSION: u16 = 1;
const SNAPSHOT_ARTIFACT_SEMANTIC_SEAL_VERSION: u16 = 2;
const SNAPSHOT_ARTIFACT_SEAL_BYTES: usize = 2 + 48 + 48 + 8 + 8 + 48 + 48 + 4;
pub(super) const SNAPSHOT_ARTIFACT_SEAL_PRUNE_BEFORE_OFFSET: usize = 98;

/// A durable seal for the complete snapshot that backs one retention checkpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SnapshotArtifactSeal {
    checkpoint_commitment: Hash384,
    manifest_commitment: Hash384,
    prune_before: u64,
    anchor_height: u64,
    anchor_cut_id: Hash384,
    state_root: Hash384,
    segment_count: u32,
}

#[derive(Debug, Error)]
pub enum SnapshotArtifactStoreError {
    #[error("snapshot-artifact storage lock was poisoned")]
    LockPoisoned,
    #[error(transparent)]
    Storage(#[from] StoreError),
    #[error(transparent)]
    Retention(#[from] RetentionStoreError),
    #[error(transparent)]
    FinalizedState(#[from] FinalizedStateStoreError),
    #[error("pending snapshot artifact manifest is invalid: {0}")]
    PendingManifest(#[from] StateSnapshotManifestError),
    #[error("snapshot artifacts require durable retention metadata")]
    RetentionMetadataMissing,
    #[error("the snapshot segment is not declared by its manifest")]
    SegmentUndeclared,
    #[error("the snapshot segment does not match its manifest descriptor: {0}")]
    Segment(#[from] SnapshotSegmentError),
    #[error(transparent)]
    Payload(#[from] SnapshotPayloadError),
    #[error("a retained snapshot segment is missing")]
    SegmentMissing,
    #[error("a retained snapshot segment is invalid")]
    SegmentInvalid,
    #[error("the retained snapshot artifact has no seal")]
    SealMissing,
    #[error("the retained snapshot artifact seal does not match its retention metadata")]
    SealMismatch,
    #[error("the retained snapshot artifact has no semantic seal")]
    SemanticSealMissing,
    #[error("the retained snapshot artifact semantic seal does not match its retention metadata")]
    SemanticSealMismatch,
    #[error(transparent)]
    Semantic(#[from] SnapshotSemanticError),
    #[error("the pending snapshot artifact was not started")]
    PendingArtifactMissing,
    #[error("the pending snapshot artifact manifest exceeds the protocol byte limit")]
    PendingManifestTooLarge,
    #[error("the pending snapshot artifact identifier does not match its manifest")]
    PendingArtifactIdMismatch,
    #[error("the pending snapshot artifact locator does not match its manifest")]
    PendingAnchorMismatch,
    #[error("the pending snapshot artifact state does not match its finalized anchor")]
    PendingStateMismatch,
    #[error("the pending snapshot artifact already has different immutable metadata")]
    PendingArtifactConflict,
    #[error("the pending snapshot segment conflicts with its append-only record")]
    PendingSegmentConflict,
    #[error("the pending snapshot artifact is already sealed")]
    PendingArtifactSealed,
    #[error("pending snapshot quota limits are invalid")]
    PendingQuotaLimits,
    #[error("the pending snapshot artifact limit was reached")]
    PendingArtifactLimit,
    #[error("the pending snapshot artifact exceeds its byte limit")]
    PendingArtifactByteLimit,
    #[error("the pending snapshot byte reservation limit was reached")]
    PendingTotalByteLimit,
    #[error("the pending snapshot byte reservation overflowed")]
    PendingQuotaOverflow,
    #[error("the pending snapshot artifact has no byte reservation")]
    PendingReservationMissing,
    #[error("the pending snapshot byte reservation is malformed")]
    PendingReservationMalformed,
    #[error("the pending snapshot byte reservation does not match its manifest")]
    PendingReservationMismatch,
    #[error("the pending snapshot artifact has no seal")]
    PendingSealMissing,
    #[error("the pending snapshot artifact seal does not match its manifest")]
    PendingSealMismatch,
    #[error("the pending snapshot artifact has no semantic seal")]
    PendingSemanticSealMissing,
    #[error("the pending snapshot artifact semantic seal does not match its manifest")]
    PendingSemanticSealMismatch,
    #[error("the active snapshot reference is malformed")]
    ActiveReferenceMalformed,
}

impl SnapshotArtifactSeal {
    fn for_metadata(metadata: &RetentionMetadata) -> Self {
        let checkpoint = metadata.checkpoint();
        let anchor = checkpoint.snapshot();
        Self {
            checkpoint_commitment: checkpoint.commitment(),
            manifest_commitment: anchor.manifest_commitment(),
            prune_before: prune_before(checkpoint),
            anchor_height: anchor.height(),
            anchor_cut_id: anchor.cut_id(),
            state_root: anchor.state_root(),
            segment_count: u32::try_from(metadata.artifact_manifest().segments().len())
                .expect("manifest segment count fits u32"),
        }
    }

    fn decode(bytes: &[u8], expected_version: u16) -> Option<Self> {
        let bytes: &[u8; SNAPSHOT_ARTIFACT_SEAL_BYTES] = bytes.try_into().ok()?;
        let version = u16::from_be_bytes(bytes[0..2].try_into().ok()?);
        if version != expected_version {
            return None;
        }
        Some(Self {
            checkpoint_commitment: Hash384(bytes[2..50].try_into().ok()?),
            manifest_commitment: Hash384(bytes[50..98].try_into().ok()?),
            prune_before: u64::from_be_bytes(
                bytes[SNAPSHOT_ARTIFACT_SEAL_PRUNE_BEFORE_OFFSET
                    ..SNAPSHOT_ARTIFACT_SEAL_PRUNE_BEFORE_OFFSET + 8]
                    .try_into()
                    .ok()?,
            ),
            anchor_height: u64::from_be_bytes(bytes[106..114].try_into().ok()?),
            anchor_cut_id: Hash384(bytes[114..162].try_into().ok()?),
            state_root: Hash384(bytes[162..210].try_into().ok()?),
            segment_count: u32::from_be_bytes(bytes[210..214].try_into().ok()?),
        })
    }

    fn encode(self, version: u16) -> [u8; SNAPSHOT_ARTIFACT_SEAL_BYTES] {
        let mut bytes = [0_u8; SNAPSHOT_ARTIFACT_SEAL_BYTES];
        bytes[0..2].copy_from_slice(&version.to_be_bytes());
        bytes[2..50].copy_from_slice(self.checkpoint_commitment.as_bytes());
        bytes[50..98].copy_from_slice(self.manifest_commitment.as_bytes());
        bytes[SNAPSHOT_ARTIFACT_SEAL_PRUNE_BEFORE_OFFSET
            ..SNAPSHOT_ARTIFACT_SEAL_PRUNE_BEFORE_OFFSET + 8]
            .copy_from_slice(&self.prune_before.to_be_bytes());
        bytes[106..114].copy_from_slice(&self.anchor_height.to_be_bytes());
        bytes[114..162].copy_from_slice(self.anchor_cut_id.as_bytes());
        bytes[162..210].copy_from_slice(self.state_root.as_bytes());
        bytes[210..214].copy_from_slice(&self.segment_count.to_be_bytes());
        bytes
    }
}

impl TraiDagStore {
    /// Stores one manifest-verified segment for the active retention checkpoint.
    pub fn store_snapshot_segment(
        &self,
        genesis: GenesisDescriptor,
        segment: &SnapshotSegment,
    ) -> Result<(), SnapshotArtifactStoreError> {
        let _guard = self
            .install_lock
            .lock()
            .map_err(|_| SnapshotArtifactStoreError::LockPoisoned)?;
        let metadata = self.require_snapshot_artifact_context(genesis)?;
        let descriptor = descriptor_for(metadata.artifact_manifest().segments(), segment)
            .ok_or(SnapshotArtifactStoreError::SegmentUndeclared)?;
        segment.require_descriptor(descriptor)?;

        let retention = self.cf(CF_RETENTION)?;
        let mut batch = WriteBatch::default();
        batch.put_cf(
            &retention,
            snapshot_segment_key(metadata.checkpoint(), descriptor),
            segment.bytes(),
        );
        self.write_sync(batch)?;
        Ok(())
    }

    /// Seals the active segment commitments after every manifest segment is present.
    pub fn seal_snapshot_artifact_commitments(
        &self,
        genesis: GenesisDescriptor,
    ) -> Result<(), SnapshotArtifactStoreError> {
        let _guard = self
            .install_lock
            .lock()
            .map_err(|_| SnapshotArtifactStoreError::LockPoisoned)?;
        let metadata = self.require_snapshot_artifact_context(genesis)?;
        self.verify_snapshot_segments(&metadata)?;

        let retention = self.cf(CF_RETENTION)?;
        let mut batch = WriteBatch::default();
        batch.put_cf(
            &retention,
            snapshot_seal_key(metadata.checkpoint()),
            SnapshotArtifactSeal::for_metadata(&metadata).encode(SNAPSHOT_ARTIFACT_SEAL_VERSION),
        );
        self.write_sync(batch)?;
        Ok(())
    }

    /// Semantically seals a structurally complete artifact against the active profile.
    pub fn seal_snapshot_artifact_semantics(
        &self,
        rules: RuleSchedule,
        genesis: GenesisDescriptor,
        limits: SnapshotSemanticLimits,
    ) -> Result<(), SnapshotArtifactStoreError> {
        let _guard = self
            .install_lock
            .lock()
            .map_err(|_| SnapshotArtifactStoreError::LockPoisoned)?;
        let metadata = self.require_snapshot_artifact_context(genesis)?;
        self.require_snapshot_artifact_seal(&metadata)?;
        require_semantic_size(&metadata, limits)?;
        let segments = self.load_snapshot_segments(&metadata)?;
        validate_snapshot_semantics(rules, metadata.artifact_manifest(), &segments, limits)?;

        let retention = self.cf(CF_RETENTION)?;
        let mut batch = WriteBatch::default();
        batch.put_cf(
            &retention,
            snapshot_semantic_seal_key(metadata.checkpoint()),
            SnapshotArtifactSeal::for_metadata(&metadata)
                .encode(SNAPSHOT_ARTIFACT_SEMANTIC_SEAL_VERSION),
        );
        self.write_sync(batch)?;
        Ok(())
    }

    /// Checks stored segment commitments; it does not restore state.
    pub fn verify_snapshot_artifact_commitments(
        &self,
        genesis: GenesisDescriptor,
    ) -> Result<bool, SnapshotArtifactStoreError> {
        let _guard = self
            .install_lock
            .lock()
            .map_err(|_| SnapshotArtifactStoreError::LockPoisoned)?;
        let metadata = self.require_snapshot_artifact_context(genesis)?;
        match self.require_snapshot_artifact_seal(&metadata) {
            Ok(()) => {}
            Err(
                SnapshotArtifactStoreError::SealMissing | SnapshotArtifactStoreError::SealMismatch,
            ) => return Ok(false),
            Err(error) => return Err(error),
        }
        match self.verify_snapshot_segments(&metadata) {
            Ok(()) => Ok(true),
            Err(
                SnapshotArtifactStoreError::SegmentMissing
                | SnapshotArtifactStoreError::SegmentInvalid
                | SnapshotArtifactStoreError::SegmentUndeclared,
            ) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Reports whether an artifact has both intact commitments and a semantic seal.
    pub fn verify_snapshot_artifact_semantics(
        &self,
        genesis: GenesisDescriptor,
    ) -> Result<bool, SnapshotArtifactStoreError> {
        let _guard = self
            .install_lock
            .lock()
            .map_err(|_| SnapshotArtifactStoreError::LockPoisoned)?;
        let metadata = self.require_snapshot_artifact_context(genesis)?;
        match self.require_snapshot_artifact_seal(&metadata) {
            Ok(()) => {}
            Err(
                SnapshotArtifactStoreError::SealMissing | SnapshotArtifactStoreError::SealMismatch,
            ) => return Ok(false),
            Err(error) => return Err(error),
        }
        match self.require_snapshot_artifact_semantic_seal(&metadata) {
            Ok(()) => {}
            Err(
                SnapshotArtifactStoreError::SemanticSealMissing
                | SnapshotArtifactStoreError::SemanticSealMismatch,
            ) => return Ok(false),
            Err(error) => return Err(error),
        }
        match self.verify_snapshot_segments(&metadata) {
            Ok(()) => Ok(true),
            Err(
                SnapshotArtifactStoreError::SegmentMissing
                | SnapshotArtifactStoreError::SegmentInvalid
                | SnapshotArtifactStoreError::SegmentUndeclared,
            ) => Ok(false),
            Err(error) => Err(error),
        }
    }

    pub(super) fn require_snapshot_artifact_context(
        &self,
        genesis: GenesisDescriptor,
    ) -> Result<RetentionMetadata, SnapshotArtifactStoreError> {
        self.assert_genesis_descriptor(genesis)?;
        let metadata = self
            .read_retention_metadata(genesis)?
            .filter(|metadata| metadata.manifest().is_some())
            .ok_or(SnapshotArtifactStoreError::RetentionMetadataMissing)?;
        let finalized = self.require_retention_genesis(genesis)?;
        self.validate_retention_metadata(&metadata, genesis, Some(finalized))?;
        Ok(metadata)
    }

    pub(super) fn require_snapshot_artifact_seal(
        &self,
        metadata: &RetentionMetadata,
    ) -> Result<(), SnapshotArtifactStoreError> {
        let retention = self.cf(CF_RETENTION)?;
        let raw_seal = self
            .db
            .get_cf(&retention, snapshot_seal_key(metadata.checkpoint()))
            .map_err(StoreError::from)?
            .ok_or(SnapshotArtifactStoreError::SealMissing)?;
        if SnapshotArtifactSeal::decode(&raw_seal, SNAPSHOT_ARTIFACT_SEAL_VERSION)
            != Some(SnapshotArtifactSeal::for_metadata(metadata))
        {
            return Err(SnapshotArtifactStoreError::SealMismatch);
        }
        Ok(())
    }

    pub(super) fn require_snapshot_artifact_semantic_seal(
        &self,
        metadata: &RetentionMetadata,
    ) -> Result<(), SnapshotArtifactStoreError> {
        let retention = self.cf(CF_RETENTION)?;
        let raw_seal = self
            .db
            .get_cf(
                &retention,
                snapshot_semantic_seal_key(metadata.checkpoint()),
            )
            .map_err(StoreError::from)?
            .ok_or(SnapshotArtifactStoreError::SemanticSealMissing)?;
        if SnapshotArtifactSeal::decode(&raw_seal, SNAPSHOT_ARTIFACT_SEMANTIC_SEAL_VERSION)
            != Some(SnapshotArtifactSeal::for_metadata(metadata))
        {
            return Err(SnapshotArtifactStoreError::SemanticSealMismatch);
        }
        Ok(())
    }

    fn verify_snapshot_segments(
        &self,
        metadata: &RetentionMetadata,
    ) -> Result<(), SnapshotArtifactStoreError> {
        self.load_snapshot_segments(metadata).map(|_| ())
    }

    pub(super) fn load_snapshot_segments(
        &self,
        metadata: &RetentionMetadata,
    ) -> Result<Vec<SnapshotSegment>, SnapshotArtifactStoreError> {
        let retention = self.cf(CF_RETENTION)?;
        let mut segments = Vec::with_capacity(metadata.artifact_manifest().segments().len());
        for descriptor in metadata.artifact_manifest().segments() {
            let Some(bytes) = self
                .db
                .get_cf(
                    &retention,
                    snapshot_segment_key(metadata.checkpoint(), *descriptor),
                )
                .map_err(StoreError::from)?
            else {
                return Err(SnapshotArtifactStoreError::SegmentMissing);
            };
            let segment = SnapshotSegment::new(descriptor.namespace(), descriptor.index(), bytes)
                .map_err(|_| SnapshotArtifactStoreError::SegmentInvalid)?;
            segment
                .require_descriptor(*descriptor)
                .map_err(|_| SnapshotArtifactStoreError::SegmentInvalid)?;
            segments.push(segment);
        }

        let mut layout = SnapshotPayloadLayout::new(metadata.artifact_manifest());
        for segment in &segments {
            layout.accept_segment(segment)?;
        }
        layout.finish()?;
        Ok(segments)
    }
}

pub(super) fn descriptor_for(
    descriptors: &[SegmentDescriptor],
    segment: &SnapshotSegment,
) -> Option<SegmentDescriptor> {
    descriptors.iter().copied().find(|descriptor| {
        descriptor.namespace() == segment.namespace() && descriptor.index() == segment.index()
    })
}

fn prune_before(checkpoint: RetentionCheckpoint) -> u64 {
    checkpoint
        .floors()
        .floor(RetentionDataKind::Bodies)
        .min(checkpoint.snapshot().height())
}

pub(super) fn snapshot_segment_key(
    checkpoint: RetentionCheckpoint,
    descriptor: SegmentDescriptor,
) -> Vec<u8> {
    let commitment = checkpoint.commitment();
    let mut key = Vec::with_capacity(
        SNAPSHOT_ARTIFACT_PREFIX.len() + SNAPSHOT_ARTIFACT_SEGMENT.len() + 48 + 1 + 4,
    );
    key.extend_from_slice(SNAPSHOT_ARTIFACT_PREFIX);
    key.extend_from_slice(SNAPSHOT_ARTIFACT_SEGMENT);
    key.extend_from_slice(commitment.as_bytes());
    key.push(descriptor.namespace().as_byte());
    key.extend_from_slice(&descriptor.index().to_be_bytes());
    key
}

pub(super) fn snapshot_seal_key(checkpoint: RetentionCheckpoint) -> Vec<u8> {
    let commitment = checkpoint.commitment();
    let mut key =
        Vec::with_capacity(SNAPSHOT_ARTIFACT_PREFIX.len() + SNAPSHOT_ARTIFACT_SEAL.len() + 48);
    key.extend_from_slice(SNAPSHOT_ARTIFACT_PREFIX);
    key.extend_from_slice(SNAPSHOT_ARTIFACT_SEAL);
    key.extend_from_slice(commitment.as_bytes());
    key
}

pub(super) fn snapshot_semantic_seal_key(checkpoint: RetentionCheckpoint) -> Vec<u8> {
    let commitment = checkpoint.commitment();
    let mut key = Vec::with_capacity(
        SNAPSHOT_ARTIFACT_PREFIX.len() + SNAPSHOT_ARTIFACT_SEMANTIC_SEAL.len() + 48,
    );
    key.extend_from_slice(SNAPSHOT_ARTIFACT_PREFIX);
    key.extend_from_slice(SNAPSHOT_ARTIFACT_SEMANTIC_SEAL);
    key.extend_from_slice(commitment.as_bytes());
    key
}

fn require_semantic_size(
    metadata: &RetentionMetadata,
    limits: SnapshotSemanticLimits,
) -> Result<(), SnapshotArtifactStoreError> {
    let encoded = metadata
        .artifact_manifest()
        .segments()
        .iter()
        .try_fold(0_u64, |total, descriptor| {
            total.checked_add(u64::from(descriptor.encoded_bytes()))
        })
        .ok_or(SnapshotSemanticError::EncodedBytesOverflow)?;
    if encoded > limits.max_encoded_bytes() {
        return Err(SnapshotSemanticError::EncodedBytesLimit.into());
    }
    Ok(())
}
