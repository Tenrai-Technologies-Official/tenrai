use super::{
    FinalizedStateLocator, FinalizedStateRecordError, FinalizedStateStoreError,
    SnapshotArtifactStoreError, StoreError, TraiDagStore,
    pending_snapshot_artifacts::{PendingSnapshotArtifactId, SealedPendingSnapshotArtifact},
    schema::CF_RETENTION,
    snapshot_export::ExportedSnapshotArtifact,
};
use rocksdb::WriteBatch;
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    DecodedFinalizedHeadRecord, FINALIZED_HEAD_RECORD_BYTES, FinalizedHead, GenesisDescriptor,
    RuleSchedule,
};
use thiserror::Error;

const ACTIVE_SNAPSHOT_REFERENCE_KEY: &[u8] = b"retention/active-snapshot/v1";
const ACTIVE_SNAPSHOT_REFERENCE_VERSION: u16 = 1;
const ACTIVE_SNAPSHOT_REFERENCE_BYTES: usize =
    2 + 8 + 48 + 8 + 48 + 48 + FINALIZED_HEAD_RECORD_BYTES;

/// A semantically sealed snapshot selected for future recovery work.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ActiveSnapshotReference {
    generation: u64,
    artifact_commitment: Hash384,
    locator: FinalizedStateLocator,
    activation_head: DecodedFinalizedHeadRecord,
}

#[derive(Debug, Error)]
pub enum SnapshotActivationError {
    #[error("snapshot activation lock was poisoned")]
    LockPoisoned,
    #[error(transparent)]
    Storage(#[from] StoreError),
    #[error(transparent)]
    Artifact(#[from] SnapshotArtifactStoreError),
    #[error(transparent)]
    FinalizedState(#[from] FinalizedStateStoreError),
    #[error(transparent)]
    FinalizedRecord(#[from] FinalizedStateRecordError),
    #[error("active snapshot reference is malformed")]
    ReferenceMalformed,
    #[error("active snapshot reference does not match its sealed artifact")]
    ReferenceArtifactMismatch,
    #[error("active snapshot reference does not match durable finality")]
    ReferenceFinalityMismatch,
    #[error("a snapshot activation must advance its finalized anchor")]
    AnchorRegression,
    #[error("active snapshot generation overflowed")]
    GenerationOverflow,
}

impl ActiveSnapshotReference {
    pub const fn generation(self) -> u64 {
        self.generation
    }

    pub const fn artifact_commitment(self) -> Hash384 {
        self.artifact_commitment
    }

    pub const fn locator(self) -> FinalizedStateLocator {
        self.locator
    }

    pub const fn activation_head(self) -> DecodedFinalizedHeadRecord {
        self.activation_head
    }

    fn encode(self) -> [u8; ACTIVE_SNAPSHOT_REFERENCE_BYTES] {
        let mut bytes = [0_u8; ACTIVE_SNAPSHOT_REFERENCE_BYTES];
        bytes[..2].copy_from_slice(&ACTIVE_SNAPSHOT_REFERENCE_VERSION.to_be_bytes());
        bytes[2..10].copy_from_slice(&self.generation.to_be_bytes());
        bytes[10..58].copy_from_slice(self.artifact_commitment.as_bytes());
        bytes[58..66].copy_from_slice(&self.locator.height().to_be_bytes());
        bytes[66..114].copy_from_slice(self.locator.cut_id().as_bytes());
        bytes[114..162].copy_from_slice(self.locator.state_root().as_bytes());
        bytes[162..].copy_from_slice(&self.activation_head.encode());
        bytes
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; ACTIVE_SNAPSHOT_REFERENCE_BYTES] = bytes.try_into().ok()?;
        if u16::from_be_bytes(bytes[..2].try_into().ok()?) != ACTIVE_SNAPSHOT_REFERENCE_VERSION {
            return None;
        }
        let generation = u64::from_be_bytes(bytes[2..10].try_into().ok()?);
        let artifact_commitment = Hash384(bytes[10..58].try_into().ok()?);
        let height = u64::from_be_bytes(bytes[58..66].try_into().ok()?);
        let cut_id = Hash384(bytes[66..114].try_into().ok()?);
        let state_root = Hash384(bytes[114..162].try_into().ok()?);
        let activation_head = FinalizedHead::decode_record(&bytes[162..]).ok()?;
        if generation == 0
            || artifact_commitment == Hash384::ZERO
            || cut_id == Hash384::ZERO
            || state_root == Hash384::ZERO
        {
            return None;
        }
        Some(Self {
            generation,
            artifact_commitment,
            locator: FinalizedStateLocator::new(height, cut_id, state_root),
            activation_head,
        })
    }
}

impl TraiDagStore {
    /// Selects a verified detached snapshot without authorizing body deletion.
    pub fn activate_finalized_snapshot(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        exported: &ExportedSnapshotArtifact,
    ) -> Result<ActiveSnapshotReference, SnapshotActivationError> {
        let _lifecycle = self
            .snapshot_lifecycle_lock
            .lock()
            .map_err(|_| SnapshotActivationError::LockPoisoned)?;
        let artifact = self.load_exported_active_snapshot_artifact(genesis, rules, exported)?;

        let _install = self
            .install_lock
            .lock()
            .map_err(|_| SnapshotActivationError::LockPoisoned)?;
        let reference = self.prepare_active_snapshot_reference_locked(genesis, rules, &artifact)?;

        let mut batch = WriteBatch::default();
        self.stage_active_snapshot_reference(&mut batch, reference)?;
        self.write_sync(batch)?;
        Ok(reference)
    }

    pub(super) fn load_exported_active_snapshot_artifact(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        exported: &ExportedSnapshotArtifact,
    ) -> Result<SealedPendingSnapshotArtifact, SnapshotActivationError> {
        let id = PendingSnapshotArtifactId::from_manifest(exported.manifest());
        let artifact =
            self.load_semantically_sealed_pending_snapshot_artifact(genesis, rules, id)?;
        if artifact.manifest() != exported.manifest()
            || artifact.locator() != exported.locator()
            || artifact.id().commitment() != exported.commitment()
        {
            return Err(SnapshotActivationError::ReferenceArtifactMismatch);
        }
        Ok(artifact)
    }

    pub(super) fn prepare_active_snapshot_reference_locked(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        artifact: &SealedPendingSnapshotArtifact,
    ) -> Result<ActiveSnapshotReference, SnapshotActivationError> {
        let current = self.read_finalized_head_record()?;
        self.require_finalized_state_context(genesis, rules)?;
        self.require_current_head(rules, current)?;
        self.validate_active_artifact_locked(genesis, rules, artifact, current)?;

        let previous = self.read_active_snapshot_reference()?;
        if let Some(previous) = previous {
            if previous.artifact_commitment == artifact.id().commitment()
                && previous.locator == artifact.locator()
            {
                self.validate_active_reference_locked(genesis, rules, previous, artifact, current)?;
                return Ok(previous);
            }
            if !locator_advances(artifact.locator(), previous.locator()) {
                return Err(SnapshotActivationError::AnchorRegression);
            }
        }
        let generation = previous
            .map(|reference| reference.generation.checked_add(1))
            .unwrap_or(Some(1))
            .ok_or(SnapshotActivationError::GenerationOverflow)?;
        Ok(ActiveSnapshotReference {
            generation,
            artifact_commitment: artifact.id().commitment(),
            locator: artifact.locator(),
            activation_head: current,
        })
    }

    pub(super) fn stage_active_snapshot_reference(
        &self,
        batch: &mut WriteBatch,
        reference: ActiveSnapshotReference,
    ) -> Result<(), StoreError> {
        batch.put_cf(
            &self.cf(CF_RETENTION)?,
            ACTIVE_SNAPSHOT_REFERENCE_KEY,
            reference.encode(),
        );
        Ok(())
    }

    /// Loads the active snapshot only while its sealed artifact remains canonical.
    pub fn active_snapshot_reference(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
    ) -> Result<Option<ActiveSnapshotReference>, SnapshotActivationError> {
        let _lifecycle = self
            .snapshot_lifecycle_lock
            .lock()
            .map_err(|_| SnapshotActivationError::LockPoisoned)?;
        let Some(reference) = self.read_active_snapshot_reference()? else {
            return Ok(None);
        };
        let id = PendingSnapshotArtifactId::from_commitment(reference.artifact_commitment);
        let artifact =
            self.load_semantically_sealed_pending_snapshot_artifact(genesis, rules, id)?;

        let _install = self
            .install_lock
            .lock()
            .map_err(|_| SnapshotActivationError::LockPoisoned)?;
        let current = self.read_finalized_head_record()?;
        self.require_finalized_state_context(genesis, rules)?;
        self.require_current_head(rules, current)?;
        self.validate_active_reference_locked(genesis, rules, reference, &artifact, current)?;
        Ok(Some(reference))
    }

    pub(super) fn active_snapshot_artifact_id(
        &self,
    ) -> Result<Option<PendingSnapshotArtifactId>, SnapshotArtifactStoreError> {
        match self.read_active_snapshot_reference() {
            Ok(reference) => Ok(reference.map(|reference| {
                PendingSnapshotArtifactId::from_commitment(reference.artifact_commitment)
            })),
            Err(SnapshotActivationError::Storage(error)) => {
                Err(SnapshotArtifactStoreError::Storage(error))
            }
            Err(_) => Err(SnapshotArtifactStoreError::ActiveReferenceMalformed),
        }
    }

    fn read_active_snapshot_reference(
        &self,
    ) -> Result<Option<ActiveSnapshotReference>, SnapshotActivationError> {
        let retention = self.cf(CF_RETENTION)?;
        self.db
            .get_cf(&retention, ACTIVE_SNAPSHOT_REFERENCE_KEY)
            .map_err(StoreError::from)?
            .map(|bytes| {
                ActiveSnapshotReference::decode(&bytes)
                    .ok_or(SnapshotActivationError::ReferenceMalformed)
            })
            .transpose()
    }

    fn validate_active_artifact_locked(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        artifact: &super::pending_snapshot_artifacts::SealedPendingSnapshotArtifact,
        current: DecodedFinalizedHeadRecord,
    ) -> Result<(), SnapshotActivationError> {
        let state =
            self.resolve_finalized_state_locked(genesis, rules, artifact.locator(), current)?;
        if state.locator() != artifact.locator() || state.state() != artifact.manifest().state() {
            return Err(SnapshotActivationError::ReferenceFinalityMismatch);
        }
        Ok(())
    }

    fn validate_active_reference_locked(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        reference: ActiveSnapshotReference,
        artifact: &super::pending_snapshot_artifacts::SealedPendingSnapshotArtifact,
        current: DecodedFinalizedHeadRecord,
    ) -> Result<(), SnapshotActivationError> {
        if reference.artifact_commitment != artifact.id().commitment()
            || reference.locator != artifact.locator()
        {
            return Err(SnapshotActivationError::ReferenceArtifactMismatch);
        }
        self.validate_active_artifact_locked(genesis, rules, artifact, current)?;
        if !locator_covers(reference.activation_head, reference.locator) {
            return Err(SnapshotActivationError::ReferenceFinalityMismatch);
        }
        let activation = FinalizedStateLocator::new(
            reference.activation_head.height(),
            reference.activation_head.cut_id(),
            reference.activation_head.state_root(),
        );
        let state = self.resolve_finalized_state_locked(genesis, rules, activation, current)?;
        if state.head().encode() != reference.activation_head.encode() {
            return Err(SnapshotActivationError::ReferenceFinalityMismatch);
        }
        Ok(())
    }
}

fn locator_advances(next: FinalizedStateLocator, current: FinalizedStateLocator) -> bool {
    next.height() > current.height()
}

fn locator_covers(head: DecodedFinalizedHeadRecord, locator: FinalizedStateLocator) -> bool {
    head.height() > locator.height()
        || (head.height() == locator.height()
            && head.cut_id() == locator.cut_id()
            && head.state_root() == locator.state_root())
}
