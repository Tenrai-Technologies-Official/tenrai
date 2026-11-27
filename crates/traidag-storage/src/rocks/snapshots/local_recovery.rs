use super::{
    BootstrapContinuationExportError, BootstrapContinuationModel, BootstrapContinuationModelError,
    BootstrapRecoveryError, FinalizedStateLocator, FinalizedStateStoreError, RetentionMetadata,
    RetentionStoreError, SnapshotArtifactStoreError, SnapshotRestoreError, SnapshotRestoreLimits,
    SnapshotRestoreLimitsError, TraiDagStore,
    bootstrap_recovery::{RebuiltAnchors, require_snapshot_closure, snapshot_queues},
    pending_snapshot_artifacts::PendingSnapshotArtifactId,
    snapshot_restore::require_restore_limits,
};
use rocksdb::WriteBatch;
use tenrai_traidag::{
    AvailabilityQueue, BootstrapContinuation, BootstrapContinuationLimits, FinalizedHead,
    GenesisDescriptor, RegistrationQueue, RuleSchedule, SnapshotSemanticError,
    SnapshotSemanticLimits, ValidatedSnapshotPayload, materialize_snapshot_payload,
};
use thiserror::Error;

/// A locally verified retention snapshot with the exact live continuation it needs.
#[derive(Debug)]
pub struct VerifiedLocalSnapshotRecovery {
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    head: FinalizedHead,
    payload: ValidatedSnapshotPayload,
    /// The anchor states rebuilt from the payload's anchor changes.
    anchors: RebuiltAnchors,
    continuation: BootstrapContinuationModel,
    registration_queue: RegistrationQueue,
    availability_queue: AvailabilityQueue,
}

#[derive(Debug, Error)]
pub enum LocalSnapshotRecoveryError {
    #[error("the store has no active retention snapshot")]
    MetadataMissing,
    #[error("the retention snapshot does not match its finalized anchor")]
    SnapshotHeadMismatch,
    #[error("the retention snapshot changed while its recovery was being prepared")]
    SnapshotChanged,
    #[error(transparent)]
    Retention(#[from] RetentionStoreError),
    #[error(transparent)]
    Storage(#[from] super::StoreError),
    #[error(transparent)]
    Artifact(#[from] SnapshotArtifactStoreError),
    #[error(transparent)]
    Restore(#[from] SnapshotRestoreError),
    #[error(transparent)]
    Limits(#[from] SnapshotRestoreLimitsError),
    #[error(transparent)]
    State(#[from] FinalizedStateStoreError),
    #[error(transparent)]
    Snapshot(#[from] SnapshotSemanticError),
    #[error(transparent)]
    ContinuationExport(#[from] BootstrapContinuationExportError),
    #[error(transparent)]
    Continuation(#[from] BootstrapContinuationModelError),
    #[error(transparent)]
    Closure(#[from] BootstrapRecoveryError),
}

impl VerifiedLocalSnapshotRecovery {
    pub const fn genesis(&self) -> GenesisDescriptor {
        self.genesis
    }

    pub const fn rules(&self) -> RuleSchedule {
        self.rules
    }

    pub const fn head(&self) -> FinalizedHead {
        self.head
    }

    /// The anchor states the check rebuilt; the restore writes them.
    pub(in crate::rocks) fn anchors(&self) -> &RebuiltAnchors {
        &self.anchors
    }

    pub fn payload(&self) -> &ValidatedSnapshotPayload {
        &self.payload
    }

    pub fn continuation(&self) -> &BootstrapContinuationModel {
        &self.continuation
    }

    pub fn registration_queue(&self) -> &RegistrationQueue {
        &self.registration_queue
    }

    pub fn availability_queue(&self) -> &AvailabilityQueue {
        &self.availability_queue
    }
}

impl TraiDagStore {
    /// Verifies that the current retention snapshot can seed a fresh local store.
    pub fn verify_local_retention_snapshot(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        semantic_limits: SnapshotSemanticLimits,
        continuation_limits: BootstrapContinuationLimits,
    ) -> Result<VerifiedLocalSnapshotRecovery, LocalSnapshotRecoveryError> {
        let verified = self.check_local_retention_snapshot(
            genesis,
            rules,
            semantic_limits,
            continuation_limits,
        );
        // Invalidate the earlier verification result when the snapshot fails validation.
        // That result cannot continue to authorize pruning.
        if verified.is_err()
            && let Err(error) = self.forget_retention_recovery_proof()
        {
            tracing::warn!(%error, "the retention recovery proof could not be cleared");
        }
        verified
    }

    fn check_local_retention_snapshot(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        semantic_limits: SnapshotSemanticLimits,
        continuation_limits: BootstrapContinuationLimits,
    ) -> Result<VerifiedLocalSnapshotRecovery, LocalSnapshotRecoveryError> {
        let metadata = self
            .load_retention_metadata(genesis)?
            .ok_or(LocalSnapshotRecoveryError::MetadataMissing)?;
        let restore_limits = SnapshotRestoreLimits::new(
            metadata
                .manifest()
                .ok_or(LocalSnapshotRecoveryError::MetadataMissing)?
                .segments()
                .len(),
            semantic_limits.max_encoded_bytes(),
        )?;
        let artifact =
            self.load_retention_snapshot_artifact(genesis, rules, &metadata, restore_limits)?;
        let locator = FinalizedStateLocator::new(
            metadata.checkpoint().snapshot().height(),
            metadata.checkpoint().snapshot().cut_id(),
            metadata.checkpoint().snapshot().state_root(),
        );
        let head = self.finalized_state_at(genesis, rules, locator)?.head();
        require_snapshot_anchor(&metadata, head)?;
        let payload = materialize_snapshot_payload(
            rules,
            &artifact.manifest,
            &artifact.segments,
            semantic_limits,
        )?;
        if !payload.matches_manifest(&artifact.manifest)
            || payload.state().height() != head.height()
            || artifact.manifest.anchor_cut_id() != head.cut_id()
            || payload.state().root() != head.state_root()
        {
            return Err(LocalSnapshotRecoveryError::SnapshotHeadMismatch);
        }

        let (registration_queue, availability_queue) = snapshot_queues(&payload, rules)?;
        let check = |continuation: &BootstrapContinuation| {
            let continuation = BootstrapContinuationModel::parse(
                continuation,
                rules,
                semantic_limits.state_nodes(),
            )?;
            continuation.require_live_work_artifacts(
                registration_queue.entries(),
                availability_queue.entries(),
            )?;
            let anchors = require_snapshot_closure(
                genesis,
                rules,
                &artifact.manifest,
                &payload,
                &continuation,
                &registration_queue,
                &availability_queue,
                semantic_limits,
            )?;
            Ok::<_, LocalSnapshotRecoveryError>((continuation, anchors))
        };
        // Reuse a valid stored continuation to avoid rebuilding anchor states.
        // Re-export while the source states are still retained if validation fails.
        let manifest = metadata.checkpoint().snapshot().manifest_commitment();
        let stored = match self.stored_retention_continuation(manifest, continuation_limits) {
            Ok(Some(stored)) => match check(&stored) {
                Ok(continuation) => Some(continuation),
                Err(error) => {
                    tracing::warn!(
                        %error,
                        "the stored snapshot continuation does not check out; exporting it again"
                    );
                    None
                }
            },
            Ok(None) => None,
            Err(error) => {
                tracing::warn!(
                    %error,
                    "the stored snapshot continuation is unreadable; exporting it again"
                );
                None
            }
        };
        let ((continuation, anchors), exported) = match stored {
            Some(checked) => (checked, None),
            None => {
                let locator =
                    FinalizedStateLocator::new(head.height(), head.cut_id(), head.state_root());
                let exported = self.export_bootstrap_continuation_for_payload(
                    genesis,
                    rules,
                    locator,
                    &payload,
                    semantic_limits.state_nodes(),
                    continuation_limits,
                )?;
                (check(&exported)?, Some(exported))
            }
        };

        let current = self
            .load_retention_metadata(genesis)?
            .ok_or(LocalSnapshotRecoveryError::MetadataMissing)?;
        if current != metadata {
            return Err(LocalSnapshotRecoveryError::SnapshotChanged);
        }
        let mut batch = WriteBatch::default();
        if let Some(exported) = &exported {
            self.stage_retention_continuation(&mut batch, manifest, exported)?;
        }
        self.stage_retention_recovery_proof(&mut batch, &current)?;
        self.write_sync(batch)?;

        Ok(VerifiedLocalSnapshotRecovery {
            genesis,
            rules,
            head,
            payload,
            anchors,
            continuation,
            registration_queue,
            availability_queue,
        })
    }

    fn load_retention_snapshot_artifact(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        metadata: &RetentionMetadata,
        limits: SnapshotRestoreLimits,
    ) -> Result<RetentionSnapshotArtifact, LocalSnapshotRecoveryError> {
        let manifest = metadata
            .manifest()
            .ok_or(LocalSnapshotRecoveryError::MetadataMissing)?;
        let id = PendingSnapshotArtifactId::from_manifest(manifest);
        let artifact =
            self.load_semantically_sealed_pending_snapshot_artifact(genesis, rules, id)?;
        if artifact.manifest() != manifest {
            return Err(LocalSnapshotRecoveryError::SnapshotHeadMismatch);
        }
        require_restore_limits(artifact.manifest(), limits)?;
        let segments = self.load_pending_snapshot_segments(id, artifact.manifest())?;
        Ok(RetentionSnapshotArtifact {
            manifest: artifact.manifest().clone(),
            segments,
        })
    }
}

struct RetentionSnapshotArtifact {
    manifest: tenrai_traidag::StateSnapshotManifest,
    segments: Vec<tenrai_traidag::SnapshotSegment>,
}

fn require_snapshot_anchor(
    metadata: &RetentionMetadata,
    head: FinalizedHead,
) -> Result<(), LocalSnapshotRecoveryError> {
    let checkpoint = metadata.checkpoint();
    let snapshot = checkpoint.snapshot();
    if snapshot.height() != head.height()
        || snapshot.cut_id() != head.cut_id()
        || snapshot.state_root() != head.state_root()
    {
        return Err(LocalSnapshotRecoveryError::SnapshotHeadMismatch);
    }
    Ok(())
}
