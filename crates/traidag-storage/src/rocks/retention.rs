use super::{
    ActiveSnapshotReference, SnapshotActivationError, StoreError, TraiDagStore,
    install::FINALIZED_HEAD_KEY,
    retention_recovery_proof::RETENTION_RECOVERY_PROOF_KEY,
    schema::{self, CF_RETENTION, CF_VERIFIED_FINALITY},
    snapshot_export::ExportedSnapshotArtifact,
};
use crate::{
    RetentionCheckpoint, RetentionCheckpointError, RetentionDataKind, RetentionFloors,
    SnapshotAnchor,
};
use rocksdb::WriteBatch;
use std::sync::{MutexGuard, TryLockError};
use std::time::Duration;
use tenrai_primitives::{Hash384, sha384_domain_hash};
use tenrai_traidag::{
    DecodedFinalizedHeadRecord, GenesisDescriptor, MAX_STATE_SNAPSHOT_MANIFEST_BYTES, RuleSchedule,
    StateCommitment, StateSnapshotManifest, StateSnapshotManifestError, disabled_compute_root,
};
use thiserror::Error;

mod floor;

pub(super) const CHECKPOINT_KEY: &[u8] = b"retention/checkpoint/v1";
pub(super) const SNAPSHOT_MANIFEST_KEY: &[u8] = b"retention/snapshot-manifest/v1";
pub(super) const BODY_PRUNING_CURSOR_KEY: &[u8] = b"retention/body-pruning-cursor/v1";
pub(super) const BODY_HISTORY_FLOOR_KEY: &[u8] = b"retention/body-history-floor/v1";
pub(super) const CUT_SUMMARY_RETIREMENT_CURSOR_KEY: &[u8] =
    b"retention/cut-summary-retirement-cursor/v1";
pub(super) const AVAILABILITY_HISTORY_FLOOR_KEY: &[u8] = b"retention/availability-history-floor/v1";
pub(super) const HISTORY_SERVING_ANCHOR_FLOOR_KEY: &[u8] =
    b"retention/history-serving-anchor-floor/v1";
pub(super) const HISTORY_RETIREMENT_CURSOR_KEY: &[u8] = b"retention/history-retirement-cursor/v1";
pub(super) const HISTORY_RETIREMENT_HELD_KEY: &[u8] = b"retention/history-retirement-held/v1";
pub(super) const SLOW_COMPACT_RETIREMENT: Duration = Duration::from_millis(250);

/// The durable retention boundary, with the snapshot it was made from where one was. A pruned
/// node makes none: its state is the one it runs on, and a node that loses it syncs anew.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RetentionMetadata {
    checkpoint: RetentionCheckpoint,
    manifest: Option<StateSnapshotManifest>,
}

/// Stands in for a manifest commitment where a boundary was made from no snapshot.
const HEAD_ONLY_DOMAIN: &[u8] = b"TRAI_RETENTION_HEAD_ONLY_V1";

fn head_only_commitment(state_root: Hash384) -> Hash384 {
    sha384_domain_hash(HEAD_ONLY_DOMAIN, &[state_root.as_bytes()])
}

/// The checkpoint selected after a local snapshot has been sealed and pinned.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetentionSnapshotActivation {
    checkpoint: RetentionCheckpoint,
    active_snapshot: ActiveSnapshotReference,
}

#[derive(Debug, Error)]
pub enum RetentionStoreError {
    #[error("canonical history is held until a usable bootstrap package is served")]
    ProviderUnavailable,
    #[error("retention metadata is busy")]
    Busy,
    #[error("retention metadata lock was poisoned")]
    LockPoisoned,
    #[error(transparent)]
    Storage(#[from] StoreError),
    #[error("retention checkpoint is invalid: {0}")]
    Checkpoint(#[from] RetentionCheckpointError),
    #[error("snapshot manifest is invalid: {0}")]
    Manifest(#[from] StateSnapshotManifestError),
    #[error("stored snapshot manifest exceeds the protocol byte limit")]
    ManifestTooLarge,
    #[error("retention metadata contains only one half of its checkpoint/manifest pair")]
    IncompletePair,
    #[error("the first retention checkpoint must use generation one")]
    FirstGeneration,
    #[error("retention checkpoint and snapshot manifest use different protocol versions")]
    ProtocolMismatch,
    #[error("retention checkpoint does not commit to the supplied snapshot manifest")]
    ManifestCommitmentMismatch,
    #[error("retention checkpoint and snapshot manifest use different anchor heights")]
    AnchorHeightMismatch,
    #[error("retention checkpoint and snapshot manifest use different anchor cuts")]
    AnchorCutMismatch,
    #[error("retention checkpoint and snapshot manifest use different anchor states")]
    AnchorStateMismatch,
    #[error("the snapshot anchor has no durable cut-height index")]
    DurableAnchorHeightMissing,
    #[error("the snapshot anchor does not match the durable cut-height index")]
    DurableAnchorHeightMismatch,
    #[error("the snapshot anchor has no durable state commitment")]
    DurableAnchorStateMissing,
    #[error("the snapshot anchor does not match the durable state commitment")]
    DurableAnchorStateMismatch,
    #[error("the retention checkpoint has no durable cut-height index")]
    DurableCheckpointHeightMissing,
    #[error("the retention checkpoint does not match the durable cut-height index")]
    DurableCheckpointHeightMismatch,
    #[error("the retention checkpoint has no durable finality record")]
    DurableCheckpointFinalityMissing,
    #[error("the retention checkpoint has a malformed durable finality record")]
    DurableCheckpointFinalityMalformed,
    #[error("the retention checkpoint does not match durable finality")]
    DurableCheckpointFinalityMismatch,
    #[error("the height-zero retention checkpoint does not match immutable genesis")]
    DurableCheckpointGenesisMismatch,
    #[error("the durable finalized head has no cut-height index")]
    CurrentHeadHeightMissing,
    #[error("the durable finalized head does not match its cut-height index")]
    CurrentHeadHeightMismatch,
    #[error("the durable finalized head has no finality record")]
    CurrentHeadFinalityMissing,
    #[error("the durable finalized head has a malformed finality record")]
    CurrentHeadFinalityMalformed,
    #[error("the durable finalized head does not match its finality record")]
    CurrentHeadFinalityMismatch,
    #[error("the height-zero finalized head does not match immutable genesis")]
    CurrentHeadGenesisMismatch,
    #[error("the durable finalized head has no state commitment")]
    CurrentHeadStateMissing,
    #[error("the durable finalized head has a malformed state commitment")]
    CurrentHeadStateMalformed,
    #[error("the durable finalized head does not match its state commitment")]
    CurrentHeadStateMismatch,
    #[error("the durable finalized head uses a non-disabled TSP-2 compute root")]
    CurrentHeadTsp2ComputeRoot,
    #[error("stored body-history floor is malformed")]
    BodyHistoryFloorMalformed,
    #[error("stored body-history floor exceeds the active retention boundary")]
    BodyHistoryFloorBeyondCheckpoint,
    #[error("stored history-serving anchor floor is malformed")]
    HistoryServingAnchorFloorMalformed,
    #[error("history-serving anchor floor is beyond finalized history")]
    HistoryServingAnchorFloorBeyondHead,
    #[error("a retention checkpoint cannot replace an active body-pruning cursor")]
    BodyPruningInProgress,
}

#[derive(Debug, Error)]
pub enum RetentionSnapshotActivationError {
    #[error(transparent)]
    Snapshot(#[from] SnapshotActivationError),
    #[error(transparent)]
    Retention(#[from] RetentionStoreError),
    #[error(transparent)]
    Checkpoint(#[from] RetentionCheckpointError),
    #[error("retention checkpoint generation overflowed")]
    GenerationOverflow,
}

impl RetentionMetadata {
    pub const fn checkpoint(&self) -> RetentionCheckpoint {
        self.checkpoint
    }

    pub const fn manifest(&self) -> Option<&StateSnapshotManifest> {
        self.manifest.as_ref()
    }

    fn new(checkpoint: RetentionCheckpoint, manifest: StateSnapshotManifest) -> Self {
        Self {
            checkpoint,
            manifest: Some(manifest),
        }
    }

    /// The manifest of a boundary that was found to have one.
    pub(super) fn artifact_manifest(&self) -> &StateSnapshotManifest {
        self.manifest
            .as_ref()
            .expect("snapshot artifact metadata names its manifest")
    }

    const fn head_only(checkpoint: RetentionCheckpoint) -> Self {
        Self {
            checkpoint,
            manifest: None,
        }
    }
}

impl RetentionSnapshotActivation {
    pub const fn checkpoint(self) -> RetentionCheckpoint {
        self.checkpoint
    }

    pub const fn active_snapshot(self) -> ActiveSnapshotReference {
        self.active_snapshot
    }
}

impl TraiDagStore {
    /// Lets automatic compaction reclaim mostly expired body blobs on pruned nodes.
    pub fn enable_pruned_work_body_blob_gc(&self) -> Result<(), StoreError> {
        self.db.set_options_cf(
            &self.cf(schema::CF_WORK_BODY)?,
            &[
                ("enable_blob_garbage_collection", "true"),
                ("blob_garbage_collection_age_cutoff", "0.25"),
                ("blob_garbage_collection_force_threshold", "0.80"),
            ],
        )?;
        Ok(())
    }

    pub(super) fn try_history_retirement_lock(&self) -> Result<Option<MutexGuard<'_, ()>>, ()> {
        if self.cut_store_busy() {
            return Ok(None);
        }
        match self.install_lock.try_lock() {
            Ok(guard) if !self.cut_store_busy() => Ok(Some(guard)),
            Ok(_) | Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Poisoned(_)) => Err(()),
        }
    }

    /// Pins a sealed local snapshot before selecting its body-retention boundary.
    pub fn activate_retention_snapshot(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        exported: &ExportedSnapshotArtifact,
        floors: RetentionFloors,
    ) -> Result<RetentionSnapshotActivation, RetentionSnapshotActivationError> {
        let _lifecycle = self
            .snapshot_lifecycle_lock
            .lock()
            .map_err(|_| SnapshotActivationError::LockPoisoned)?;
        let artifact = self.load_exported_active_snapshot_artifact(genesis, rules, exported)?;
        let _install = self
            .install_lock
            .lock()
            .map_err(|_| RetentionStoreError::LockPoisoned)?;
        let active = self.prepare_active_snapshot_reference_locked(genesis, rules, &artifact)?;
        self.require_provider_floor(floors.floor(RetentionDataKind::Bodies))?;
        self.require_provider_compact_floor(
            floors
                .floor(RetentionDataKind::Headers)
                .max(floors.floor(RetentionDataKind::CertifiedCuts)),
        )?;
        let previous = self.read_retention_metadata(genesis)?;
        if let Some(previous) = &previous {
            let finalized = self.require_retention_genesis(genesis)?;
            self.validate_retention_metadata(previous, genesis, Some(finalized))?;
            if previous.manifest() == Some(exported.manifest())
                && previous.checkpoint().finalized_height() == active.activation_head().height()
                && previous.checkpoint().finalized_cut_id() == active.activation_head().cut_id()
                && previous.checkpoint().finalized_state_root()
                    == active.activation_head().state_root()
                && previous.checkpoint().floors() == floors
            {
                let mut batch = WriteBatch::default();
                self.stage_active_snapshot_reference(&mut batch, active)
                    .map_err(SnapshotActivationError::Storage)?;
                self.write_sync(batch)
                    .map_err(RetentionStoreError::Storage)?;
                return Ok(RetentionSnapshotActivation {
                    checkpoint: previous.checkpoint(),
                    active_snapshot: active,
                });
            }
        }
        let generation = previous
            .map(|previous| previous.checkpoint().generation().checked_add(1))
            .unwrap_or(Some(1))
            .ok_or(RetentionSnapshotActivationError::GenerationOverflow)?;
        let checkpoint = RetentionCheckpoint::from_finalized_head(
            self.identity,
            active.activation_head(),
            SnapshotAnchor::new(
                exported.locator().height(),
                exported.locator().cut_id(),
                exported.locator().state_root(),
                exported.manifest().commitment(),
            )?,
            floors,
            generation,
        )?;
        let metadata_changed = self.validate_retention_metadata_update_locked(
            genesis,
            checkpoint,
            Some(exported.manifest()),
        )?;
        let mut batch = WriteBatch::default();
        self.stage_active_snapshot_reference(&mut batch, active)
            .map_err(SnapshotActivationError::Storage)?;
        if metadata_changed {
            self.stage_retention_metadata_update(
                &mut batch,
                checkpoint,
                Some(exported.manifest()),
            )?;
        }
        self.write_sync(batch)
            .map_err(RetentionStoreError::Storage)?;
        Ok(RetentionSnapshotActivation {
            checkpoint,
            active_snapshot: active,
        })
    }

    /// Moves the retention boundary to the finalized head. Bodies below `floors` may go from here
    /// on: the state they led to is the one this node runs on.
    pub(super) fn advance_retention_checkpoint(
        &self,
        genesis: GenesisDescriptor,
        floors: RetentionFloors,
    ) -> Result<RetentionCheckpoint, RetentionSnapshotActivationError> {
        let _install = self
            .install_lock
            .lock()
            .map_err(|_| RetentionStoreError::LockPoisoned)?;
        if self
            .db
            .get_cf(
                &self.cf(CF_RETENTION).map_err(RetentionStoreError::from)?,
                BODY_PRUNING_CURSOR_KEY,
            )
            .map_err(StoreError::from)
            .map_err(RetentionStoreError::from)?
            .is_some()
        {
            return Err(RetentionStoreError::BodyPruningInProgress.into());
        }
        let finalized = self.require_retention_genesis(genesis)?;
        self.require_provider_floor(floors.floor(RetentionDataKind::Bodies))?;
        self.require_provider_compact_floor(
            floors
                .floor(RetentionDataKind::Headers)
                .max(floors.floor(RetentionDataKind::CertifiedCuts)),
        )?;
        let previous = self.read_retention_metadata(genesis)?;
        let generation = previous
            .map(|previous| previous.checkpoint().generation().checked_add(1))
            .unwrap_or(Some(1))
            .ok_or(RetentionSnapshotActivationError::GenerationOverflow)?;
        let checkpoint = RetentionCheckpoint::from_finalized_head(
            self.identity,
            finalized,
            SnapshotAnchor::new(
                finalized.height(),
                finalized.cut_id(),
                finalized.state_root(),
                head_only_commitment(finalized.state_root()),
            )?,
            floors,
            generation,
        )?;
        self.validate_retention_metadata_update_locked(genesis, checkpoint, None)?;
        let mut batch = WriteBatch::default();
        self.stage_retention_metadata_update(&mut batch, checkpoint, None)?;
        self.stage_retention_recovery_proof(&mut batch, &RetentionMetadata::head_only(checkpoint))
            .map_err(RetentionStoreError::Storage)?;
        self.write_sync(batch)
            .map_err(RetentionStoreError::Storage)?;
        Ok(checkpoint)
    }

    #[cfg(test)]
    pub(crate) fn persist_retention_metadata(
        &self,
        genesis: GenesisDescriptor,
        checkpoint: RetentionCheckpoint,
        manifest: StateSnapshotManifest,
    ) -> Result<(), RetentionStoreError> {
        let _guard = self
            .install_lock
            .lock()
            .map_err(|_| RetentionStoreError::LockPoisoned)?;
        if !self.validate_retention_metadata_update_locked(genesis, checkpoint, Some(&manifest))? {
            return Ok(());
        }

        let mut batch = WriteBatch::default();
        self.stage_retention_metadata_update(&mut batch, checkpoint, Some(&manifest))?;
        self.write_sync(batch)?;
        Ok(())
    }

    fn validate_retention_metadata_update_locked(
        &self,
        genesis: GenesisDescriptor,
        checkpoint: RetentionCheckpoint,
        manifest: Option<&StateSnapshotManifest>,
    ) -> Result<bool, RetentionStoreError> {
        let finalized = self.require_retention_genesis(genesis)?;
        let metadata = match manifest {
            Some(manifest) => RetentionMetadata::new(checkpoint, manifest.clone()),
            None => RetentionMetadata::head_only(checkpoint),
        };
        self.validate_retention_metadata(&metadata, genesis, Some(finalized))?;
        if self.read_body_history_floor()? > checkpoint.floors().floor(RetentionDataKind::Bodies) {
            return Err(RetentionStoreError::BodyHistoryFloorBeyondCheckpoint);
        }

        match self.read_retention_metadata(genesis)? {
            Some(previous) => {
                self.validate_retention_metadata(&previous, genesis, None)?;
                if previous == metadata {
                    return Ok(false);
                }
                checkpoint.require_successor_of(previous.checkpoint())?;
            }
            None if checkpoint.generation() != 1 => {
                return Err(RetentionStoreError::FirstGeneration);
            }
            None => {}
        }
        Ok(true)
    }

    fn stage_retention_metadata_update(
        &self,
        batch: &mut WriteBatch,
        checkpoint: RetentionCheckpoint,
        manifest: Option<&StateSnapshotManifest>,
    ) -> Result<(), RetentionStoreError> {
        let retention = self.cf(CF_RETENTION)?;
        self.stage_initial_compact_history_floor(batch)?;
        batch.put_cf(&retention, CHECKPOINT_KEY, checkpoint.encode());
        match manifest {
            Some(manifest) => batch.put_cf(&retention, SNAPSHOT_MANIFEST_KEY, manifest.encode()),
            None => batch.delete_cf(&retention, SNAPSHOT_MANIFEST_KEY),
        }
        batch.delete_cf(&retention, BODY_PRUNING_CURSOR_KEY);
        batch.delete_cf(&retention, RETENTION_RECOVERY_PROOF_KEY);
        self.stage_stale_retention_continuation_delete(
            batch,
            checkpoint.snapshot().manifest_commitment(),
        )?;
        Ok(())
    }

    /// Reloads the current retention boundary only when it still matches durable finality.
    pub fn load_retention_metadata(
        &self,
        genesis: GenesisDescriptor,
    ) -> Result<Option<RetentionMetadata>, RetentionStoreError> {
        let _guard = self
            .install_lock
            .lock()
            .map_err(|_| RetentionStoreError::LockPoisoned)?;
        self.assert_genesis_descriptor(genesis)?;
        let Some(metadata) = self.read_retention_metadata(genesis)? else {
            return Ok(None);
        };
        let finalized = self.require_retention_genesis(genesis)?;
        self.validate_retention_metadata(&metadata, genesis, Some(finalized))?;
        Ok(Some(metadata))
    }
}
