use crate::chain::bootstrap::{AutomaticSnapshotRecoveryTarget, ChainStore, ChainStoreError};
use crate::chain::engine::CutEngine;
use crate::chain::engine::tests::{TEST_MINER_TAG, directory, manifest, seats};
use crate::chain::recovery_journal::RecoveryJournal;
use crate::chain::snapshot_slot::{self, RecoveredSlot, SLOT_ID_BYTES};
use crate::chain::work_pool::WorkPoolError;
use crate::{NodeHost, SnapshotSlotError, StorageConfig};
use std::sync::Arc;
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    BootstrapContinuationLimits, BootstrapContinuationRecordKind, FinalizedAnchorDescriptor,
    FinalizedHead, ParentSet, RewardLock, SnapshotSemanticLimits, SnapshotStateNodeLimits,
    TrustedFinalizedCheckpoint, WorkBody, WorkHeader, tag_extranonce,
};
use tenrai_traidag_storage::{
    BodyPruningLimits, BootstrapBundlePackageLimits, BootstrapBundlePackageMetadata,
    FinalizedStateLocator, LocalMaskedBootstrapBundlePackageStaging, PruningPolicy,
    RetentionDataKind, RetentionFloors, RetentionLimits, SnapshotActivationError,
    SnapshotArtifactStoreError, SnapshotExportLimits, SnapshotRestoreLimits,
};

#[path = "snapshot_recovery/recovery.rs"]
mod recovery;
pub(crate) use recovery::*;
#[path = "snapshot_recovery/anchor_changes.rs"]
mod anchor_changes;
#[path = "snapshot_recovery/rolling.rs"]
mod rolling;

fn semantic_limits() -> SnapshotSemanticLimits {
    SnapshotSemanticLimits::new(
        SnapshotStateNodeLimits::new(524_288, 256 * 1024 * 1024).unwrap(),
        256 * 1024 * 1024,
        524_288,
        524_288,
    )
    .unwrap()
}

fn export_limits() -> SnapshotExportLimits {
    SnapshotExportLimits::new(1, 256 * 1024 * 1024, 256 * 1024 * 1024, semantic_limits()).unwrap()
}

fn continuation_limits() -> BootstrapContinuationLimits {
    BootstrapContinuationLimits::new(64, 48, 8 * 1024 * 1024, 16 * 1024 * 1024).unwrap()
}
