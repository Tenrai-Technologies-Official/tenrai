use tenrai_traidag::{
    BootstrapContinuationLimits, BootstrapContinuationLimitsError, MAX_SNAPSHOT_SEGMENT_BYTES,
    MAX_SNAPSHOT_SEGMENTS, SNAPSHOT_FRAME_HEADER_BYTES, SnapshotSemanticLimits,
    SnapshotSemanticLimitsError, SnapshotStateNodeLimits, SnapshotStateNodeLimitsError,
};
use tenrai_traidag_storage::{
    BodyPruningLimits, BodyPruningLimitsError, BootstrapBundlePackageLimits,
    BootstrapBundlePackageLimitsError, RetentionLimits, SnapshotRestoreLimits,
    SnapshotRestoreLimitsError,
};
use thiserror::Error;

const MEBIBYTE: usize = 1024 * 1024;
// Bound the package by its segment count and size. Download one segment at
// a time, enforce disk pressure limits and verify the package before use.
const SNAPSHOT_BYTES: u64 = MAX_SNAPSHOT_SEGMENTS as u64 * MAX_SNAPSHOT_SEGMENT_BYTES as u64;
// Every node takes a frame header and at least a byte.
const SNAPSHOT_STATE_NODES: usize =
    (SNAPSHOT_BYTES / (SNAPSHOT_FRAME_HEADER_BYTES as u64 + 1)) as usize;
const SNAPSHOT_MAP_NODES: usize = SNAPSHOT_STATE_NODES;
// Pending exits, ready anchors and their members follow the consensus limits on positions and
// open anchors, far below this; these walks keep their ids in memory.
const SNAPSHOT_ORDERED_INDEX_NODES: usize = 524_288;
const CONTINUATION_KEY_BYTES: usize = 48;
const CONTINUATION_VALUE_BYTES: usize = 8 * MEBIBYTE;
// Bound the in-memory continuation: recent cuts, DAA records, stake nodes and
// queued work. Anchor changes are stored in the on-disk segments.
const RETENTION_CONTINUATION_RECORDS: u32 = 1 << 23;
const RETENTION_CONTINUATION_BYTES: u64 = 1024 * MEBIBYTE as u64;
// A manifest takes up to 110 MiB.
const PACKAGE_BYTES: u64 = RETENTION_CONTINUATION_BYTES + SNAPSHOT_BYTES + 128 * MEBIBYTE as u64;
// These batches share the cut installation lock.
const PRUNING_CUT_RECORDS: usize = 4;
const PRUNING_WORK_IDS: usize = 512;

/// Local ceilings for snapshot and retention work.
#[derive(Debug, Error)]
pub(crate) enum SnapshotLimitsError {
    #[error(transparent)]
    StateNodes(#[from] SnapshotStateNodeLimitsError),
    #[error(transparent)]
    Semantic(#[from] SnapshotSemanticLimitsError),
    #[error(transparent)]
    Export(#[from] tenrai_traidag_storage::SnapshotArtifactStoreError),
    #[error(transparent)]
    Restore(#[from] SnapshotRestoreLimitsError),
    #[error(transparent)]
    Continuation(#[from] BootstrapContinuationLimitsError),
    #[error(transparent)]
    Package(#[from] BootstrapBundlePackageLimitsError),
    #[error(transparent)]
    Pruning(#[from] BodyPruningLimitsError),
}

pub(crate) fn snapshot_semantic_limits() -> Result<SnapshotSemanticLimits, SnapshotLimitsError> {
    Ok(SnapshotSemanticLimits::new(
        SnapshotStateNodeLimits::new(SNAPSHOT_STATE_NODES, SNAPSHOT_BYTES as usize)?,
        SNAPSHOT_BYTES,
        SNAPSHOT_MAP_NODES,
        SNAPSHOT_ORDERED_INDEX_NODES,
    )?)
}

pub(crate) fn retention_continuation_limits()
-> Result<BootstrapContinuationLimits, SnapshotLimitsError> {
    Ok(BootstrapContinuationLimits::new(
        RETENTION_CONTINUATION_RECORDS,
        CONTINUATION_KEY_BYTES,
        CONTINUATION_VALUE_BYTES,
        RETENTION_CONTINUATION_BYTES,
    )?)
}

pub(crate) fn bootstrap_package_limits() -> Result<BootstrapBundlePackageLimits, SnapshotLimitsError>
{
    Ok(BootstrapBundlePackageLimits::new(
        SnapshotRestoreLimits::new(MAX_SNAPSHOT_SEGMENTS, SNAPSHOT_BYTES)?,
        retention_continuation_limits()?,
        PACKAGE_BYTES,
    )?)
}

pub(crate) fn body_pruning_limits() -> Result<BodyPruningLimits, SnapshotLimitsError> {
    Ok(BodyPruningLimits::new(
        PRUNING_CUT_RECORDS,
        PRUNING_WORK_IDS,
    )?)
}

pub(crate) fn retention_limits() -> Result<RetentionLimits, SnapshotLimitsError> {
    Ok(RetentionLimits {
        pruning: body_pruning_limits()?,
        kept_height: None,
        keep_private_rows: true,
        compact_history_days: None,
    })
}

#[cfg(test)]
#[path = "../tests/recovery/snapshot_limits.rs"]
mod tests;
