use crate::snapshot_materialize::materialize_snapshot_payload;
use crate::{
    AttendanceError, AvailabilityQueueError, BlockStatusError, CommitteeError, EpochSnapshotError,
    EpochStateError, KeyRegistryError, PosStateError, ProposerPriorityError, QueueError,
    RuleSchedule, SettlementError, SettlementLimitsError, SettlementStateRecordError,
    SnapshotFrameError, SnapshotNamespace, SnapshotRecordError, SnapshotSegment,
    SnapshotStateNodeError, SnapshotStateNodeLimits, StateSnapshotManifest, UtxoMapError,
};
use thiserror::Error;

/// Local resource limits for an isolated semantic snapshot validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SnapshotSemanticLimits {
    state_nodes: SnapshotStateNodeLimits,
    max_encoded_bytes: u64,
    max_map_nodes: usize,
    max_ordered_index_nodes: usize,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum SnapshotSemanticLimitsError {
    #[error("snapshot encoded-byte limit must be nonzero")]
    ZeroEncodedBytes,
    #[error("snapshot map validation limit must be nonzero")]
    ZeroMapNodes,
    #[error("snapshot ordered-index validation limit must be nonzero")]
    ZeroOrderedIndexNodes,
}

#[derive(Debug, Error)]
pub enum SnapshotSemanticError {
    #[error("snapshot encoded bytes exceed the local validation limit")]
    EncodedBytesLimit,
    #[error("snapshot encoded-byte count overflowed")]
    EncodedBytesOverflow,
    #[error("snapshot is missing its required {namespace:?} value")]
    MissingValue { namespace: SnapshotNamespace },
    #[error("snapshot repeats a direct {namespace:?} value")]
    DuplicateValue { namespace: SnapshotNamespace },
    #[error("snapshot committee-member frames do not match epoch snapshots")]
    CommitteeFrames,
    #[error("snapshot has no active epoch committee")]
    ActiveCommittee,
    #[error("snapshot UTXO map does not match its committed value root")]
    UtxoCommitment,
    #[error("snapshot settlement record does not match its committed root")]
    SettlementCommitment,
    #[error("snapshot compute root does not fit the rules of its height")]
    ComputeRoot,
    #[error("snapshot private value frames are not the values its compute root names")]
    PrivateValues,
    #[error("snapshot record rows are not the log its state commits, in order")]
    PrivateRecordLog,
    #[error("snapshot private recovery rows do not match the committed complete logs")]
    PrivateRecovery,
    #[error(
        "snapshot namespace {namespace:?} does not carry its map whole in the order of its walk"
    )]
    WalkedNodes { namespace: SnapshotNamespace },
    #[error("a walked snapshot map fails its checks: {0}")]
    WalkedMap(crate::patricia::MapError),
    #[error(transparent)]
    AnchorChanges(#[from] crate::anchor_changes::AnchorChangeError),
    #[error(transparent)]
    Private(#[from] crate::tsp2::chain::Tsp2ChainStateError),
    #[error(transparent)]
    Records(#[from] SnapshotRecordError),
    #[error(transparent)]
    StateNodes(#[from] SnapshotStateNodeError),
    #[error(transparent)]
    Frame(#[from] SnapshotFrameError),
    #[error(transparent)]
    Utxo(#[from] UtxoMapError),
    #[error(transparent)]
    KeyRegistry(#[from] KeyRegistryError),
    #[error(transparent)]
    Attendance(#[from] AttendanceError),
    #[error(transparent)]
    BlockStatus(#[from] BlockStatusError),
    #[error(transparent)]
    Committee(#[from] CommitteeError),
    #[error(transparent)]
    Pos(#[from] PosStateError),
    #[error(transparent)]
    Epoch(#[from] EpochStateError),
    #[error(transparent)]
    EpochSnapshot(#[from] EpochSnapshotError),
    #[error(transparent)]
    SettlementRecord(#[from] SettlementStateRecordError),
    #[error(transparent)]
    SettlementLimits(#[from] SettlementLimitsError),
    #[error(transparent)]
    Settlement(#[from] SettlementError),
    #[error(transparent)]
    Queue(#[from] QueueError),
    #[error(transparent)]
    AvailabilityQueue(#[from] AvailabilityQueueError),
    #[error(transparent)]
    ProposerPriority(#[from] ProposerPriorityError),
}

impl SnapshotSemanticLimits {
    pub const fn new(
        state_nodes: SnapshotStateNodeLimits,
        max_encoded_bytes: u64,
        max_map_nodes: usize,
        max_ordered_index_nodes: usize,
    ) -> Result<Self, SnapshotSemanticLimitsError> {
        if max_encoded_bytes == 0 {
            return Err(SnapshotSemanticLimitsError::ZeroEncodedBytes);
        }
        if max_map_nodes == 0 {
            return Err(SnapshotSemanticLimitsError::ZeroMapNodes);
        }
        if max_ordered_index_nodes == 0 {
            return Err(SnapshotSemanticLimitsError::ZeroOrderedIndexNodes);
        }
        Ok(Self {
            state_nodes,
            max_encoded_bytes,
            max_map_nodes,
            max_ordered_index_nodes,
        })
    }

    pub const fn state_nodes(self) -> SnapshotStateNodeLimits {
        self.state_nodes
    }

    pub const fn max_encoded_bytes(self) -> u64 {
        self.max_encoded_bytes
    }

    pub const fn max_map_nodes(self) -> usize {
        self.max_map_nodes
    }

    pub const fn max_ordered_index_nodes(self) -> usize {
        self.max_ordered_index_nodes
    }
}

/// Validates a complete snapshot against only the bytes carried by that snapshot.
pub fn validate_snapshot_semantics(
    rules: RuleSchedule,
    manifest: &StateSnapshotManifest,
    segments: &[SnapshotSegment],
    limits: SnapshotSemanticLimits,
) -> Result<(), SnapshotSemanticError> {
    materialize_snapshot_payload(rules, manifest, segments, limits).map(|_| ())
}

#[cfg(test)]
#[path = "tests/snapshot_semantic.rs"]
mod tests;
