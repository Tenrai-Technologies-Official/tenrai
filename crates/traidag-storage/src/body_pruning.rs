use crate::{
    CutExecutionRecord, CutExecutionRecordError, RetentionCheckpoint, RetentionCheckpointError,
    RetentionDataKind, StoreIdentity,
};
use tenrai_primitives::Hash384;
use tenrai_traidag::{CutCommitment, DecodedFinalizedHeadRecord};
use thiserror::Error;

pub const MAX_BODY_PRUNING_CUTS_PER_BATCH: usize = 64;
pub const MAX_BODY_PRUNING_WORK_IDS_PER_BATCH: usize = 4_096;
pub(crate) const BODY_PRUNING_CURSOR_BYTES: usize = 112;

/// A Work-body key selected for deletion by the storage executor.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct WorkBodyKey(Hash384);

/// One cut execution set checked against its finalized commitment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FinalizedCutExecution {
    height: u64,
    cut_id: Hash384,
    work_ids: Vec<WorkBodyKey>,
}

/// A durable point after which a caller resumes a pruning scan.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BodyPruningCursor {
    checkpoint_generation: u64,
    finalized_head_cut_id: Hash384,
    height: u64,
    cut_id: Hash384,
}

/// Resource limits for one logical pruning batch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BodyPruningLimits {
    maximum_cut_records: usize,
    maximum_work_ids: usize,
}

/// A bounded, deterministic body-pruning decision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BodyPruningPlan {
    identity: StoreIdentity,
    finalized: DecodedFinalizedHeadRecord,
    checkpoint: RetentionCheckpoint,
    previous_cursor: Option<BodyPruningCursor>,
    selected_sources: Vec<FinalizedCutExecution>,
    work_body_keys: Vec<WorkBodyKey>,
    resume_after: Option<BodyPruningCursor>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum FinalizedCutExecutionError {
    #[error(transparent)]
    Record(#[from] CutExecutionRecordError),
    #[error("a genesis cut execution is not a body-pruning source")]
    GenesisHeight,
    #[error("a cut execution contains a zero Work identifier")]
    ZeroWorkId,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum BodyPruningLimitsError {
    #[error(
        "body-pruning cut-record limit must be between 1 and {MAX_BODY_PRUNING_CUTS_PER_BATCH}"
    )]
    CutRecordLimit,
    #[error(
        "body-pruning Work-ID limit must be between 1 and {MAX_BODY_PRUNING_WORK_IDS_PER_BATCH}"
    )]
    WorkIdLimit,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum BodyPruningError {
    #[error("retention checkpoint does not match this store identity: {0}")]
    CheckpointIdentity(RetentionCheckpointError),
    #[error("retention checkpoint does not match the durable finalized head: {0}")]
    CheckpointHead(RetentionCheckpointError),
    #[error("retention checkpoint has no durable snapshot boundary for body pruning")]
    CheckpointNotReady,
    #[error("too many finalized cut execution records were supplied for one pruning batch")]
    SourceLimit,
    #[error("finalized cut execution records are not in canonical height/ID order")]
    SourceOrder,
    #[error("a cut execution source is beyond the durable finalized head")]
    SourceBeyondFinalizedHead,
    #[error("a cut execution source conflicts with the durable finalized head")]
    SourceHeadConflict,
    #[error("a Work body appears in more than one finalized cut execution record")]
    DuplicateWorkId,
    #[error("the supplied pruning cursor belongs to a different retention checkpoint")]
    CursorCheckpointMismatch,
    #[error("one finalized cut execution record exceeds the configured Work-ID batch limit")]
    CutExceedsWorkIdLimit,
}

impl WorkBodyKey {
    pub const fn work_id(self) -> Hash384 {
        self.0
    }

    pub const fn as_bytes(&self) -> &[u8; 48] {
        self.0.as_bytes()
    }
}

impl FinalizedCutExecution {
    /// Builds a source only after its record agrees with the finalized cut.
    pub fn verify(
        record: CutExecutionRecord,
        finalized: DecodedFinalizedHeadRecord,
        cut: CutCommitment,
        maximum_work_ids: u32,
    ) -> Result<Self, FinalizedCutExecutionError> {
        record.require_finalized_cut(finalized, cut, maximum_work_ids)?;
        if record.finalized_height() == 0 {
            return Err(FinalizedCutExecutionError::GenesisHeight);
        }

        let mut work_ids = Vec::with_capacity(record.work_ids().len());
        for work_id in record.work_ids() {
            if *work_id == Hash384::ZERO {
                return Err(FinalizedCutExecutionError::ZeroWorkId);
            }
            work_ids.push(WorkBodyKey(*work_id));
        }
        Ok(Self {
            height: record.finalized_height(),
            cut_id: record.finalized_cut_id(),
            work_ids,
        })
    }

    pub const fn height(&self) -> u64 {
        self.height
    }

    pub const fn cut_id(&self) -> Hash384 {
        self.cut_id
    }

    pub fn work_ids(&self) -> &[WorkBodyKey] {
        &self.work_ids
    }

    fn position(&self) -> (u64, Hash384) {
        (self.height, self.cut_id)
    }
}

impl BodyPruningCursor {
    pub const fn checkpoint_generation(self) -> u64 {
        self.checkpoint_generation
    }

    pub const fn finalized_head_cut_id(self) -> Hash384 {
        self.finalized_head_cut_id
    }

    pub const fn height(self) -> u64 {
        self.height
    }

    pub const fn cut_id(self) -> Hash384 {
        self.cut_id
    }

    fn position(self) -> (u64, Hash384) {
        (self.height, self.cut_id)
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; BODY_PRUNING_CURSOR_BYTES] = bytes.try_into().ok()?;
        let checkpoint_generation = u64::from_be_bytes(bytes[0..8].try_into().ok()?);
        if checkpoint_generation == 0 {
            return None;
        }
        Some(Self {
            checkpoint_generation,
            finalized_head_cut_id: Hash384(bytes[8..56].try_into().ok()?),
            height: u64::from_be_bytes(bytes[56..64].try_into().ok()?),
            cut_id: Hash384(bytes[64..112].try_into().ok()?),
        })
    }

    pub(crate) fn encode(self) -> [u8; BODY_PRUNING_CURSOR_BYTES] {
        let mut bytes = [0_u8; BODY_PRUNING_CURSOR_BYTES];
        bytes[0..8].copy_from_slice(&self.checkpoint_generation.to_be_bytes());
        bytes[8..56].copy_from_slice(self.finalized_head_cut_id.as_bytes());
        bytes[56..64].copy_from_slice(&self.height.to_be_bytes());
        bytes[64..112].copy_from_slice(self.cut_id.as_bytes());
        bytes
    }
}

impl BodyPruningLimits {
    pub fn new(
        maximum_cut_records: usize,
        maximum_work_ids: usize,
    ) -> Result<Self, BodyPruningLimitsError> {
        if maximum_cut_records == 0 || maximum_cut_records > MAX_BODY_PRUNING_CUTS_PER_BATCH {
            return Err(BodyPruningLimitsError::CutRecordLimit);
        }
        if maximum_work_ids == 0 || maximum_work_ids > MAX_BODY_PRUNING_WORK_IDS_PER_BATCH {
            return Err(BodyPruningLimitsError::WorkIdLimit);
        }
        Ok(Self {
            maximum_cut_records,
            maximum_work_ids,
        })
    }

    pub const fn maximum_cut_records(self) -> usize {
        self.maximum_cut_records
    }

    pub const fn maximum_work_ids(self) -> usize {
        self.maximum_work_ids
    }
}

impl BodyPruningPlan {
    pub fn work_body_keys(&self) -> &[WorkBodyKey] {
        &self.work_body_keys
    }

    pub const fn resume_after(&self) -> Option<BodyPruningCursor> {
        self.resume_after
    }

    pub(crate) const fn identity(&self) -> StoreIdentity {
        self.identity
    }

    pub(crate) const fn finalized(&self) -> DecodedFinalizedHeadRecord {
        self.finalized
    }

    pub(crate) const fn checkpoint(&self) -> RetentionCheckpoint {
        self.checkpoint
    }

    pub(crate) const fn previous_cursor(&self) -> Option<BodyPruningCursor> {
        self.previous_cursor
    }

    pub(crate) fn selected_sources(&self) -> &[FinalizedCutExecution] {
        &self.selected_sources
    }
}

/// Selects Work bodies strictly older than the retained body floor.
pub fn plan_body_pruning(
    identity: StoreIdentity,
    finalized: DecodedFinalizedHeadRecord,
    checkpoint: RetentionCheckpoint,
    sources: &[FinalizedCutExecution],
    resume_after: Option<BodyPruningCursor>,
    limits: BodyPruningLimits,
) -> Result<BodyPruningPlan, BodyPruningError> {
    checkpoint
        .require_identity(identity)
        .map_err(BodyPruningError::CheckpointIdentity)?;
    checkpoint
        .require_not_after_finalized_head(finalized)
        .map_err(BodyPruningError::CheckpointHead)?;
    if !checkpoint.ready_to_prune() {
        return Err(BodyPruningError::CheckpointNotReady);
    }
    if sources.len() > limits.maximum_cut_records() {
        return Err(BodyPruningError::SourceLimit);
    }
    let previous_cursor = resume_after;
    if resume_after.is_some_and(|cursor| {
        cursor.checkpoint_generation != checkpoint.generation()
            || cursor.finalized_head_cut_id != checkpoint.finalized_cut_id()
    }) {
        return Err(BodyPruningError::CursorCheckpointMismatch);
    }

    validate_sources(sources, finalized)?;
    let prune_before = checkpoint.floors().floor(RetentionDataKind::Bodies);
    let cursor_position = resume_after.map(BodyPruningCursor::position);
    let mut selected_sources = Vec::new();
    let mut work_body_keys = Vec::new();
    let mut last_processed = resume_after;

    for source in sources {
        if cursor_position.is_some_and(|cursor| source.position() <= cursor) {
            continue;
        }
        if source.height() >= prune_before {
            break;
        }
        let next_len = work_body_keys
            .len()
            .checked_add(source.work_ids().len())
            .expect("bounded body-pruning batch length");
        if next_len > limits.maximum_work_ids() {
            if work_body_keys.is_empty() {
                return Err(BodyPruningError::CutExceedsWorkIdLimit);
            }
            break;
        }
        work_body_keys.extend_from_slice(source.work_ids());
        selected_sources.push(source.clone());
        last_processed = Some(BodyPruningCursor {
            checkpoint_generation: checkpoint.generation(),
            finalized_head_cut_id: checkpoint.finalized_cut_id(),
            height: source.height(),
            cut_id: source.cut_id(),
        });
    }

    Ok(BodyPruningPlan {
        identity,
        finalized,
        checkpoint,
        previous_cursor,
        selected_sources,
        work_body_keys,
        resume_after: last_processed,
    })
}

fn validate_sources(
    sources: &[FinalizedCutExecution],
    finalized: DecodedFinalizedHeadRecord,
) -> Result<(), BodyPruningError> {
    let mut previous = None;
    let mut seen_work_ids = std::collections::BTreeSet::new();
    for source in sources {
        if previous.is_some_and(|position| source.position() <= position) {
            return Err(BodyPruningError::SourceOrder);
        }
        if source.height() > finalized.height() {
            return Err(BodyPruningError::SourceBeyondFinalizedHead);
        }
        if source.height() == finalized.height() && source.cut_id() != finalized.cut_id() {
            return Err(BodyPruningError::SourceHeadConflict);
        }
        for work_id in source.work_ids() {
            if !seen_work_ids.insert(work_id.work_id()) {
                return Err(BodyPruningError::DuplicateWorkId);
            }
        }
        previous = Some(source.position());
    }
    Ok(())
}
