use super::{
    StoreError, TraiDagStore,
    archive_checkpoint::ARCHIVE_VERIFICATION_CHECKPOINT_KEY,
    compact_history::CompactWorkSource,
    retention::{BODY_HISTORY_FLOOR_KEY, BODY_PRUNING_CURSOR_KEY, RetentionMetadata},
    schema::{
        CF_CUT, CF_CUT_EXECUTION, CF_CUT_HEIGHT, CF_RETENTION, CF_VERIFIED_FINALITY, CF_WORK_BODY,
    },
};
use crate::{
    BodyPruningCursor, BodyPruningError, BodyPruningLimits, BodyPruningPlan, CutExecutionRecord,
    CutExecutionRecordError, FinalizedCutExecution, FinalizedCutExecutionError,
    MAX_CUT_EXECUTION_WORK_IDS, RetentionCheckpoint, RetentionDataKind, RetentionStoreError,
    WorkBodyKey, plan_body_pruning,
};
use rocksdb::{ReadOptions, WriteBatch};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tenrai_traidag::{
    CUT_COMMITMENT_BYTES, CutCommitment, DecodedFinalizedHeadRecord, FinalizedHead,
    GenesisDescriptor, RuleSchedule,
};
use thiserror::Error;

/// Result of one durable body-pruning batch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BodyPruningApply {
    applied_work_bodies: usize,
    resume_after: Option<BodyPruningCursor>,
}

pub(super) struct PreparedBodyPruningHistory<'a> {
    store: &'a TraiDagStore,
    plan: &'a BodyPruningPlan,
    body_floor: u64,
    compact_floor: u64,
    batch: WriteBatch,
    sources: Vec<CompactWorkSource>,
    elapsed: Duration,
}

#[derive(Debug, Error)]
pub enum BodyPruningStoreError {
    #[error(transparent)]
    Compact(#[from] super::CompactHistoryError),
    #[error("body-pruning storage lock was poisoned")]
    LockPoisoned,
    #[error(transparent)]
    Storage(#[from] StoreError),
    #[error(transparent)]
    Retention(#[from] RetentionStoreError),
    #[error(transparent)]
    Planning(#[from] BodyPruningError),
    #[error("body pruning requires durable retention metadata")]
    RetentionMetadataMissing,
    #[error("body pruning requires a current snapshot recovery proof")]
    SnapshotRecoveryUnverified,
    #[error("body-pruning plan belongs to another store identity")]
    PlanIdentityMismatch,
    #[error("body-pruning plan is stale for the durable finalized head")]
    PlanFinalizedHeadMismatch,
    #[error("body-pruning plan is stale for the durable retention checkpoint")]
    PlanCheckpointMismatch,
    #[error("retained-history floors changed while preparing body pruning")]
    PlanFloorMismatch,
    #[error("stored body-pruning cursor is malformed")]
    CursorMalformed,
    #[error("stored body-pruning cursor belongs to another retention checkpoint")]
    CursorCheckpointMismatch,
    #[error("stored body-pruning cursor does not match the plan boundary")]
    CursorPlanMismatch,
    #[error("body pruning has not reached the active retention boundary")]
    PruningIncomplete,
    #[error("body-pruning completion cursor does not match durable execution")]
    CompletionCursorMismatch,
    #[error("body-pruning plan selects Work bodies without a completion cursor")]
    PlanCompletionMissing,
    #[error("body-pruning cursor cannot advance the retained-history floor")]
    HistoryFloorOverflow,
    #[error("body-pruning plan regresses durable history progress")]
    HistoryFloorRegression,
    #[error("body-pruning plan does not match its selected source records")]
    PlanSelectionMismatch,
    #[error("a selected source has no durable height index")]
    SourceHeightMissing,
    #[error("a selected source conflicts with the durable height index")]
    SourceHeightMismatch,
    #[error("a selected source has no durable certified-cut record")]
    SourceCutMissing,
    #[error("a selected source has a malformed durable cut commitment")]
    SourceCutMalformed,
    #[error("a selected source conflicts with its durable cut commitment")]
    SourceCutMismatch,
    #[error("a selected source has no durable finality marker")]
    SourceFinalityMissing,
    #[error("a selected source has a malformed durable finality marker")]
    SourceFinalityMalformed,
    #[error("a selected source conflicts with its durable finality marker")]
    SourceFinalityMismatch,
    #[error("a selected source has no durable execution record")]
    SourceExecutionMissing,
    #[error("a selected source conflicts with its durable execution record")]
    SourceExecutionMismatch,
    #[error("a selected source execution record is invalid: {0}")]
    SourceExecution(#[from] CutExecutionRecordError),
    #[error("a selected source cannot be reconstructed: {0}")]
    Source(#[from] FinalizedCutExecutionError),
}

impl BodyPruningApply {
    pub const fn applied_work_bodies(self) -> usize {
        self.applied_work_bodies
    }

    pub const fn resume_after(self) -> Option<BodyPruningCursor> {
        self.resume_after
    }
}

impl TraiDagStore {
    /// Builds the next local body-pruning batch from finalized storage only.
    pub(crate) fn plan_next_body_pruning(
        &self,
        genesis: GenesisDescriptor,
        limits: BodyPruningLimits,
    ) -> Result<Option<BodyPruningPlan>, BodyPruningStoreError> {
        self.step_aside_for_cuts();
        let _guard = self
            .install_lock
            .lock()
            .map_err(|_| BodyPruningStoreError::LockPoisoned)?;
        let (finalized, metadata) = self.require_body_pruning_context(genesis)?;
        self.require_snapshot_recovery_proof(&metadata)?;
        let checkpoint = metadata.checkpoint();
        let cursor = self.read_body_pruning_cursor()?;
        self.require_cursor_checkpoint(cursor, checkpoint)?;
        let applied_floor = self.read_body_history_floor()?;
        let floor = checkpoint.floors().floor(RetentionDataKind::Bodies);
        self.require_provider_floor(floor)?;
        if applied_floor > floor {
            return Err(BodyPruningStoreError::Retention(
                RetentionStoreError::BodyHistoryFloorBeyondCheckpoint,
            ));
        }
        if applied_floor == floor {
            return Ok(None);
        }
        let first = cursor
            .map(BodyPruningCursor::height)
            .and_then(|height| height.checked_add(1))
            .unwrap_or(applied_floor)
            .max(applied_floor)
            .max(1);
        if first >= floor {
            return Ok(None);
        }

        let mut sources = Vec::with_capacity(limits.maximum_cut_records());
        let mut height = first;
        while height < floor && sources.len() < limits.maximum_cut_records() {
            sources.push(self.load_finalized_pruning_source(height, finalized)?);
            height = height
                .checked_add(1)
                .ok_or(BodyPruningStoreError::SourceHeightMismatch)?;
        }
        Ok(Some(plan_body_pruning(
            self.identity,
            finalized,
            checkpoint,
            &sources,
            cursor,
            limits,
        )?))
    }

    /// Loads the durable body-pruning cursor for the active retention boundary.
    pub fn load_body_pruning_cursor(
        &self,
        genesis: GenesisDescriptor,
    ) -> Result<Option<BodyPruningCursor>, BodyPruningStoreError> {
        let _guard = self
            .install_lock
            .lock()
            .map_err(|_| BodyPruningStoreError::LockPoisoned)?;
        let (_, metadata) = self.require_body_pruning_context(genesis)?;
        let cursor = self.read_body_pruning_cursor()?;
        self.require_cursor_checkpoint(cursor, metadata.checkpoint())?;
        Ok(cursor)
    }

    /// Records completion of body pruning when cut storage is available.
    pub(crate) fn complete_body_pruning(
        &self,
        genesis: GenesisDescriptor,
    ) -> Result<Option<u64>, BodyPruningStoreError> {
        let Some(_guard) = self
            .try_history_retirement_lock()
            .map_err(|_| BodyPruningStoreError::LockPoisoned)?
        else {
            return Ok(None);
        };
        let (finalized, metadata) = self.require_body_pruning_context(genesis)?;
        self.require_snapshot_recovery_proof(&metadata)?;
        let checkpoint = metadata.checkpoint();
        if !checkpoint.ready_to_prune() {
            return Err(BodyPruningStoreError::Planning(
                BodyPruningError::CheckpointNotReady,
            ));
        }
        let floor = checkpoint.floors().floor(RetentionDataKind::Bodies);
        let applied_floor = self.read_body_history_floor()?;
        self.require_provider_floor(floor)?;
        if applied_floor > floor {
            return Err(BodyPruningStoreError::Retention(
                RetentionStoreError::BodyHistoryFloorBeyondCheckpoint,
            ));
        }
        let cursor = self.read_body_pruning_cursor()?;
        if applied_floor == floor && cursor.is_none() {
            return Ok(Some(floor));
        }
        if floor > 1 {
            let cursor = cursor.ok_or(BodyPruningStoreError::PruningIncomplete)?;
            self.require_cursor_checkpoint(Some(cursor), checkpoint)?;
            if cursor.height().checked_add(1) != Some(floor) {
                return Err(BodyPruningStoreError::PruningIncomplete);
            }
            let source = self.load_finalized_pruning_source(cursor.height(), finalized)?;
            if source.cut_id() != cursor.cut_id() {
                return Err(BodyPruningStoreError::CompletionCursorMismatch);
            }
        } else if cursor.is_some() {
            return Err(BodyPruningStoreError::PruningIncomplete);
        }

        let retention = self.cf(CF_RETENTION)?;
        let mut batch = WriteBatch::default();
        self.stage_initial_compact_history_floor(&mut batch)?;
        if applied_floor < floor {
            batch.put_cf(&retention, BODY_HISTORY_FLOOR_KEY, floor.to_be_bytes());
        }
        batch.delete_cf(&retention, BODY_PRUNING_CURSOR_KEY);
        batch.delete_cf(
            &self.cf(super::schema::CF_META)?,
            ARCHIVE_VERIFICATION_CHECKPOINT_KEY,
        );
        if self.cut_store_busy() || !self.try_write_unsynced(batch)? {
            return Ok(None);
        }
        Ok(Some(floor))
    }

    #[cfg(test)]
    pub(crate) fn apply_body_pruning(
        &self,
        genesis: GenesisDescriptor,
        plan: &BodyPruningPlan,
    ) -> Result<BodyPruningApply, BodyPruningStoreError> {
        self.apply_body_pruning_inner(genesis, plan, None, false)
            .map(|applied| applied.expect("explicit body pruning does not defer"))
    }

    #[cfg(test)]
    pub(crate) fn apply_body_pruning_with_history(
        &self,
        genesis: GenesisDescriptor,
        plan: &BodyPruningPlan,
        rules: RuleSchedule,
    ) -> Result<BodyPruningApply, BodyPruningStoreError> {
        self.apply_prepared_body_pruning(
            genesis,
            plan,
            self.prepare_body_pruning_history(plan, rules),
        )
    }

    pub(super) fn prepare_body_pruning_history<'a>(
        &'a self,
        plan: &'a BodyPruningPlan,
        rules: RuleSchedule,
    ) -> Result<PreparedBodyPruningHistory<'a>, BodyPruningStoreError> {
        let started = Instant::now();
        let view = self.read_view();
        let mut reads = ReadOptions::default();
        view.apply(&mut reads);
        let body_floor = self.read_body_history_floor_with(&reads)?;
        let compact_floor = self.read_compact_history_floor_with(&reads)?;
        let mut batch = WriteBatch::default();
        let ids: Vec<_> = plan
            .selected_sources()
            .iter()
            .filter(|source| source.height() >= compact_floor)
            .flat_map(|source| source.work_ids().iter().map(|key| key.work_id()))
            .collect();
        let sources = self.stage_compact_work_batch(&mut batch, rules, &ids, &reads)?;
        Ok(PreparedBodyPruningHistory {
            store: self,
            plan,
            body_floor,
            compact_floor,
            batch,
            sources,
            elapsed: started.elapsed(),
        })
    }

    #[cfg(test)]
    pub(super) fn apply_prepared_body_pruning(
        &self,
        genesis: GenesisDescriptor,
        plan: &BodyPruningPlan,
        prepared: Result<PreparedBodyPruningHistory<'_>, BodyPruningStoreError>,
    ) -> Result<BodyPruningApply, BodyPruningStoreError> {
        self.apply_body_pruning_inner(genesis, plan, Some(prepared), false)
            .map(|applied| applied.expect("explicit body pruning does not defer"))
    }

    pub(super) fn try_apply_prepared_body_pruning(
        &self,
        genesis: GenesisDescriptor,
        plan: &BodyPruningPlan,
        prepared: Result<PreparedBodyPruningHistory<'_>, BodyPruningStoreError>,
    ) -> Result<Option<BodyPruningApply>, BodyPruningStoreError> {
        self.apply_body_pruning_inner(genesis, plan, Some(prepared), true)
    }

    fn apply_body_pruning_inner(
        &self,
        genesis: GenesisDescriptor,
        plan: &BodyPruningPlan,
        prepared: Option<Result<PreparedBodyPruningHistory<'_>, BodyPruningStoreError>>,
        defer: bool,
    ) -> Result<Option<BodyPruningApply>, BodyPruningStoreError> {
        let keeps_compact_history = prepared.is_some();
        let guard = if defer {
            let Some(guard) = self
                .try_history_retirement_lock()
                .map_err(|_| BodyPruningStoreError::LockPoisoned)?
            else {
                return Ok(None);
            };
            guard
        } else {
            self.step_aside_for_cuts();
            self.install_lock
                .lock()
                .map_err(|_| BodyPruningStoreError::LockPoisoned)?
        };
        let started = Instant::now();
        let (finalized, metadata) = self.require_body_pruning_context(genesis)?;
        self.require_plan_context(
            genesis,
            plan,
            finalized,
            metadata.checkpoint(),
            keeps_compact_history,
        )?;
        self.require_provider_floor(
            metadata
                .checkpoint()
                .floors()
                .floor(RetentionDataKind::Bodies),
        )?;
        self.verify_plan_sources(plan, finalized)?;

        let cursor = self.read_body_pruning_cursor()?;
        self.require_cursor_checkpoint(cursor, metadata.checkpoint())?;
        let completion = plan.resume_after();
        if cursor == completion {
            return Ok(Some(BodyPruningApply {
                applied_work_bodies: 0,
                resume_after: completion,
            }));
        }
        if cursor != plan.previous_cursor() {
            return Err(BodyPruningStoreError::CursorPlanMismatch);
        }
        self.require_snapshot_recovery_proof(&metadata)?;
        if !plan.work_body_keys().is_empty() && completion.is_none() {
            return Err(BodyPruningStoreError::PlanCompletionMissing);
        }

        let target_floor = metadata
            .checkpoint()
            .floors()
            .floor(RetentionDataKind::Bodies);
        let applied_floor = self.read_body_history_floor()?;
        if applied_floor > target_floor {
            return Err(BodyPruningStoreError::Retention(
                RetentionStoreError::BodyHistoryFloorBeyondCheckpoint,
            ));
        }
        let next_floor = match completion {
            Some(cursor) => cursor
                .height()
                .checked_add(1)
                .ok_or(BodyPruningStoreError::HistoryFloorOverflow)?,
            None => applied_floor,
        };
        if next_floor < applied_floor {
            return Err(BodyPruningStoreError::HistoryFloorRegression);
        }
        if next_floor > target_floor {
            return Err(BodyPruningStoreError::Retention(
                RetentionStoreError::BodyHistoryFloorBeyondCheckpoint,
            ));
        }

        let work_body = self.cf(CF_WORK_BODY)?;
        let retention = self.cf(CF_RETENTION)?;
        let (mut batch, projection_time) = match prepared {
            Some(prepared) => {
                let prepared = prepared?;
                if !Arc::ptr_eq(&self.db, &prepared.store.db) || prepared.plan != plan {
                    return Err(BodyPruningStoreError::PlanIdentityMismatch);
                }
                if prepared.body_floor != applied_floor
                    || prepared.compact_floor != self.read_compact_history_floor()?
                {
                    return Err(BodyPruningStoreError::PlanFloorMismatch);
                }
                self.verify_compact_work_sources(&prepared.sources)?;
                (prepared.batch, prepared.elapsed)
            }
            None => (WriteBatch::default(), Duration::ZERO),
        };
        self.stage_initial_compact_history_floor(&mut batch)?;
        if !keeps_compact_history {
            self.stage_compact_history_floor(&mut batch, next_floor)?;
        }
        for key in plan.work_body_keys() {
            batch.delete_cf(&work_body, key.as_bytes());
        }
        match completion {
            Some(cursor) => batch.put_cf(&retention, BODY_PRUNING_CURSOR_KEY, cursor.encode()),
            None => batch.delete_cf(&retention, BODY_PRUNING_CURSOR_KEY),
        }
        if next_floor > applied_floor {
            batch.put_cf(&retention, BODY_HISTORY_FLOOR_KEY, next_floor.to_be_bytes());
        }
        batch.delete_cf(
            &self.cf(super::schema::CF_META)?,
            ARCHIVE_VERIFICATION_CHECKPOINT_KEY,
        );
        let prepare = started.elapsed();
        if defer {
            if self.cut_store_busy() || !self.try_write_unsynced(batch)? {
                return Ok(None);
            }
        } else {
            self.write_sync(batch)?;
        }
        let elapsed = started.elapsed();
        drop(guard);
        if elapsed >= Duration::from_millis(250) {
            tracing::warn!(
                height = finalized.height(),
                cut_records = plan.selected_sources().len(),
                work_bodies = plan.work_body_keys().len(),
                projection_ms = projection_time.as_millis(),
                prepare_ms = prepare.as_millis(),
                write_ms = elapsed.saturating_sub(prepare).as_millis(),
                "body pruning batch was slow"
            );
        }

        Ok(Some(BodyPruningApply {
            applied_work_bodies: plan.work_body_keys().len(),
            resume_after: completion,
        }))
    }

    pub(super) fn require_body_pruning_context(
        &self,
        genesis: GenesisDescriptor,
    ) -> Result<(DecodedFinalizedHeadRecord, RetentionMetadata), BodyPruningStoreError> {
        self.assert_genesis_descriptor(genesis)?;
        let metadata = self
            .read_retention_metadata(genesis)?
            .ok_or(BodyPruningStoreError::RetentionMetadataMissing)?;
        let finalized = self.require_retention_genesis(genesis)?;
        self.validate_retention_metadata(&metadata, genesis, Some(finalized))?;
        Ok((finalized, metadata))
    }

    pub(super) fn require_snapshot_recovery_proof(
        &self,
        metadata: &RetentionMetadata,
    ) -> Result<(), BodyPruningStoreError> {
        if self.has_retention_recovery_proof(metadata)? {
            Ok(())
        } else {
            Err(BodyPruningStoreError::SnapshotRecoveryUnverified)
        }
    }

    fn require_plan_context(
        &self,
        genesis: GenesisDescriptor,
        plan: &BodyPruningPlan,
        finalized: DecodedFinalizedHeadRecord,
        checkpoint: RetentionCheckpoint,
        allow_head_advance: bool,
    ) -> Result<(), BodyPruningStoreError> {
        if plan.identity() != self.identity() {
            return Err(BodyPruningStoreError::PlanIdentityMismatch);
        }
        if plan.finalized() != finalized {
            if !allow_head_advance || plan.finalized().height() >= finalized.height() {
                return Err(BodyPruningStoreError::PlanFinalizedHeadMismatch);
            }
            self.require_indexed_retention_head(genesis, plan.finalized())?;
        }
        if plan.checkpoint() != checkpoint {
            return Err(BodyPruningStoreError::PlanCheckpointMismatch);
        }
        Ok(())
    }

    fn verify_plan_sources(
        &self,
        plan: &BodyPruningPlan,
        finalized: DecodedFinalizedHeadRecord,
    ) -> Result<(), BodyPruningStoreError> {
        let expected_keys: Vec<WorkBodyKey> = plan
            .selected_sources()
            .iter()
            .flat_map(|source| source.work_ids().iter().copied())
            .collect();
        if expected_keys.as_slice() != plan.work_body_keys() {
            return Err(BodyPruningStoreError::PlanSelectionMismatch);
        }

        for source in plan.selected_sources() {
            let durable = self.load_finalized_pruning_source(source.height(), finalized)?;
            if &durable != source {
                return Err(BodyPruningStoreError::SourceExecutionMismatch);
            }
        }
        Ok(())
    }

    pub(super) fn load_finalized_pruning_source(
        &self,
        height: u64,
        finalized: DecodedFinalizedHeadRecord,
    ) -> Result<FinalizedCutExecution, BodyPruningStoreError> {
        self.load_finalized_pruning_source_with(height, finalized, &ReadOptions::default())
    }

    pub(super) fn load_finalized_pruning_source_with(
        &self,
        height: u64,
        finalized: DecodedFinalizedHeadRecord,
        reads: &ReadOptions,
    ) -> Result<FinalizedCutExecution, BodyPruningStoreError> {
        let height_index = self.cf(CF_CUT_HEIGHT)?;
        let cuts = self.cf(CF_CUT)?;
        let finality = self.cf(CF_VERIFIED_FINALITY)?;
        let executions = self.cf(CF_CUT_EXECUTION)?;
        let indexed = self
            .db
            .get_cf_opt(&height_index, height.to_be_bytes(), reads)
            .map_err(StoreError::from)?
            .ok_or(BodyPruningStoreError::SourceHeightMissing)?;
        let cut_id = indexed
            .as_slice()
            .try_into()
            .map(tenrai_primitives::Hash384)
            .map_err(|_| BodyPruningStoreError::SourceHeightMismatch)?;
        let raw_cut = self
            .db
            .get_cf_opt(&cuts, cut_id.as_bytes(), reads)
            .map_err(StoreError::from)?
            .ok_or(BodyPruningStoreError::SourceCutMissing)?;
        let commitment = raw_cut
            .get(..CUT_COMMITMENT_BYTES)
            .ok_or(BodyPruningStoreError::SourceCutMalformed)
            .and_then(|bytes| {
                CutCommitment::from_bytes(bytes)
                    .map_err(|_| BodyPruningStoreError::SourceCutMalformed)
            })?;
        if commitment.id() != cut_id
            || commitment.height() != height
            || commitment.chain_id() != finalized.chain_id()
            || height > finalized.height()
            || (height == finalized.height() && cut_id != finalized.cut_id())
        {
            return Err(BodyPruningStoreError::SourceCutMismatch);
        }

        let source_head = self
            .db
            .get_cf_opt(&finality, cut_id.as_bytes(), reads)
            .map_err(StoreError::from)?
            .ok_or(BodyPruningStoreError::SourceFinalityMissing)?;
        let source_head = FinalizedHead::decode_record(&source_head)
            .map_err(|_| BodyPruningStoreError::SourceFinalityMalformed)?;
        if source_head.chain_id() != finalized.chain_id()
            || source_head.rules() != commitment.rules()
            || source_head.height() != height
            || source_head.cut_id() != cut_id
            || source_head.state_root() != commitment.post_state_root()
            || source_head.validator_set_id() != commitment.validator_set_id()
        {
            return Err(BodyPruningStoreError::SourceFinalityMismatch);
        }

        let execution = self
            .db
            .get_cf_opt(&executions, cut_id.as_bytes(), reads)
            .map_err(StoreError::from)?
            .ok_or(BodyPruningStoreError::SourceExecutionMissing)?;
        let execution = CutExecutionRecord::decode(&execution, MAX_CUT_EXECUTION_WORK_IDS)?;
        Ok(FinalizedCutExecution::verify(
            execution,
            source_head,
            commitment,
            MAX_CUT_EXECUTION_WORK_IDS,
        )?)
    }

    pub(super) fn read_body_pruning_cursor(
        &self,
    ) -> Result<Option<BodyPruningCursor>, BodyPruningStoreError> {
        let retention = self.cf(CF_RETENTION)?;
        self.db
            .get_cf(&retention, BODY_PRUNING_CURSOR_KEY)
            .map_err(StoreError::from)?
            .map(|bytes| {
                BodyPruningCursor::from_bytes(&bytes).ok_or(BodyPruningStoreError::CursorMalformed)
            })
            .transpose()
    }

    pub(super) fn require_cursor_checkpoint(
        &self,
        cursor: Option<BodyPruningCursor>,
        checkpoint: RetentionCheckpoint,
    ) -> Result<(), BodyPruningStoreError> {
        let Some(cursor) = cursor else {
            return Ok(());
        };
        if cursor.checkpoint_generation() != checkpoint.generation()
            || cursor.finalized_head_cut_id() != checkpoint.finalized_cut_id()
        {
            return Err(BodyPruningStoreError::CursorCheckpointMismatch);
        }
        Ok(())
    }
}
