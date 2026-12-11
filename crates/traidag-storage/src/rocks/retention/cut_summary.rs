use super::{
    BodyPruningStoreError, CutSummaryError, CutSummaryRecord, StoreError, TraiDagStore,
    cut_summary::work_reward_index_key,
    retention::{CUT_SUMMARY_RETIREMENT_CURSOR_KEY, SLOW_COMPACT_RETIREMENT},
    schema::{CF_CUT_SUMMARY, CF_RETENTION},
};
use crate::{BodyPruningLimits, RetentionDataKind, RetentionStoreError};
use rocksdb::WriteBatch;
use std::time::Instant;
use tenrai_traidag::GenesisDescriptor;
use thiserror::Error;

/// Result of one bounded cut-summary retirement batch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CutSummaryRetirementApply {
    retired_cut_summaries: usize,
    pending: bool,
}

#[derive(Debug, Error)]
pub enum CutSummaryRetirementError {
    #[error("cut-summary retention lock was poisoned")]
    LockPoisoned,
    #[error(transparent)]
    Storage(#[from] StoreError),
    #[error(transparent)]
    Retention(#[from] RetentionStoreError),
    #[error(transparent)]
    BodyPruning(#[from] BodyPruningStoreError),
    #[error(transparent)]
    Summary(#[from] CutSummaryError),
    #[error("stored cut-summary retirement cursor is malformed")]
    CursorMalformed,
    #[error("cut-summary retirement cursor is beyond durable body history")]
    CursorBeyondBodyHistory,
    #[error("a paid work-reward index is missing for a retained cut summary")]
    RewardIndexMissing,
    #[error("a paid work-reward index is malformed")]
    RewardIndexMalformed,
    #[error("a paid work-reward index points to a different settlement height")]
    RewardIndexMismatch,
    #[error("cut-summary retention progress overflowed")]
    ProgressOverflow,
    #[error(transparent)]
    PrivateRows(#[from] super::Tsp2RowError),
}

struct RetiredSummary {
    height: u64,
    had_summary: bool,
    reward_blocks: Vec<tenrai_primitives::Hash384>,
}

impl CutSummaryRetirementApply {
    pub const fn retired_cut_summaries(self) -> usize {
        self.retired_cut_summaries
    }

    pub const fn pending(self) -> bool {
        self.pending
    }
}

impl TraiDagStore {
    /// Retires the items of private cuts below a completed body-history floor; true while more
    /// wait. An archive node's floor stays at zero, so it keeps them all.
    pub(crate) fn retire_tsp2_items(
        &self,
        limits: BodyPruningLimits,
        keep_rows: bool,
    ) -> Result<bool, CutSummaryRetirementError> {
        let guard = self
            .acquire_install_lock()
            .map_err(|_| CutSummaryRetirementError::LockPoisoned)?;
        let body_floor = self.read_body_history_floor()?;
        if self.read_body_pruning_cursor()?.is_some() {
            return Ok(true);
        }
        Ok(self.drop_tsp2_items_below_locked(
            &guard,
            body_floor,
            limits.maximum_cut_records(),
            keep_rows,
        )?)
    }

    /// Retires local cut summaries below the compact-query target after canonical pruning finishes.
    pub(crate) fn retire_cut_summaries(
        &self,
        genesis: GenesisDescriptor,
        limits: BodyPruningLimits,
    ) -> Result<CutSummaryRetirementApply, CutSummaryRetirementError> {
        let enabled = tracing::enabled!(target: "tenrai_traidag_storage::rocks::retention::compact_timing", tracing::Level::DEBUG);
        let requested = enabled.then(Instant::now);
        let Some(guard) = self
            .try_history_retirement_lock()
            .map_err(|_| CutSummaryRetirementError::LockPoisoned)?
        else {
            return Ok(CutSummaryRetirementApply {
                retired_cut_summaries: 0,
                pending: true,
            });
        };
        let acquired = requested.map(|_| Instant::now());
        let (finalized, metadata) = self.require_body_pruning_context(genesis)?;
        self.require_snapshot_recovery_proof(&metadata)?;

        let body_floor = self.read_body_history_floor()?;
        if body_floor
            > metadata
                .checkpoint()
                .floors()
                .floor(RetentionDataKind::Bodies)
        {
            return Err(CutSummaryRetirementError::Retention(
                RetentionStoreError::BodyHistoryFloorBeyondCheckpoint,
            ));
        }
        let body_cursor = self.read_body_pruning_cursor()?;
        self.require_cursor_checkpoint(body_cursor, metadata.checkpoint())?;
        if body_cursor.is_some() {
            return Ok(CutSummaryRetirementApply {
                retired_cut_summaries: 0,
                pending: true,
            });
        }

        let cursor = self.read_cut_summary_retirement_cursor()?;
        if cursor > body_floor {
            return Err(CutSummaryRetirementError::CursorBeyondBodyHistory);
        }
        let compact_floor = self.compact_retention_target(genesis)?.min(body_floor);
        if cursor >= compact_floor {
            return Ok(CutSummaryRetirementApply {
                retired_cut_summaries: 0,
                pending: false,
            });
        }

        let summaries = self.cf(CF_CUT_SUMMARY)?;
        let mut retired = Vec::with_capacity(limits.maximum_cut_records());
        let mut height = cursor;
        while height < compact_floor && retired.len() < limits.maximum_cut_records() {
            self.load_finalized_pruning_source(height, finalized)?;
            let (had_summary, reward_blocks) = match self
                .db
                .get_cf(&summaries, height.to_be_bytes())
                .map_err(StoreError::from)?
            {
                Some(encoded) => {
                    let summary = CutSummaryRecord::decode(&encoded)?;
                    (true, self.verify_reward_indexes(height, &summary)?)
                }
                None => (false, Vec::new()),
            };
            retired.push(RetiredSummary {
                height,
                had_summary,
                reward_blocks,
            });
            height = height
                .checked_add(1)
                .ok_or(CutSummaryRetirementError::ProgressOverflow)?;
        }

        let Some(last) = retired.last() else {
            return Ok(CutSummaryRetirementApply {
                retired_cut_summaries: 0,
                pending: false,
            });
        };
        let next_cursor = last
            .height
            .checked_add(1)
            .ok_or(CutSummaryRetirementError::ProgressOverflow)?;

        let retention = self.cf(CF_RETENTION)?;
        let mut batch = WriteBatch::default();
        for summary in &retired {
            if summary.had_summary {
                batch.delete_cf(&summaries, summary.height.to_be_bytes());
            }
            for block_id in &summary.reward_blocks {
                batch.delete_cf(&summaries, work_reward_index_key(*block_id));
            }
        }
        batch.put_cf(
            &retention,
            CUT_SUMMARY_RETIREMENT_CURSOR_KEY,
            next_cursor.to_be_bytes(),
        );
        let writing = acquired.map(|_| Instant::now());
        if self.cut_store_busy() || !self.try_write_unsynced(batch)? {
            return Ok(CutSummaryRetirementApply {
                retired_cut_summaries: 0,
                pending: true,
            });
        }
        drop(guard);
        if let (Some(requested), Some(acquired), Some(writing)) = (requested, acquired, writing) {
            let finished = Instant::now();
            if finished.duration_since(requested) >= SLOW_COMPACT_RETIREMENT {
                tracing::debug!(
                    target: "tenrai_traidag_storage::rocks::retention::compact_timing",
                    next_cursor,
                    cut_records = retired.len(),
                    install_wait_ms = acquired.duration_since(requested).as_millis(),
                    prepare_ms = writing.duration_since(acquired).as_millis(),
                    write_ms = finished.duration_since(writing).as_millis(),
                    "cut summary retirement batch was slow"
                );
            }
        }

        Ok(CutSummaryRetirementApply {
            retired_cut_summaries: retired.iter().filter(|summary| summary.had_summary).count(),
            pending: next_cursor < compact_floor,
        })
    }

    fn verify_reward_indexes(
        &self,
        height: u64,
        summary: &CutSummaryRecord,
    ) -> Result<Vec<tenrai_primitives::Hash384>, CutSummaryRetirementError> {
        let keys = summary
            .rewards()
            .iter()
            .map(|reward| work_reward_index_key(reward.block_id))
            .collect::<Vec<_>>();
        let keys = keys.iter().map(|key| key.as_slice()).collect::<Vec<_>>();
        let indexes = self.get_values(CF_CUT_SUMMARY, &keys)?;
        let mut blocks = Vec::with_capacity(summary.rewards().len());
        for (reward, index) in summary.rewards().iter().zip(indexes) {
            let index = index.ok_or(CutSummaryRetirementError::RewardIndexMissing)?;
            let index_bytes: &[u8] = index.as_ref();
            let stored_height: [u8; 8] = index_bytes
                .try_into()
                .map_err(|_| CutSummaryRetirementError::RewardIndexMalformed)?;
            if u64::from_be_bytes(stored_height) != height {
                return Err(CutSummaryRetirementError::RewardIndexMismatch);
            }
            blocks.push(reward.block_id);
        }
        Ok(blocks)
    }

    pub(super) fn read_cut_summary_retirement_cursor(
        &self,
    ) -> Result<u64, CutSummaryRetirementError> {
        let retention = self.cf(CF_RETENTION)?;
        let Some(bytes) = self
            .db
            .get_cf(&retention, CUT_SUMMARY_RETIREMENT_CURSOR_KEY)
            .map_err(StoreError::from)?
        else {
            return Ok(1);
        };
        let cursor_bytes: &[u8] = bytes.as_ref();
        let bytes: [u8; 8] = cursor_bytes
            .try_into()
            .map_err(|_| CutSummaryRetirementError::CursorMalformed)?;
        let cursor = u64::from_be_bytes(bytes);
        if cursor == 0 {
            return Err(CutSummaryRetirementError::CursorMalformed);
        }
        Ok(cursor)
    }
}
