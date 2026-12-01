use super::{
    BodyPruningStoreError, StoreError, TraiDagStore,
    archive_checkpoint::ARCHIVE_VERIFICATION_CHECKPOINT_KEY,
    availability_history::AvailabilityHistoryRecord,
    retention::AVAILABILITY_HISTORY_FLOOR_KEY,
    schema::{CF_CUT_AVAILABILITY, CF_META, CF_RETENTION, CF_WORK_AVAILABILITY_HISTORY},
};
use crate::{
    BodyPruningLimits, CutAvailabilityRecord, CutAvailabilityRecordError,
    CutAvailabilityRecordLimits, RetentionDataKind, RetentionStoreError,
};
use rocksdb::WriteBatch;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use tenrai_primitives::Hash384;
use tenrai_traidag::{GenesisDescriptor, RuleSchedule};
use thiserror::Error;

const MAX_HISTORY_RELEASE_BYTES: usize = 64 * 1024 * 1024;

/// Result of one bounded replay-history retirement batch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AvailabilityHistoryRetirementApply {
    retired_cut_records: usize,
    released_work_records: usize,
    pending: bool,
}

#[derive(Debug, Error)]
pub enum AvailabilityHistoryRetirementError {
    #[error("availability-history retention lock was poisoned")]
    LockPoisoned,
    #[error(transparent)]
    Storage(#[from] StoreError),
    #[error(transparent)]
    Retention(#[from] RetentionStoreError),
    #[error(transparent)]
    BodyPruning(#[from] BodyPruningStoreError),
    #[error(transparent)]
    AvailabilityRecord(#[from] CutAvailabilityRecordError),
    #[error("stored availability-history floor is malformed")]
    FloorMalformed,
    #[error("availability-history floor is beyond the durable body-history floor")]
    FloorBeyondBodyHistory,
    #[error("availability record does not match its finalized cut")]
    CutMismatch,
    #[error("availability replay history is missing an admitted work record")]
    WorkHistoryMissing,
    #[error("availability replay history contains an invalid work record")]
    WorkHistoryInvalid,
    #[error("availability replay history release count overflowed")]
    ReleaseCountOverflow,
    #[error("one availability cut exceeds the configured release limit")]
    CutReleaseLimit,
    #[error("one availability cut exceeds the local retirement byte limit")]
    CutByteLimit,
    #[error("availability-history retention progress overflowed")]
    ProgressOverflow,
}

struct HistoryRelease {
    bytes: Vec<u8>,
    references_to_release: u32,
}

struct RetiredCut {
    height: u64,
    cut_id: Hash384,
    had_availability_record: bool,
}

impl AvailabilityHistoryRetirementApply {
    pub const fn retired_cut_records(self) -> usize {
        self.retired_cut_records
    }

    pub const fn released_work_records(self) -> usize {
        self.released_work_records
    }

    pub const fn pending(self) -> bool {
        self.pending
    }
}

impl TraiDagStore {
    /// Retires replay-only availability history below the completed body floor.
    pub(crate) fn retire_availability_history(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        limits: BodyPruningLimits,
    ) -> Result<AvailabilityHistoryRetirementApply, AvailabilityHistoryRetirementError> {
        self.step_aside_for_cuts();
        let guard = self
            .install_lock
            .lock()
            .map_err(|_| AvailabilityHistoryRetirementError::LockPoisoned)?;
        let started = Instant::now();
        let (finalized, metadata) = self.require_body_pruning_context(genesis)?;
        self.require_snapshot_recovery_proof(&metadata)?;

        let body_floor = self.read_body_history_floor()?;
        if body_floor
            > metadata
                .checkpoint()
                .floors()
                .floor(RetentionDataKind::Bodies)
        {
            return Err(AvailabilityHistoryRetirementError::Retention(
                RetentionStoreError::BodyHistoryFloorBeyondCheckpoint,
            ));
        }
        let retired_floor = self.read_availability_history_floor()?;
        if retired_floor > body_floor {
            return Err(AvailabilityHistoryRetirementError::FloorBeyondBodyHistory);
        }

        let first_height = retired_floor.max(1);
        if first_height >= body_floor {
            return Ok(AvailabilityHistoryRetirementApply {
                retired_cut_records: 0,
                released_work_records: 0,
                pending: false,
            });
        }

        let availability = self.cf(CF_CUT_AVAILABILITY)?;
        let availability_limits = CutAvailabilityRecordLimits::from_profile(rules.widest())?;
        let mut retired = Vec::with_capacity(limits.maximum_cut_records());
        let mut releases = BTreeMap::<Hash384, HistoryRelease>::new();
        let mut release_count = 0_usize;
        let mut release_bytes = 0_usize;
        let mut height = first_height;

        while height < body_floor && retired.len() < limits.maximum_cut_records() {
            let source = self.load_finalized_pruning_source(height, finalized)?;
            let cut_id = source.cut_id();
            let Some(raw) = self
                .db
                .get_cf(&availability, cut_id.as_bytes())
                .map_err(StoreError::from)?
            else {
                retired.push(RetiredCut {
                    height,
                    cut_id,
                    had_availability_record: false,
                });
                height = height
                    .checked_add(1)
                    .ok_or(AvailabilityHistoryRetirementError::ProgressOverflow)?;
                continue;
            };
            let record = CutAvailabilityRecord::decode(&raw, availability_limits)?;
            if record.finalized_height() != height || record.finalized_cut_id() != cut_id {
                return Err(AvailabilityHistoryRetirementError::CutMismatch);
            }
            let admitted = record.admitted_block_ids();
            let next_release_count = release_count
                .checked_add(admitted.len())
                .ok_or(AvailabilityHistoryRetirementError::ReleaseCountOverflow)?;
            if next_release_count > limits.maximum_work_ids() {
                if retired.is_empty() {
                    return Err(AvailabilityHistoryRetirementError::CutReleaseLimit);
                }
                break;
            }

            let mut additions = Vec::new();
            let mut additional_bytes = 0_usize;
            for block_id in admitted {
                if releases.contains_key(block_id) {
                    continue;
                }
                let bytes = self
                    .get_value(CF_WORK_AVAILABILITY_HISTORY, block_id.as_bytes())?
                    .ok_or(AvailabilityHistoryRetirementError::WorkHistoryMissing)?;
                AvailabilityHistoryRecord::validate_encoded(
                    *block_id,
                    &bytes,
                    rules.at(height).execution_rules(),
                )
                .map_err(|_| AvailabilityHistoryRetirementError::WorkHistoryInvalid)?;
                additional_bytes = additional_bytes
                    .checked_add(bytes.len())
                    .ok_or(AvailabilityHistoryRetirementError::CutByteLimit)?;
                additions.push((*block_id, bytes));
            }
            let next_release_bytes = release_bytes
                .checked_add(additional_bytes)
                .ok_or(AvailabilityHistoryRetirementError::CutByteLimit)?;
            if next_release_bytes > MAX_HISTORY_RELEASE_BYTES {
                if retired.is_empty() {
                    return Err(AvailabilityHistoryRetirementError::CutByteLimit);
                }
                break;
            }

            for (block_id, bytes) in additions {
                releases.insert(
                    block_id,
                    HistoryRelease {
                        bytes,
                        references_to_release: 0,
                    },
                );
            }
            for block_id in admitted {
                let release = releases
                    .get_mut(block_id)
                    .ok_or(AvailabilityHistoryRetirementError::WorkHistoryMissing)?;
                release.references_to_release = release
                    .references_to_release
                    .checked_add(1)
                    .ok_or(AvailabilityHistoryRetirementError::ReleaseCountOverflow)?;
            }
            release_count = next_release_count;
            release_bytes = next_release_bytes;
            retired.push(RetiredCut {
                height,
                cut_id,
                had_availability_record: true,
            });
            height = height
                .checked_add(1)
                .ok_or(AvailabilityHistoryRetirementError::ProgressOverflow)?;
        }

        let Some(last) = retired.last() else {
            return Ok(AvailabilityHistoryRetirementApply {
                retired_cut_records: 0,
                released_work_records: 0,
                pending: true,
            });
        };
        let next_floor = last
            .height
            .checked_add(1)
            .ok_or(AvailabilityHistoryRetirementError::ProgressOverflow)?;

        let retention = self.cf(CF_RETENTION)?;
        let mut batch = WriteBatch::default();
        for cut in &retired {
            if cut.had_availability_record {
                batch.delete_cf(&availability, cut.cut_id.as_bytes());
            }
        }
        for (block_id, release) in &releases {
            match AvailabilityHistoryRecord::release_encoded(
                &release.bytes,
                release.references_to_release,
            )
            .map_err(|_| AvailabilityHistoryRetirementError::WorkHistoryInvalid)?
            {
                Some(updated) => self.put_value(
                    &mut batch,
                    CF_WORK_AVAILABILITY_HISTORY,
                    block_id.as_bytes(),
                    &updated,
                )?,
                None => {
                    batch.delete_cf(&self.cf(CF_WORK_AVAILABILITY_HISTORY)?, block_id.as_bytes())
                }
            }
        }
        batch.put_cf(
            &retention,
            AVAILABILITY_HISTORY_FLOOR_KEY,
            next_floor.to_be_bytes(),
        );
        batch.delete_cf(&self.cf(CF_META)?, ARCHIVE_VERIFICATION_CHECKPOINT_KEY);
        let prepare = started.elapsed();
        self.write_sync(batch)?;
        let elapsed = started.elapsed();
        drop(guard);
        if elapsed >= Duration::from_millis(250) {
            tracing::warn!(
                height = finalized.height(),
                cut_records = retired.len(),
                work_records = releases.len(),
                bytes = release_bytes,
                prepare_ms = prepare.as_millis(),
                write_ms = elapsed.saturating_sub(prepare).as_millis(),
                "availability history retirement batch was slow"
            );
        }

        Ok(AvailabilityHistoryRetirementApply {
            retired_cut_records: retired.len(),
            released_work_records: releases.len(),
            pending: next_floor < body_floor,
        })
    }

    pub(super) fn read_availability_history_floor(
        &self,
    ) -> Result<u64, AvailabilityHistoryRetirementError> {
        let retention = self.cf(CF_RETENTION)?;
        let Some(bytes) = self
            .db
            .get_cf(&retention, AVAILABILITY_HISTORY_FLOOR_KEY)
            .map_err(StoreError::from)?
        else {
            return Ok(0);
        };
        let bytes: [u8; 8] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| AvailabilityHistoryRetirementError::FloorMalformed)?;
        Ok(u64::from_be_bytes(bytes))
    }
}
