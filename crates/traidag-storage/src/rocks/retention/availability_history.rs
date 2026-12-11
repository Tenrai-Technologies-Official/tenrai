use super::{
    BodyPruningStoreError, StoreError, TraiDagStore,
    archive_checkpoint::ARCHIVE_VERIFICATION_CHECKPOINT_KEY,
    availability_history::{AVAILABILITY_HISTORY_RECORD_PREFIX_BYTES, AvailabilityHistoryRecord},
    retention::AVAILABILITY_HISTORY_FLOOR_KEY,
    schema::{CF_CUT_AVAILABILITY, CF_META, CF_RETENTION, CF_WORK_AVAILABILITY_HISTORY},
};
use crate::{
    BodyPruningLimits, CutAvailabilityRecord, CutAvailabilityRecordError,
    CutAvailabilityRecordLimits, RetentionDataKind, RetentionStoreError,
};
use rocksdb::{ReadOptions, WriteBatch};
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
    availability: Option<Vec<u8>>,
}

pub(super) struct PreparedAvailabilityRetirement {
    retired_floor: u64,
    next_floor: u64,
    retired: Vec<RetiredCut>,
    releases: BTreeMap<Hash384, HistoryRelease>,
    release_bytes: usize,
    elapsed: Duration,
}

impl AvailabilityHistoryRetirementApply {
    fn no_progress(pending: bool) -> Self {
        Self {
            retired_cut_records: 0,
            released_work_records: 0,
            pending,
        }
    }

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
        let Some(prepared) = self.prepare_availability_retirement(genesis, rules, limits)? else {
            return Ok(AvailabilityHistoryRetirementApply::no_progress(false));
        };
        self.apply_prepared_availability_retirement(genesis, prepared)
    }

    pub(super) fn prepare_availability_retirement(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        limits: BodyPruningLimits,
    ) -> Result<Option<PreparedAvailabilityRetirement>, AvailabilityHistoryRetirementError> {
        self.step_aside_for_cuts();
        let (finalized, body_floor, retired_floor, view) = {
            let _guard = self
                .install_lock
                .lock()
                .map_err(|_| AvailabilityHistoryRetirementError::LockPoisoned)?;
            let (finalized, metadata) = self.require_body_pruning_context(genesis)?;
            let (body_floor, retired_floor) = self.availability_retirement_floors(&metadata)?;
            if retired_floor.max(1) >= body_floor {
                return Ok(None);
            }
            (finalized, body_floor, retired_floor, self.read_view())
        };

        let started = Instant::now();
        let mut reads = ReadOptions::default();
        reads.fill_cache(false);
        view.apply(&mut reads);
        let availability_limits = CutAvailabilityRecordLimits::from_profile(rules.widest())?;
        let mut retired = Vec::with_capacity(limits.maximum_cut_records());
        let mut releases = BTreeMap::<Hash384, HistoryRelease>::new();
        let mut release_count = 0_usize;
        let mut release_bytes = 0_usize;
        let mut height = retired_floor.max(1);

        while height < body_floor && retired.len() < limits.maximum_cut_records() {
            let source = self.load_finalized_pruning_source_with(height, finalized, &reads)?;
            let cut_id = source.cut_id();
            let Some(raw) =
                self.get_value_uncached(CF_CUT_AVAILABILITY, cut_id.as_bytes(), Some(&view))?
            else {
                retired.push(RetiredCut {
                    height,
                    cut_id,
                    availability: None,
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
                    .get_value_uncached(
                        CF_WORK_AVAILABILITY_HISTORY,
                        block_id.as_bytes(),
                        Some(&view),
                    )?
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
                availability: Some(raw),
            });
            height = height
                .checked_add(1)
                .ok_or(AvailabilityHistoryRetirementError::ProgressOverflow)?;
        }

        Ok(Some(PreparedAvailabilityRetirement {
            retired_floor,
            next_floor: height,
            retired,
            releases,
            release_bytes,
            elapsed: started.elapsed(),
        }))
    }

    pub(super) fn apply_prepared_availability_retirement(
        &self,
        genesis: GenesisDescriptor,
        prepared: PreparedAvailabilityRetirement,
    ) -> Result<AvailabilityHistoryRetirementApply, AvailabilityHistoryRetirementError> {
        let Some(guard) = self
            .try_history_retirement_lock()
            .map_err(|_| AvailabilityHistoryRetirementError::LockPoisoned)?
        else {
            return Ok(AvailabilityHistoryRetirementApply::no_progress(true));
        };
        let started = Instant::now();
        let (finalized, metadata) = self.require_body_pruning_context(genesis)?;
        let (body_floor, retired_floor) = self.availability_retirement_floors(&metadata)?;
        let deferred =
            AvailabilityHistoryRetirementApply::no_progress(retired_floor.max(1) < body_floor);
        if retired_floor != prepared.retired_floor || prepared.next_floor > body_floor {
            return Ok(deferred);
        }
        let heights = prepared
            .retired
            .iter()
            .map(|cut| cut.height.to_be_bytes())
            .collect::<Vec<_>>();
        let height_keys = heights
            .iter()
            .map(|height| height.as_slice())
            .collect::<Vec<_>>();
        let cut_keys = prepared
            .retired
            .iter()
            .map(|cut| cut.cut_id.as_bytes().as_slice())
            .collect::<Vec<_>>();
        let indexed = self.get_values(super::schema::CF_CUT_HEIGHT, &height_keys)?;
        let availability = self.get_values(CF_CUT_AVAILABILITY, &cut_keys)?;
        for ((cut, indexed), current) in prepared.retired.iter().zip(indexed).zip(availability) {
            if indexed.as_deref() != Some(cut.cut_id.as_bytes()) || current != cut.availability {
                return Ok(deferred);
            }
        }
        let work_keys = prepared
            .releases
            .keys()
            .map(|id| id.as_bytes().as_slice())
            .collect::<Vec<_>>();
        let current = self.get_values(CF_WORK_AVAILABILITY_HISTORY, &work_keys)?;
        let availability = self.cf(CF_CUT_AVAILABILITY)?;
        let retention = self.cf(CF_RETENTION)?;
        let mut batch = WriteBatch::default();
        for cut in &prepared.retired {
            if cut.availability.is_some() {
                batch.delete_cf(&availability, cut.cut_id.as_bytes());
            }
        }
        // A newer cut may have added a reference while the batch was prepared.
        for ((block_id, release), current) in prepared.releases.iter().zip(current) {
            let current = current.ok_or(AvailabilityHistoryRetirementError::WorkHistoryMissing)?;
            let prefix = AVAILABILITY_HISTORY_RECORD_PREFIX_BYTES;
            if current.get(prefix..) != release.bytes.get(prefix..) {
                return Ok(deferred);
            }
            match AvailabilityHistoryRecord::release_encoded(
                &current,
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
            prepared.next_floor.to_be_bytes(),
        );
        batch.delete_cf(&self.cf(CF_META)?, ARCHIVE_VERIFICATION_CHECKPOINT_KEY);
        let prepare = started.elapsed();
        if self.cut_store_busy() || !self.try_write_unsynced(batch)? {
            return Ok(deferred);
        }
        let elapsed = started.elapsed();
        drop(guard);
        if elapsed >= Duration::from_millis(250) {
            tracing::warn!(
                height = finalized.height(),
                cut_records = prepared.retired.len(),
                work_records = prepared.releases.len(),
                bytes = prepared.release_bytes,
                projection_ms = prepared.elapsed.as_millis(),
                prepare_ms = prepare.as_millis(),
                write_ms = elapsed.saturating_sub(prepare).as_millis(),
                "availability history retirement batch was slow"
            );
        }

        Ok(AvailabilityHistoryRetirementApply {
            retired_cut_records: prepared.retired.len(),
            released_work_records: prepared.releases.len(),
            pending: prepared.next_floor < body_floor,
        })
    }

    fn availability_retirement_floors(
        &self,
        metadata: &super::retention::RetentionMetadata,
    ) -> Result<(u64, u64), AvailabilityHistoryRetirementError> {
        self.require_snapshot_recovery_proof(metadata)?;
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
        Ok((body_floor, retired_floor))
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
