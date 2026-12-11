//! Prune cut records and work headers after their bodies are gone.
//! Keep the state required for the same validation and recovery as a snapshot restore.

use super::bootstrap_stake_sources::{StakeSourceError, stake_read_states};
use super::{
    AvailabilityHistoryRetirementError, BodyPruningStoreError, BootstrapInstallError,
    CutSummaryRetirementError, FinalizedStateStoreError, FinalizedTransactionLocationStoreError,
    HistoryError, LockIndexError, RetentionLimits, RetentionStoreError, StoreError, TraiDagStore,
    retention::{
        HISTORY_RETIREMENT_CURSOR_KEY, HISTORY_RETIREMENT_HELD_KEY, SLOW_COMPACT_RETIREMENT,
    },
    schema,
    snapshot_bridge_builder::bridge_source_height,
    transaction_location::MAX_FINALIZED_TRANSACTION_PRUNE_RECORDS,
};
use crate::{CutRegistrationRecord, CutRegistrationRecordError, MAX_CUT_REGISTRATION_ENTRIES};
use rocksdb::{Direction, IteratorMode, WriteBatch};
use std::time::{Duration, Instant};
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    CertifiedSnapshotBridgeError, EpochSnapshotOrigin, EpochState, EpochStateError, FinalizedHead,
    GenesisDescriptor, RuleSchedule, StateCommitment, next_snapshot_bridge_anchor_height,
    patricia::NodeReader, tsp2::chain::tsp2_anchor_floor,
};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum HistoryRetirementError {
    #[error(transparent)]
    PrivateRows(#[from] super::Tsp2RowError),
    #[error(transparent)]
    PrivateFunding(#[from] super::PrivateFundingHistoryError),
    #[error("history retirement lock was poisoned")]
    LockPoisoned,
    #[error("the history retirement cursor is malformed")]
    CursorMalformed,
    #[error("the list of old cuts the head still names is malformed")]
    HeldHeightsMalformed,
    #[error("the height index holds a malformed record")]
    HeightIndexMalformed,
    #[error("a retiring cut holds a malformed state commitment")]
    StateMalformed,
    #[error(transparent)]
    Storage(#[from] StoreError),
    #[error(transparent)]
    Retention(#[from] RetentionStoreError),
    #[error(transparent)]
    BodyPruning(#[from] BodyPruningStoreError),
    #[error(transparent)]
    AvailabilityHistory(#[from] AvailabilityHistoryRetirementError),
    #[error(transparent)]
    CutSummary(#[from] CutSummaryRetirementError),
    #[error(transparent)]
    LockIndex(#[from] LockIndexError),
    #[error(transparent)]
    RecoveredMarker(#[from] BootstrapInstallError),
    #[error(transparent)]
    State(#[from] FinalizedStateStoreError),
    #[error(transparent)]
    History(#[from] HistoryError),
    #[error(transparent)]
    Epoch(#[from] EpochStateError),
    #[error(transparent)]
    Bridge(#[from] CertifiedSnapshotBridgeError),
    #[error(transparent)]
    StakeSource(#[from] StakeSourceError),
    #[error(transparent)]
    Registration(#[from] CutRegistrationRecordError),
    #[error(transparent)]
    TransactionLocation(#[from] FinalizedTransactionLocationStoreError),
    #[error(transparent)]
    RocksDb(#[from] rocksdb::Error),
}

struct RetiringCut {
    height: u64,
    cut_id: Hash384,
    /// The highest height gone once this cut is: the first state above it stays.
    last_gone: u64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum HistoryRetirementProgress {
    Complete,
    Pending,
    Deferred,
}

enum HistoryPhase {
    Backfill,
    QueuedWork,
    RetainedHeights,
    HeldCuts,
    HeightIndex,
    PrivateFunding,
    TransactionLocations,
    LockHistory,
    Tsp2Metadata,
    CutBatch,
}

struct HistoryRetirementTiming {
    started: Option<Instant>,
    phases: [Duration; 10],
}

impl HistoryRetirementTiming {
    fn new() -> Self {
        let enabled = tracing::enabled!(target: "tenrai_traidag_storage::rocks::retention::compact_timing", tracing::Level::DEBUG);
        Self {
            started: enabled.then(Instant::now),
            phases: [Duration::ZERO; 10],
        }
    }

    fn measure<T>(&mut self, phase: HistoryPhase, run: impl FnOnce() -> T) -> T {
        let started = self.started.map(|_| Instant::now());
        let result = run();
        if let Some(started) = started {
            self.phases[phase as usize] = started.elapsed();
        }
        result
    }
}

impl Drop for HistoryRetirementTiming {
    fn drop(&mut self) {
        let Some(elapsed) = self.started.map(|started| started.elapsed()) else {
            return;
        };
        if elapsed < SLOW_COMPACT_RETIREMENT {
            return;
        }
        let millis = |phase: HistoryPhase| self.phases[phase as usize].as_millis();
        tracing::debug!(
            target: "tenrai_traidag_storage::rocks::retention::compact_timing",
            elapsed_ms = elapsed.as_millis(),
            backfill_ms = millis(HistoryPhase::Backfill),
            queued_work_ms = millis(HistoryPhase::QueuedWork),
            retained_heights_ms = millis(HistoryPhase::RetainedHeights),
            held_cuts_ms = millis(HistoryPhase::HeldCuts),
            height_index_ms = millis(HistoryPhase::HeightIndex),
            private_funding_ms = millis(HistoryPhase::PrivateFunding),
            transaction_locations_ms = millis(HistoryPhase::TransactionLocations),
            lock_history_ms = millis(HistoryPhase::LockHistory),
            tsp2_metadata_ms = millis(HistoryPhase::Tsp2Metadata),
            cut_batch_ms = millis(HistoryPhase::CutBatch),
            "finalized history retirement phases were slow"
        );
    }
}

/// Historical records referenced by the finalized head or the latest exportable epoch end.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::rocks) struct NamedHeights {
    /// The heights it reads as it goes on, with what names them. All from the lowest up stay.
    reads: Vec<(&'static str, u64)>,
    /// Keep committee origins as individual certified cuts, even for an extended committee.
    origins: Vec<u64>,
}

impl NamedHeights {
    fn lowest_read(&self) -> u64 {
        self.reads
            .iter()
            .map(|(_, height)| *height)
            .min()
            .unwrap_or(0)
    }
}

fn extend_epoch_origins<R: NodeReader>(
    origins: &mut Vec<u64>,
    rules: RuleSchedule,
    state: StateCommitment,
    reader: &R,
) -> Result<(), EpochStateError> {
    let snapshots = EpochState::from_root(state.epoch_state_root())
        .snapshots_for_finalized_height(rules, reader, state.height())?;
    origins.extend(
        snapshots
            .into_iter()
            .filter_map(|snapshot| match snapshot.origin() {
                EpochSnapshotOrigin::Finalized { height, .. } if height > 0 => Some(height),
                _ => None,
            }),
    );
    Ok(())
}

impl TraiDagStore {
    /// Retires one bounded batch of old cuts. The rows that name a cut go first.
    pub(super) fn retire_finalized_history(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        limits: RetentionLimits,
        mut admitted: impl FnMut() -> bool,
    ) -> Result<HistoryRetirementProgress, HistoryRetirementError> {
        use HistoryRetirementProgress::{Complete, Deferred, Pending};

        let mut timing = HistoryRetirementTiming::new();
        if !admitted() {
            return Ok(Deferred);
        }
        if timing.measure(HistoryPhase::Backfill, || {
            self.backfill_work_execution_index(genesis, limits.pruning)
        })? {
            return Ok(Pending);
        }
        if !admitted() {
            return Ok(Deferred);
        }
        let queued = timing.measure(HistoryPhase::QueuedWork, || {
            self.queued_work(genesis, rules)
        })?;
        if !admitted() {
            return Ok(Deferred);
        }
        // A stale head yields a lower safe floor and retains more history.
        let (named, kept) = timing.measure(HistoryPhase::RetainedHeights, || {
            let named = self.heights_named_lately(genesis, rules)?;
            let mut kept = self.heights_kept_for_good(limits.kept_height)?;
            kept.extend(&named.origins);
            Ok::<_, HistoryRetirementError>((named, kept))
        })?;
        if !admitted() {
            return Ok(Deferred);
        }
        let (heights, keep_from) = {
            let Some(_guard) = self
                .try_history_retirement_lock()
                .map_err(|_| HistoryRetirementError::LockPoisoned)?
            else {
                return Ok(Deferred);
            };
            if self.read_body_pruning_cursor()?.is_some() {
                return Ok(Pending);
            }
            timing.measure(HistoryPhase::HeldCuts, || {
                self.retire_cuts_no_longer_named(genesis, rules, &kept, &queued)
            })?;
            let plan = timing.measure(HistoryPhase::HeightIndex, || {
                let keep_from = self
                    .lowest_history_to_keep(named.lowest_read())?
                    .min(self.compact_retention_target(genesis)?);
                let cursor = self.read_history_retirement_cursor()?;
                if cursor >= keep_from {
                    return Ok(None);
                }
                let heights =
                    self.retiring_heights(cursor, keep_from, limits.pruning.maximum_cut_records())?;
                Ok::<_, HistoryRetirementError>(Some((heights, keep_from)))
            })?;
            let Some(plan) = plan else {
                return Ok(Complete);
            };
            plan
        };
        let next = heights
            .last()
            .map_or(keep_from, |(height, _)| height.saturating_add(1));

        if !admitted() {
            return Ok(Deferred);
        }
        if timing.measure(HistoryPhase::PrivateFunding, || {
            self.retire_private_funding_before(rules, next, MAX_FINALIZED_TRANSACTION_PRUNE_RECORDS)
        })? == MAX_FINALIZED_TRANSACTION_PRUNE_RECORDS
        {
            return Ok(Pending);
        }
        if !admitted() {
            return Ok(Deferred);
        }
        let Some(locations) = timing.measure(HistoryPhase::TransactionLocations, || {
            self.try_prune_finalized_transaction_locations_before(
                next,
                MAX_FINALIZED_TRANSACTION_PRUNE_RECORDS,
            )
        })?
        else {
            return Ok(Deferred);
        };
        if locations.pruned_records() == MAX_FINALIZED_TRANSACTION_PRUNE_RECORDS {
            return Ok(Pending);
        }
        if !admitted() {
            return Ok(Deferred);
        }
        let Some(retired) = timing.measure(HistoryPhase::LockHistory, || {
            self.try_retire_lock_history_below(next, MAX_FINALIZED_TRANSACTION_PRUNE_RECORDS)
        })?
        else {
            return Ok(Deferred);
        };
        if retired == MAX_FINALIZED_TRANSACTION_PRUNE_RECORDS {
            return Ok(Pending);
        }

        if !admitted() {
            return Ok(Deferred);
        }
        if timing.measure(HistoryPhase::Tsp2Metadata, || {
            self.retire_tsp2_metadata_below(next, limits.pruning.maximum_cut_records())
        })? == limits.pruning.maximum_cut_records()
        {
            return Ok(Pending);
        }
        if !admitted() {
            return Ok(Deferred);
        }
        let Some(guard) = self
            .try_history_retirement_lock()
            .map_err(|_| HistoryRetirementError::LockPoisoned)?
        else {
            return Ok(Deferred);
        };
        let started = Instant::now();
        let kept_states = self.states_at(&kept)?;
        let mut held = self.read_history_retirement_held()?;
        let held_before = held.len();
        let mut batch = WriteBatch::default();
        let cut_records = heights.len();
        for (height, cut_id) in heights {
            if !kept.contains(&height) {
                let cut = RetiringCut {
                    height,
                    cut_id,
                    last_gone: height,
                };
                self.stage_cut_retirement(&mut batch, genesis, rules, cut, &kept_states, &queued)?;
            } else if named.origins.contains(&height) {
                held.push(height);
            }
        }
        if held.len() != held_before {
            self.stage_history_retirement_held(&mut batch, &held)?;
        }
        batch.put_cf(
            &self.cf(schema::CF_RETENTION)?,
            HISTORY_RETIREMENT_CURSOR_KEY,
            next.to_be_bytes(),
        );
        self.stage_compact_history_floor(&mut batch, next)?;
        let prepare = started.elapsed();
        self.write_unsynced(batch)?;
        let elapsed = started.elapsed();
        drop(guard);
        timing.phases[HistoryPhase::CutBatch as usize] = elapsed;
        if elapsed >= Duration::from_millis(250) {
            tracing::warn!(
                next,
                cut_records,
                prepare_ms = prepare.as_millis(),
                write_ms = elapsed.saturating_sub(prepare).as_millis(),
                "finalized history retirement batch was slow"
            );
        }
        Ok(if next < keep_from { Pending } else { Complete })
    }

    /// The cuts the retirement went past while the head named them go once it no longer does.
    fn retire_cuts_no_longer_named(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        kept: &[u64],
        queued: &std::collections::BTreeSet<Hash384>,
    ) -> Result<(), HistoryRetirementError> {
        let held = self.read_history_retirement_held()?;
        let (stay, gone): (Vec<u64>, Vec<u64>) =
            held.into_iter().partition(|height| kept.contains(height));
        if gone.is_empty() {
            return Ok(());
        }
        let kept_states = self.states_at(kept)?;
        let last_gone = self.read_history_retirement_cursor()?.saturating_sub(1);
        let mut batch = WriteBatch::default();
        for height in gone {
            if let Some(cut_id) = self.cut_id_at_height(height)? {
                let cut = RetiringCut {
                    height,
                    cut_id,
                    last_gone,
                };
                self.stage_cut_retirement(&mut batch, genesis, rules, cut, &kept_states, queued)?;
            }
        }
        self.stage_history_retirement_held(&mut batch, &stay)?;
        self.write_unsynced(batch)?;
        Ok(())
    }

    fn states_at(&self, heights: &[u64]) -> Result<Vec<StateCommitment>, HistoryRetirementError> {
        heights
            .iter()
            .filter_map(|height| self.cut_id_at_height(*height).transpose())
            .map(|cut_id| self.stored_cut_state(cut_id?))
            .filter_map(Result::transpose)
            .collect()
    }

    /// Roots checked at startup stay even when they are shared with a retiring cut.
    fn heights_kept_for_good(
        &self,
        checkpoint: Option<u64>,
    ) -> Result<Vec<u64>, HistoryRetirementError> {
        let anchor = self
            .recovered_snapshot_marker()?
            .map(|marker| FinalizedHead::decode_record(&marker.head_record()))
            .transpose()
            .map_err(|_| HistoryRetirementError::HeightIndexMalformed)?
            .map(|head| head.height());
        Ok(std::iter::once(0).chain(anchor).chain(checkpoint).collect())
    }

    /// Going through all stake positions each pass would cost more than what it frees.
    fn heights_named_lately(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
    ) -> Result<NamedHeights, HistoryRetirementError> {
        let head = self.finalized_head(genesis, rules)?.height();
        if let Some(named) = self.remembered_named_heights(head) {
            return Ok(named);
        }
        let named = self.heights_the_head_names(genesis, rules)?;
        self.remember_named_heights(head, named.clone());
        Ok(named)
    }

    /// Each height the state of the head still needs records of: what a snapshot of the head would
    /// carry beside its state, found the way its export finds it, and the state the bridge of the
    /// epoch that just ended is signed from, which may still be gathering. Genesis stays in any
    /// case, so naming it asks for nothing.
    fn heights_the_head_names(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
    ) -> Result<NamedHeights, HistoryRetirementError> {
        let view = self.finalized_state(genesis, rules)?;
        let state = view.state();
        let mut reads = vec![("head", state.height())];
        let reader = view.state_nodes();
        let mut origins = Vec::new();
        extend_epoch_origins(&mut origins, rules, state, &reader)?;
        for entry in view.registration_queue()?.entries() {
            reads.push(("registration queue", entry.registered().anchor_height()));
        }
        for entry in view.availability_queue()?.entries() {
            reads.push(("availability queue", entry.descriptor().anchor_height()));
        }
        for read in stake_read_states(rules, state, view.settlement_record()?, &reader)? {
            reads.push(("stake read", read.height()));
        }
        if let Some(floor) = tsp2_anchor_floor(rules, state.height()) {
            reads.push(("private anchor", floor));
        }
        let next_end = next_snapshot_bridge_anchor_height(rules, state.height())?;
        let last_end = bridge_source_height(rules, next_end).unwrap_or(0);
        // Activation can drop an origin still needed to export the just-ended epoch.
        if last_end > 0
            && last_end < state.height()
            && last_end >= self.state_history_floor()
            && let Some(candidate) = self.historical_candidate_at(genesis, rules, last_end)?
        {
            extend_epoch_origins(&mut origins, rules, candidate.state(), &reader)?;
            origins.sort_unstable();
            origins.dedup();
        }
        reads.push(("last epoch end", last_end));
        reads.push((
            "bridge source",
            bridge_source_height(rules, last_end).unwrap_or(0),
        ));
        reads.retain(|(_, height)| *height > 0);
        Ok(NamedHeights { reads, origins })
    }

    fn lowest_history_to_keep(&self, named: u64) -> Result<u64, HistoryRetirementError> {
        // Keep the floor cut as the starting point for the next pass.
        Ok(self
            .read_body_history_floor()?
            .min(self.read_availability_history_floor()?)
            .min(self.read_cut_summary_retirement_cursor()?)
            .saturating_sub(1)
            .min(named)
            .min(self.private_value_cursor()?))
    }

    fn retiring_heights(
        &self,
        from: u64,
        below: u64,
        maximum: usize,
    ) -> Result<Vec<(u64, Hash384)>, HistoryRetirementError> {
        let index = self.cf(schema::CF_CUT_HEIGHT)?;
        let start = from.to_be_bytes();
        let mut heights = Vec::with_capacity(maximum);
        for entry in self
            .db
            .iterator_cf(&index, IteratorMode::From(&start, Direction::Forward))
            .take(maximum)
        {
            let (key, value) = entry?;
            let height = <[u8; 8]>::try_from(key.as_ref())
                .map(u64::from_be_bytes)
                .map_err(|_| HistoryRetirementError::HeightIndexMalformed)?;
            if height >= below {
                break;
            }
            let cut_id = <[u8; 48]>::try_from(value.as_ref())
                .map(Hash384)
                .map_err(|_| HistoryRetirementError::HeightIndexMalformed)?;
            heights.push((height, cut_id));
        }
        Ok(heights)
    }

    /// The cut's own records go, and the state values only it still holds.
    fn stage_cut_retirement(
        &self,
        batch: &mut WriteBatch,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        cut: RetiringCut,
        kept_states: &[StateCommitment],
        queued: &std::collections::BTreeSet<Hash384>,
    ) -> Result<(), HistoryRetirementError> {
        let RetiringCut {
            height,
            cut_id,
            last_gone,
        } = cut;
        let registered = self.registered_blocks_of(genesis, rules, height, cut_id)?;
        let executed = self.executed_work_at(height)?.unwrap_or_default();
        let state = self.stored_cut_state(cut_id)?;
        let next = match self.cut_id_at_height(last_gone.saturating_add(1))? {
            Some(next) => self.stored_cut_state(next)?,
            None => None,
        };
        if let (Some(state), Some(next)) = (state, next) {
            self.stage_values_left_behind(batch, last_gone, state, next, kept_states)?;
        }
        self.stage_retired_registered_work(batch, &registered, last_gone, queued)?;
        for block_id in executed {
            batch.delete_cf(&self.cf(schema::CF_WORK_HEADER)?, block_id.as_bytes());
            batch.delete_cf(&self.cf(schema::CF_WORK_BODY)?, block_id.as_bytes());
            batch.delete_cf(&self.cf(schema::CF_COMPACT_WORK)?, block_id.as_bytes());
            batch.delete_cf(
                &self.cf(schema::CF_WORK_FINALITY)?,
                super::compact_history::work_execution_key(block_id),
            );
        }
        for column in [
            schema::CF_CUT,
            schema::CF_VERIFIED_FINALITY,
            schema::CF_CUT_STATE,
            schema::CF_CUT_EXECUTION,
            schema::CF_WORK_REGISTRATION,
        ] {
            batch.delete_cf(&self.cf(column)?, cut_id.as_bytes());
        }
        batch.delete_cf(&self.cf(schema::CF_CUT_HEIGHT)?, height.to_be_bytes());
        Ok(())
    }

    fn registered_blocks_of(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        height: u64,
        cut_id: Hash384,
    ) -> Result<Vec<Hash384>, HistoryRetirementError> {
        let Some(raw) = self
            .db
            .get_cf(&self.cf(schema::CF_WORK_REGISTRATION)?, cut_id.as_bytes())?
        else {
            return Ok(Vec::new());
        };
        let Some(candidate) = self.historical_candidate_at(genesis, rules, height)? else {
            return Ok(Vec::new());
        };
        let commitment = candidate.commitment();
        let head = FinalizedHead::from_candidate(candidate).encode();
        let registration = CutRegistrationRecord::decode_for_finalized_cut(
            &raw,
            FinalizedHead::decode_record(&head).map_err(HistoryError::from)?,
            commitment,
            rules
                .at(commitment.height())
                .admission()
                .registration_limits(),
            MAX_CUT_REGISTRATION_ENTRIES,
        )?;
        Ok(registration
            .registrations()
            .into_iter()
            .map(|(block_id, _)| block_id)
            .collect())
    }

    fn stored_cut_state(
        &self,
        cut_id: Hash384,
    ) -> Result<Option<StateCommitment>, HistoryRetirementError> {
        self.db
            .get_cf(&self.cf(schema::CF_CUT_STATE)?, cut_id.as_bytes())?
            .map(|bytes| {
                StateCommitment::from_bytes(&bytes)
                    .map_err(|_| HistoryRetirementError::StateMalformed)
            })
            .transpose()
    }

    /// Values are stored by their root, and a later state can come back to a root an earlier one
    /// held: a queue that empties and fills the same way, a priority that goes round. So a value
    /// goes only where the next state moved on from it and no state after `last_gone` wrote it
    /// again. A value with no record of its use, as a snapshot brings for its older cuts, stays.
    fn stage_values_left_behind(
        &self,
        batch: &mut WriteBatch,
        last_gone: u64,
        state: StateCommitment,
        next: StateCommitment,
        kept_states: &[StateCommitment],
    ) -> Result<(), HistoryRetirementError> {
        let held = |state: StateCommitment| {
            [
                (schema::CF_STATE_VALUE, state.queue_root()),
                (schema::CF_STATE_VALUE, state.availability_queue_root()),
                (schema::CF_STATE_VALUE, state.emission_accounting_root()),
                (schema::CF_STATE_VALUE, state.settlement_root()),
                (schema::CF_STATE_VALUE, state.proposer_priority_root()),
                (schema::CF_DAA_STATE, state.daa_root()),
                (schema::CF_EMISSION_STATE, state.emission_root()),
            ]
        };
        for (column, root) in held(state) {
            let still_held = held(next)
                .into_iter()
                .chain(kept_states.iter().flat_map(|kept| held(*kept)))
                .any(|(other_column, other)| other_column == column && other == root);
            if still_held || !self.value_last_written_by(root, last_gone)? {
                continue;
            }
            batch.delete_cf(&self.cf(column)?, root.as_bytes());
            self.stage_value_use_retired(batch, root)?;
        }
        Ok(())
    }

    /// Retention floors and cursors used to diagnose stalled retirement tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn history_retirement_gates(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
    ) -> Result<String, HistoryRetirementError> {
        Ok(format!(
            "body floor {}, availability floor {}, summary cursor {}, named {:?}, private cursor {}",
            self.read_body_history_floor()?,
            self.read_availability_history_floor()?,
            self.read_cut_summary_retirement_cursor()?,
            self.heights_the_head_names(genesis, rules)?,
            self.private_value_cursor()?,
        ))
    }

    /// The height below which old cuts are gone, as far as the passes came.
    #[cfg(any(test, feature = "test-support"))]
    pub fn history_retirement_cursor(&self) -> Result<u64, HistoryRetirementError> {
        self.read_history_retirement_cursor()
    }

    /// The old cuts below the cursor that stay because the head names them.
    #[cfg(any(test, feature = "test-support"))]
    pub fn history_retirement_held(&self) -> Result<Vec<u64>, HistoryRetirementError> {
        self.read_history_retirement_held()
    }

    fn read_history_retirement_held(&self) -> Result<Vec<u64>, HistoryRetirementError> {
        let Some(bytes) = self
            .db
            .get_cf(&self.cf(schema::CF_RETENTION)?, HISTORY_RETIREMENT_HELD_KEY)?
        else {
            return Ok(Vec::new());
        };
        if !bytes.len().is_multiple_of(8) {
            return Err(HistoryRetirementError::HeldHeightsMalformed);
        }
        let (heights, _) = bytes.as_chunks::<8>();
        Ok(heights
            .iter()
            .map(|height| u64::from_be_bytes(*height))
            .collect())
    }

    fn stage_history_retirement_held(
        &self,
        batch: &mut WriteBatch,
        heights: &[u64],
    ) -> Result<(), HistoryRetirementError> {
        let bytes: Vec<u8> = heights
            .iter()
            .flat_map(|height| height.to_be_bytes())
            .collect();
        batch.put_cf(
            &self.cf(schema::CF_RETENTION)?,
            HISTORY_RETIREMENT_HELD_KEY,
            bytes,
        );
        Ok(())
    }

    fn read_history_retirement_cursor(&self) -> Result<u64, HistoryRetirementError> {
        match self.db.get_cf(
            &self.cf(schema::CF_RETENTION)?,
            HISTORY_RETIREMENT_CURSOR_KEY,
        )? {
            Some(bytes) => <[u8; 8]>::try_from(bytes.as_slice())
                .map(u64::from_be_bytes)
                .map_err(|_| HistoryRetirementError::CursorMalformed),
            // Genesis stays: every node holds it from its bundle.
            None => Ok(1),
        }
    }
}

#[cfg(test)]
#[path = "../tests/retention/history_retirement.rs"]
mod tests;
