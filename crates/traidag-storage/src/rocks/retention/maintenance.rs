use super::{
    AvailabilityHistoryRetirementError, BodyPruningStoreError, BootstrapInstallError,
    CutSummaryRetirementError, FinalizedStateStoreError, HistoryRetirementError, RetentionMetadata,
    RetentionSnapshotActivationError, RetentionStoreError, StateHistoryError, TraiDagStore,
    history_retirement::HistoryRetirementProgress, retention::SLOW_COMPACT_RETIREMENT,
};
use crate::{BodyPruningLimits, PruningPolicy, RetentionDataKind, RetentionFloors};
use std::time::{Duration, Instant};
use tenrai_traidag::{FinalizedHead, GenesisDescriptor, RuleSchedule};
use thiserror::Error;

/// The local limits one retention pass works within.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetentionLimits {
    pub pruning: BodyPruningLimits,
    /// A height whose records stay whatever their age: the checkpoint a node was built with.
    pub kept_height: Option<u64>,
    /// Private notes, capsules and spends stay when their cuts go.
    pub keep_private_rows: bool,
    /// Total compact-query history, including canonical bodies; None uses the body horizon.
    pub compact_history_days: Option<u16>,
}

/// Result of one bounded local retention pass.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetentionMaintenanceOutcome {
    checkpoint_updated: bool,
    pruned_work_bodies: usize,
    retired_availability_cuts: usize,
    released_availability_work_records: usize,
    retired_cut_summaries: usize,
    pruning_pending: bool,
    deferred: bool,
}

#[derive(Debug, Error)]
pub enum RetentionMaintenanceError {
    #[error(transparent)]
    Policy(#[from] crate::PruningPolicyError),
    #[error(transparent)]
    FinalizedState(#[from] FinalizedStateStoreError),
    #[error(transparent)]
    Activation(#[from] RetentionSnapshotActivationError),
    #[error(transparent)]
    Retention(#[from] RetentionStoreError),
    #[error(transparent)]
    Pruning(#[from] BodyPruningStoreError),
    #[error(transparent)]
    AvailabilityHistory(#[from] AvailabilityHistoryRetirementError),
    #[error(transparent)]
    CutSummary(#[from] CutSummaryRetirementError),
    #[error(transparent)]
    History(#[from] HistoryRetirementError),
    #[error(transparent)]
    RecoveryBoundary(#[from] BootstrapInstallError),
    #[error(transparent)]
    StateHistory(#[from] StateHistoryError),
    #[error("retention floor is beyond finalized history")]
    TargetFloorBeyondHead,
}

impl RetentionMaintenanceOutcome {
    pub const fn checkpoint_updated(self) -> bool {
        self.checkpoint_updated
    }

    pub const fn pruned_work_bodies(self) -> usize {
        self.pruned_work_bodies
    }

    pub const fn retired_availability_cuts(self) -> usize {
        self.retired_availability_cuts
    }

    pub const fn released_availability_work_records(self) -> usize {
        self.released_availability_work_records
    }

    pub const fn retired_cut_summaries(self) -> usize {
        self.retired_cut_summaries
    }

    pub const fn pruning_pending(self) -> bool {
        self.pruning_pending
    }

    /// Whether local admission deferred the next destructive retention step.
    pub const fn deferred(self) -> bool {
        self.deferred
    }
}

impl TraiDagStore {
    /// Advances one bounded local pruning pass without changing consensus data.
    pub fn maintain_retention(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        policy: PruningPolicy,
        limits: RetentionLimits,
    ) -> Result<RetentionMaintenanceOutcome, RetentionMaintenanceError> {
        self.maintain_retention_with_admission(genesis, rules, policy, limits, || true)
    }

    /// Advances one bounded local pruning pass while checking admission before writes.
    pub fn maintain_retention_with_admission<F>(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        policy: PruningPolicy,
        limits: RetentionLimits,
        admitted: F,
    ) -> Result<RetentionMaintenanceOutcome, RetentionMaintenanceError>
    where
        F: FnMut() -> bool,
    {
        // Sync any outstanding writes from the previous pass.
        self.sync_unsynced().map_err(RetentionStoreError::from)?;
        let head = self.finalized_head(genesis, rules)?;
        let outcome =
            self.maintain_retention_at(genesis, rules, head, policy, limits, None, admitted);
        let refreshed = self.refresh_retention_state_floor(genesis, rules);
        let outcome = outcome?;
        refreshed?;
        Ok(outcome)
    }

    /// The production retention algorithm with independently scaled local horizons in fixtures.
    /// This never changes chain cadence, committees, provider gates or private anchor obligations.
    #[cfg(any(test, feature = "test-support"))]
    pub fn maintain_retention_with_test_policies(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        body: PruningPolicy,
        compact: PruningPolicy,
        limits: RetentionLimits,
    ) -> Result<RetentionMaintenanceOutcome, RetentionMaintenanceError> {
        self.sync_unsynced().map_err(RetentionStoreError::from)?;
        let head = self.finalized_head(genesis, rules)?;
        let outcome =
            self.maintain_retention_at(genesis, rules, head, body, limits, Some(compact), || true);
        let refreshed = self.refresh_retention_state_floor(genesis, rules);
        let outcome = outcome?;
        refreshed?;
        Ok(outcome)
    }

    #[allow(clippy::too_many_arguments)]
    fn maintain_retention_at<F>(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        head: FinalizedHead,
        policy: PruningPolicy,
        limits: RetentionLimits,
        compact_override: Option<PruningPolicy>,
        mut admitted: F,
    ) -> Result<RetentionMaintenanceOutcome, RetentionMaintenanceError>
    where
        F: FnMut() -> bool,
    {
        let RetentionLimits {
            pruning: pruning_limits,
            ..
        } = limits;
        let compact_policy = selected_compact_policy(
            rules,
            head.height(),
            limits.compact_history_days,
            compact_override,
        )?;
        let transfer_compact = compact_policy.unwrap_or(policy);
        self.configure_retention_transfer_policy(genesis, rules, policy, transfer_compact)
            .map_err(RetentionStoreError::from)?;
        let durable_floor = self.read_body_history_floor()?;
        let provider_cap = self
            .retention_provider_floor_cap()
            .map_err(RetentionStoreError::from)?;
        if provider_cap.is_some_and(|cap| durable_floor > cap) {
            return Ok(RetentionMaintenanceOutcome::deferred_outcome(false));
        }
        if provider_cap
            .is_some_and(|cap| cap == durable_floor && policy.target_floor(head.height()) > cap)
        {
            return Ok(RetentionMaintenanceOutcome::deferred_outcome(false));
        }
        let target_floor = policy
            .target_floor(head.height())
            .min(provider_cap.unwrap_or(u64::MAX))
            .max(durable_floor);
        let metadata = self.load_retention_metadata(genesis)?;
        if metadata.as_ref().is_some_and(|metadata| {
            provider_cap.is_some_and(|cap| {
                metadata
                    .checkpoint()
                    .floors()
                    .floor(RetentionDataKind::Bodies)
                    > cap
            })
        }) {
            return Ok(RetentionMaintenanceOutcome::deferred_outcome(false));
        }
        let compact_cap = self
            .retention_provider_compact_floor_cap()
            .map_err(RetentionStoreError::from)?;
        let durable_compact_floor = self.read_compact_history_floor()?;
        if compact_cap.is_some_and(|cap| {
            durable_compact_floor > cap
                || metadata.as_ref().is_some_and(|metadata| {
                    let floors = metadata.checkpoint().floors();
                    floors
                        .floor(RetentionDataKind::CertifiedCuts)
                        .max(floors.floor(RetentionDataKind::Headers))
                        > cap
                })
        }) {
            return Ok(RetentionMaintenanceOutcome::deferred_outcome(false));
        }
        let compact_floor = compact_policy
            .map_or(target_floor, |policy| policy.target_floor(head.height()))
            .min(target_floor)
            .min(compact_cap.unwrap_or(u64::MAX))
            .max(self.read_compact_history_floor()?)
            .max(metadata.as_ref().map_or(0, |metadata| {
                metadata
                    .checkpoint()
                    .floors()
                    .floor(RetentionDataKind::CertifiedCuts)
            }));
        if target_floor > head.height() {
            if metadata.is_none()
                && self.recovered_snapshot_retention_floor(genesis)? == Some(target_floor)
            {
                return Ok(RetentionMaintenanceOutcome::deferred_outcome(false));
            }
            return Err(RetentionMaintenanceError::TargetFloorBeyondHead);
        }
        if metadata.is_none() && target_floor == 0 {
            return Ok(RetentionMaintenanceOutcome::complete(
                false, 0, 0, 0, 0, false,
            ));
        }
        let mut checkpoint_updated = false;
        let proven = match &metadata {
            Some(metadata) => self
                .has_retention_recovery_proof(metadata)
                .map_err(RetentionStoreError::from)?,
            None => false,
        };
        let pruning_active = self.read_body_pruning_cursor()?.is_some();
        if !pruning_active
            && (!proven || snapshot_due(metadata.as_ref(), head.height(), target_floor, rules))
        {
            if !admitted() {
                return Ok(RetentionMaintenanceOutcome::deferred_outcome(
                    checkpoint_updated,
                ));
            }
            self.advance_retention_checkpoint(
                genesis,
                RetentionFloors::new(compact_floor, compact_floor, target_floor, head.height()),
            )?;
            checkpoint_updated = true;
        }

        let plan = self.plan_next_body_pruning(genesis, pruning_limits)?;
        let Some(plan) = plan else {
            return self.retire_compact_history(
                genesis,
                rules,
                limits,
                checkpoint_updated,
                admitted,
            );
        };
        let prepared = self.prepare_body_pruning_history(&plan, rules);
        if !admitted() {
            return Ok(RetentionMaintenanceOutcome::deferred_outcome(
                checkpoint_updated,
            ));
        }
        let Some(applied) = self.try_apply_prepared_body_pruning(genesis, &plan, prepared)? else {
            return Ok(RetentionMaintenanceOutcome::deferred_outcome(
                checkpoint_updated,
            ));
        };
        Ok(RetentionMaintenanceOutcome::complete(
            checkpoint_updated,
            applied.applied_work_bodies(),
            0,
            0,
            0,
            applied.resume_after().is_some(),
        ))
    }

    /// Delete history covered by a verified local snapshot under soft disk pressure.
    /// Reuse the existing package to keep reclamation within the disk budget.
    pub fn reclaim_retention_with_admission<F>(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        limits: RetentionLimits,
        admitted: F,
    ) -> Result<RetentionMaintenanceOutcome, RetentionMaintenanceError>
    where
        F: FnMut() -> bool,
    {
        self.sync_unsynced().map_err(RetentionStoreError::from)?;
        self.reclaim_retention(genesis, rules, limits, admitted)
    }

    fn reclaim_retention<F>(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        limits: RetentionLimits,
        mut admitted: F,
    ) -> Result<RetentionMaintenanceOutcome, RetentionMaintenanceError>
    where
        F: FnMut() -> bool,
    {
        let pruning_limits = limits.pruning;
        let Some(metadata) = self.load_retention_metadata(genesis)? else {
            return Ok(RetentionMaintenanceOutcome::deferred_outcome(false));
        };
        if self
            .retention_provider_floor_cap()
            .map_err(RetentionStoreError::from)?
            .is_some_and(|cap| {
                metadata
                    .checkpoint()
                    .floors()
                    .floor(RetentionDataKind::Bodies)
                    > cap
            })
        {
            return Ok(RetentionMaintenanceOutcome::deferred_outcome(false));
        }
        if self
            .retention_provider_compact_floor_cap()
            .map_err(RetentionStoreError::from)?
            .is_some_and(|cap| {
                let floors = metadata.checkpoint().floors();
                floors
                    .floor(RetentionDataKind::CertifiedCuts)
                    .max(floors.floor(RetentionDataKind::Headers))
                    > cap
            })
        {
            return Ok(RetentionMaintenanceOutcome::deferred_outcome(false));
        }
        if !self
            .has_retention_recovery_proof(&metadata)
            .map_err(RetentionStoreError::from)?
        {
            return Ok(RetentionMaintenanceOutcome::deferred_outcome(false));
        }

        let plan = self.plan_next_body_pruning(genesis, pruning_limits)?;
        let Some(plan) = plan else {
            return self.retire_compact_history(genesis, rules, limits, false, admitted);
        };
        let prepared = self.prepare_body_pruning_history(&plan, rules);
        if !admitted() {
            return Ok(RetentionMaintenanceOutcome::deferred_outcome(false));
        }
        let Some(applied) = self.try_apply_prepared_body_pruning(genesis, &plan, prepared)? else {
            return Ok(RetentionMaintenanceOutcome::deferred_outcome(false));
        };
        Ok(RetentionMaintenanceOutcome::complete(
            false,
            applied.applied_work_bodies(),
            0,
            0,
            0,
            applied.resume_after().is_some(),
        ))
    }

    fn retire_compact_history(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        limits: RetentionLimits,
        checkpoint_updated: bool,
        mut admitted: impl FnMut() -> bool,
    ) -> Result<RetentionMaintenanceOutcome, RetentionMaintenanceError> {
        let mut allowed = || admitted() && !self.cut_store_busy();
        let mut outcome = RetentionMaintenanceOutcome::deferred_outcome(checkpoint_updated);
        let mut timing = CompactRetirementTiming::new();

        if !allowed() {
            return Ok(outcome);
        }
        if timing
            .measure(CompactPhase::BodyCompletion, || {
                self.complete_body_pruning(genesis)
            })?
            .is_none()
        {
            return Ok(outcome);
        }
        if !allowed() {
            return Ok(outcome);
        }
        let retired = timing.measure(CompactPhase::Availability, || {
            self.retire_availability_history(genesis, rules, limits.pruning)
        })?;
        outcome.retired_availability_cuts = retired.retired_cut_records();
        outcome.released_availability_work_records = retired.released_work_records();
        if !allowed() {
            return Ok(outcome);
        }
        let summaries = timing.measure(CompactPhase::Summaries, || {
            self.retire_cut_summaries(genesis, limits.pruning)
        })?;
        outcome.retired_cut_summaries = summaries.retired_cut_summaries();
        if !allowed() {
            return Ok(outcome);
        }
        let items = timing.measure(CompactPhase::PrivateItems, || {
            self.retire_tsp2_items(limits.pruning, limits.keep_private_rows)
        })?;
        let history = timing.measure(CompactPhase::FinalizedHistory, || {
            self.retire_finalized_history(genesis, rules, limits, allowed)
        })?;
        outcome.deferred = history == HistoryRetirementProgress::Deferred;
        outcome.pruning_pending = retired.pending()
            || summaries.pending()
            || items
            || history != HistoryRetirementProgress::Complete;
        Ok(outcome)
    }
}

enum CompactPhase {
    BodyCompletion,
    Availability,
    Summaries,
    PrivateItems,
    FinalizedHistory,
}

struct CompactRetirementTiming {
    started: Option<Instant>,
    phases: [Duration; 5],
}

impl CompactRetirementTiming {
    fn new() -> Self {
        let enabled = tracing::enabled!(target: "tenrai_traidag_storage::rocks::retention::compact_timing", tracing::Level::DEBUG);
        Self {
            started: enabled.then(Instant::now),
            phases: [Duration::ZERO; 5],
        }
    }

    fn measure<T>(&mut self, phase: CompactPhase, run: impl FnOnce() -> T) -> T {
        let started = self.started.map(|_| Instant::now());
        let result = run();
        if let Some(started) = started {
            self.phases[phase as usize] = started.elapsed();
        }
        result
    }
}

impl Drop for CompactRetirementTiming {
    fn drop(&mut self) {
        let Some(elapsed) = self.started.map(|started| started.elapsed()) else {
            return;
        };
        if elapsed < SLOW_COMPACT_RETIREMENT {
            return;
        }
        let millis = |phase: CompactPhase| self.phases[phase as usize].as_millis();
        tracing::debug!(
            target: "tenrai_traidag_storage::rocks::retention::compact_timing",
            elapsed_ms = elapsed.as_millis(),
            body_completion_ms = millis(CompactPhase::BodyCompletion),
            availability_ms = millis(CompactPhase::Availability),
            summaries_ms = millis(CompactPhase::Summaries),
            private_items_ms = millis(CompactPhase::PrivateItems),
            finalized_history_ms = millis(CompactPhase::FinalizedHistory),
            "compact history retirement pass was slow"
        );
    }
}

impl RetentionMaintenanceOutcome {
    const fn complete(
        checkpoint_updated: bool,
        pruned_work_bodies: usize,
        retired_availability_cuts: usize,
        released_availability_work_records: usize,
        retired_cut_summaries: usize,
        pruning_pending: bool,
    ) -> Self {
        Self {
            checkpoint_updated,
            pruned_work_bodies,
            retired_availability_cuts,
            released_availability_work_records,
            retired_cut_summaries,
            pruning_pending,
            deferred: false,
        }
    }

    const fn deferred_outcome(checkpoint_updated: bool) -> Self {
        Self {
            checkpoint_updated,
            pruned_work_bodies: 0,
            retired_availability_cuts: 0,
            released_availability_work_records: 0,
            retired_cut_summaries: 0,
            pruning_pending: true,
            deferred: true,
        }
    }
}

fn snapshot_due(
    metadata: Option<&RetentionMetadata>,
    head_height: u64,
    target_floor: u64,
    rules: RuleSchedule,
) -> bool {
    if target_floor == 0 {
        return false;
    }
    let Some(metadata) = metadata else {
        return true;
    };
    let checkpoint = metadata.checkpoint();
    if target_floor <= checkpoint.floors().floor(RetentionDataKind::Bodies) {
        return false;
    }
    head_height.saturating_sub(checkpoint.finalized_height())
        >= tenrai_primitives::params::node::RETENTION_CHECKPOINT_INTERVAL_MILLIS
            .div_ceil(
                u64::from(
                    rules
                        .at(head_height)
                        .operating_work()
                        .rate()
                        .target_cut_interval_millis(),
                )
                .max(1),
            )
            .max(1)
}

/// One policy supplies both physical-transfer pins and the compact retirement target.
fn selected_compact_policy(
    rules: RuleSchedule,
    height: u64,
    days: Option<u16>,
    explicit: Option<PruningPolicy>,
) -> Result<Option<PruningPolicy>, crate::PruningPolicyError> {
    if let Some(explicit) = explicit {
        return Ok(Some(explicit));
    }
    days.map(|days| {
        PruningPolicy::new(
            days,
            rules
                .at(height.saturating_add(1))
                .operating_work()
                .rate()
                .target_cut_interval_millis(),
        )
    })
    .transpose()
}

#[cfg(test)]
#[path = "../tests/retention/policy_fixtures.rs"]
mod test_policies;
