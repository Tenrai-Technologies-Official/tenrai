use super::ProducedCutError;
use crate::ordered_index::OrderedIndexNodeReader;
use crate::patricia::NodeReader;
use crate::pos::AppliedSlash;
use crate::state::{
    CutStateBatch, HistoricalAnchorStates, PreparedCutStateBatch, PreparedTransparentExecution,
    TenQExecutionCaches, TransparentWorkReceipt, WorkArtifacts,
};
use crate::{
    AttendanceState, ConsensusProfile, EpochState, EvidenceVerificationContext, ExecutionSet,
    FinalizedAnchorIndex, PosState, RegistrationQueue, ResolvedFinalizedState, ResolvedWorkAnchor,
    RuleSchedule, StakeExecutionContext, select_execution_prefix,
};
use std::time::{Duration, Instant};
use tenrai_primitives::Hash384;

/// Optional execution timings. Prefix execution reads the clock only when
/// the caller requests timings.
#[derive(Clone, Copy, Debug, Default)]
pub struct PrefixTimings {
    pub prepare: Duration,
    /// Spent in `before_execute`.
    pub wait: Duration,
    pub setup: Duration,
    pub execute: Duration,
    pub finish: Duration,
    pub hash: Duration,
}

struct PrefixClock<'a> {
    timings: Option<&'a mut PrefixTimings>,
    last: Option<Instant>,
}

impl<'a> PrefixClock<'a> {
    fn new(timings: Option<&'a mut PrefixTimings>) -> Self {
        let last = timings.is_some().then(Instant::now);
        Self { timings, last }
    }

    fn lap(&mut self, step: fn(&mut PrefixTimings) -> &mut Duration) {
        if let (Some(timings), Some(last)) = (self.timings.as_deref_mut(), self.last) {
            let now = Instant::now();
            *step(timings) = now.saturating_duration_since(last);
            self.last = Some(now);
        }
    }
}

/// The work a cut executes, for a producer that runs the prefix itself.
pub struct PrefixWork<'a, R>
where
    R: NodeReader,
{
    pub artifacts: &'a WorkArtifacts,
    pub historical: HistoricalAnchorStates<'a, R, R, R, R>,
    pub tenq_caches: TenQExecutionCaches,
    /// Historical committee resolver for evidence; only tests without evidence may omit it.
    pub evidence: Option<EvidenceVerificationContext<'a>>,
}

/// Source of the executed prefix for a cut.
#[allow(clippy::large_enum_variant)]
pub enum PrefixExecution<'a, R>
where
    R: NodeReader,
{
    Run(PrefixWork<'a, R>),
    /// Run earlier on the same predecessor; the cut checks it against its own inputs first.
    Executed(&'a ExecutedPrefix),
}

pub struct PrefixInputs<'a, R>
where
    R: NodeReader,
{
    pub rules: RuleSchedule,
    pub predecessor: ResolvedFinalizedState,
    pub predecessor_epoch_state: &'a EpochState,
    pub predecessor_stake: &'a PosState,
    pub queue: &'a RegistrationQueue,
    pub anchors: &'a FinalizedAnchorIndex,
    pub work: PrefixWork<'a, R>,
    pub reader: &'a R,
    pub timings: Option<&'a mut PrefixTimings>,
    /// Threads that prepare the blocks; one keeps it on the calling thread. The result is the
    /// same for every count.
    pub workers: usize,
    /// Runs once the blocks are prepared and before their spends execute, so a caller can let a
    /// cache it fills meanwhile finish first. It never changes what the prefix computes.
    pub before_execute: Option<&'a dyn Fn()>,
}

/// The registered work a cut executes, already run. It depends on the finalized predecessor
/// alone, so it can run before the proposal that completes the cut exists.
#[derive(Debug)]
pub struct ExecutedPrefix {
    params_hash: Hash384,
    predecessor: ResolvedFinalizedState,
    epoch_state: EpochState,
    stake: PosState,
    queue_root: Hash384,
    anchors: Vec<(Hash384, u64, ResolvedWorkAnchor)>,
    checked_evidence: bool,
    pub(super) executed_entries: usize,
    pub(super) execution_set: ExecutionSet,
    pub(super) receipts: Vec<TransparentWorkReceipt>,
    pub(super) applied_slashes: Vec<AppliedSlash>,
    pub(super) slashed_principal: u128,
    pub(super) burned_outputs: u128,
    pub(super) prepared: PreparedCutStateBatch,
}

impl ExecutedPrefix {
    pub const fn predecessor(&self) -> ResolvedFinalizedState {
        self.predecessor
    }

    /// Whether the evidence in the executed work was checked against historical committees.
    pub const fn checked_evidence(&self) -> bool {
        self.checked_evidence
    }

    /// The outputs of `outpoints` that are still unspent after this work, read over the finalized
    /// nodes `base`: what an ENTER of the cut may still spend.
    pub fn unspent_after<R>(
        &self,
        base: &R,
        outpoints: impl IntoIterator<Item = crate::OutPoint>,
    ) -> Result<std::collections::BTreeSet<crate::OutPoint>, crate::UtxoMapError>
    where
        R: NodeReader + OrderedIndexNodeReader,
    {
        let staged: std::collections::BTreeMap<Hash384, Vec<u8>> = self
            .prepared
            .state_nodes()
            .map(|(id, bytes)| (id, bytes.to_vec()))
            .collect();
        let reader = crate::state::StagedNodeReader::new(base, &staged);
        let mut unspent = std::collections::BTreeSet::new();
        for outpoint in outpoints {
            if self.prepared.utxos().get(&reader, outpoint)?.is_some() {
                unspent.insert(outpoint);
            }
        }
        Ok(unspent)
    }

    /// Whether this prefix ran on exactly these inputs, so a cut built from them may use it.
    pub fn executed_on(
        &self,
        profile: ConsensusProfile,
        predecessor: ResolvedFinalizedState,
        epoch_state: &EpochState,
        stake: &PosState,
        queue: &RegistrationQueue,
        anchors: &FinalizedAnchorIndex,
    ) -> bool {
        self.params_hash == profile.params_hash()
            && self.predecessor == predecessor
            && self.epoch_state == *epoch_state
            && self.stake == *stake
            && self.queue_root == queue.root()
            && self
                .anchors
                .iter()
                .all(|&(work_ref, registration_height, anchor)| {
                    anchors.resolve(work_ref, registration_height) == Ok(anchor)
                })
    }
}

/// Runs the registered work the next cut executes: the same steps, in the same order, as a cut
/// that runs its prefix itself.
pub fn execute_prefix<R>(input: PrefixInputs<'_, R>) -> Result<ExecutedPrefix, ProducedCutError>
where
    R: NodeReader + OrderedIndexNodeReader + Sync,
{
    let mut clock = PrefixClock::new(input.timings);
    let rules = input.rules;
    let predecessor = input.predecessor;
    let previous = predecessor.state();
    let height = predecessor
        .head()
        .height()
        .checked_add(1)
        .ok_or(ProducedCutError::HeightOverflow)?;
    let profile = rules.at(height);
    let prefix = select_execution_prefix(input.queue.entries(), profile.execution_limits())?;
    let execution_set = ExecutionSet::from_entries(&prefix.entries)?;
    let work = input.work;
    let execution_epoch = profile.epoch_rules().epoch_at_finalized_height(height);
    let preparing =
        crate::read_purpose::enter_read_purpose(crate::read_purpose::ReadPurpose::PrefixPrepare);
    let execution = match work.evidence {
        Some(evidence) => PreparedTransparentExecution::prepare_with_evidence(
            rules,
            execution_epoch,
            predecessor,
            input.queue,
            profile.execution_limits(),
            input.anchors,
            work.artifacts,
            &work.historical,
            &work.tenq_caches,
            evidence,
            input.workers,
        )?,
        None => PreparedTransparentExecution::prepare(
            rules,
            execution_epoch,
            predecessor,
            input.queue,
            profile.execution_limits(),
            input.anchors,
            work.artifacts,
            &work.historical,
            &work.tenq_caches,
            input.workers,
        )?,
    };
    drop(preparing);
    clock.lap(|timings| &mut timings.prepare);
    if let Some(before_execute) = input.before_execute {
        before_execute();
    }
    clock.lap(|timings| &mut timings.wait);
    let anchors = prefix
        .entries
        .iter()
        .map(|entry| {
            let registered = entry.registered();
            let anchor = input
                .anchors
                .resolve(registered.work_ref(), registered.registration_height())
                .map_err(crate::state::TransparentWorkPreparationError::from)?;
            Ok((
                registered.work_ref(),
                registered.registration_height(),
                anchor,
            ))
        })
        .collect::<Result<Vec<_>, ProducedCutError>>()?;

    let mut batch = CutStateBatch::new(
        StakeExecutionContext::from_profile(profile, height)?,
        crate::UtxoMap::from_root(previous.utxo().root()),
        crate::KeyRegistry::from_root(previous.key_registry_root()),
        input.predecessor_stake.clone(),
        input.reader,
        input.reader,
        input.reader,
        input.reader,
        input.reader,
    );
    let active_snapshot_source_height = input.predecessor_epoch_state.snapshot_source_height(
        rules,
        input.reader,
        execution_epoch,
    )?;
    let base_utxos = crate::UtxoMap::from_root(previous.utxo().root());
    let base_key_registry = crate::KeyRegistry::from_root(previous.key_registry_root());
    let attendance = AttendanceState::from_root(previous.attendance_root()).load(input.reader)?;
    let closed_attendance = attendance
        .latest_closed_epoch()
        .filter(|summary| summary.epoch().checked_add(1) == Some(execution_epoch));
    clock.lap(|timings| &mut timings.setup);
    let receipts = execution.execute_with_evidence(&mut batch, work.evidence)?;
    batch.activate_scheduled_validator_updates(profile, closed_attendance)?;
    batch.release_retired_exit_positions(profile, active_snapshot_source_height)?;
    clock.lap(|timings| &mut timings.execute);
    let update = batch.finish()?;
    update.require_system_transitions()?;
    clock.lap(|timings| &mut timings.finish);
    let prepared = update.prepare(
        &base_utxos,
        &base_key_registry,
        input.predecessor_stake,
        input.reader,
    )?;
    clock.lap(|timings| &mut timings.hash);
    Ok(ExecutedPrefix {
        params_hash: profile.params_hash(),
        predecessor,
        epoch_state: input.predecessor_epoch_state.clone(),
        stake: input.predecessor_stake.clone(),
        queue_root: input.queue.root(),
        anchors,
        checked_evidence: work.evidence.is_some(),
        executed_entries: prefix.entries.len(),
        execution_set,
        receipts,
        applied_slashes: update.applied_slashes().to_vec(),
        slashed_principal: update.slashed_principal(),
        burned_outputs: update.burned_outputs(),
        prepared,
    })
}
