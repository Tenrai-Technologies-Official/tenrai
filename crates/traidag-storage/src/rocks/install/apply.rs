use super::{
    ApplicationColumn, ApplicationRecord, CertifiedCutInstall, CertifiedCutInstallError,
    CertifiedCutInstallLimits, CertifiedCutInstallOutcome, CertifiedCutRecordLimits,
    ExpectedFinalizedHead, FINALITY_HALT_KEY, FINALITY_HALT_VALUE, FINALIZED_HEAD_KEY,
    SAFETY_EVIDENCE_PREFIX, StateWrite,
};
use crate::{
    ArchiveVerificationCheckpoint, CommitBudget, CommitBudgetLimits, CommitBudgetUsage,
    CommitClass, FinalizedStateLocator, FinalizedStateStoreError, RawCertifiedCutRecord,
    RocksEpochSnapshotResolver,
};
use rocksdb::{DB, WriteBatch};
use std::{
    cmp::Ordering,
    collections::BTreeMap,
    sync::{Arc, Weak},
};
use tenrai_primitives::{Hash384, params::staking::MAX_VALIDATOR_RECORDS};
use tenrai_traidag::{
    AvailabilityQueue, ConsensusCutVerifier, DecodedFinalizedHeadRecord,
    FINALIZED_HEAD_RECORD_BYTES, FinalizedHead, GenesisDescriptor, RuleSchedule, StateCommitment,
};

use super::super::cut_summary::{WORK_REWARD_INDEX_KEY_BYTES, WORK_REWARD_INDEX_VALUE_BYTES};
use super::super::transaction_location::{
    PreparedTransactionLocationRecords, append_install_records, prepare_new_install_records,
    replay_records_match, reserve_install_records,
};
use super::super::{
    StoreInstallLockGuard, TraiDagStore,
    archive_checkpoint::ARCHIVE_VERIFICATION_CHECKPOINT_KEY,
    availability_history::{AVAILABILITY_HISTORY_RECORD_PREFIX_BYTES, AvailabilityHistoryRecord},
    index_hold::{HeldNodes, IndexHold},
    node_cache::NodeCache,
    schema,
    state_release::{PrecheckedState, StateReleasePlan, StoredNodes},
};

mod batch;
mod checks;
use batch::*;

/// Bound the wait for an in-flight state check.
const PRECHECK_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

struct PreparedInstall<'a> {
    request: &'a CertifiedCutInstall,
    raw_record: Vec<u8>,
    execution_record: Vec<u8>,
    head: [u8; FINALIZED_HEAD_RECORD_BYTES],
    finalized_transactions: PreparedTransactionLocationRecords,
    state_nodes: &'a [StateWrite],
    usage: CommitBudgetUsage,
}

/// A checked write bound to the store that verified and framed its records.
pub struct CheckedCutInstall {
    install: CertifiedCutInstall,
    limits: CertifiedCutInstallLimits,
    release: StateReleasePlan,
    frames: Option<Vec<Vec<u8>>>,
    /// What a check found stored under the new state nodes' keys.
    stored: Option<StoredNodes>,
    store: Weak<DB>,
}

impl CheckedCutInstall {
    pub fn state_nodes(&self) -> &[StateWrite] {
        self.install.state_nodes()
    }
}

/// Cache updates for a durable cut. Apply or drop after releasing the engine lock.
pub struct InstalledNodes {
    cache: Arc<NodeCache>,
    /// Where the address index finds the cut's nodes, while the node keeps the index.
    hold: Option<Arc<IndexHold>>,
    height: u64,
    released: Vec<Hash384>,
    expired: Vec<Hash384>,
    written: Vec<StateWrite>,
}

impl InstalledNodes {
    pub fn apply(mut self) {
        self.apply_now();
    }

    fn apply_now(&mut self) {
        let (released, expired, written) = (
            std::mem::take(&mut self.released),
            std::mem::take(&mut self.expired),
            std::mem::take(&mut self.written),
        );
        if released.is_empty() && expired.is_empty() && written.is_empty() {
            return;
        }
        let started = std::time::Instant::now();
        let written = written
            .into_iter()
            .map(|write| {
                let (id, bytes) = write.into_parts();
                (id, Arc::new(bytes))
            })
            .collect::<Vec<_>>();
        // The index reads the nodes the cut wrote and those it replaced, shared with the cache.
        if let Some(hold) = &self.hold {
            let mut nodes = written.iter().cloned().collect::<HeldNodes>();
            nodes.extend(
                released
                    .iter()
                    .filter_map(|id| Some((*id, self.cache.peek(*id)?))),
            );
            hold.hold_nodes(self.height, nodes);
        }
        self.cache.demote(&released);
        self.cache.forget(&expired);
        let nodes = written.len();
        self.cache.put_shared(written);
        tracing::debug!(
            height = self.height,
            nodes,
            released = released.len(),
            micros = started.elapsed().as_micros(),
            "store cached the nodes of a cut"
        );
    }
}

impl Drop for InstalledNodes {
    fn drop(&mut self) {
        self.apply_now();
    }
}

impl std::fmt::Debug for InstalledNodes {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("InstalledNodes")
            .field("height", &self.height)
            .field("written", &self.written.len())
            .field("released", &self.released.len())
            .field("expired", &self.expired.len())
            .finish()
    }
}

impl<'a> PreparedInstall<'a> {
    fn new(
        store: &TraiDagStore,
        request: &'a CertifiedCutInstall,
        limits: CertifiedCutInstallLimits,
    ) -> Result<Self, CertifiedCutInstallError> {
        let canonical = RawCertifiedCutRecord::new(
            request.record().candidate(),
            request.record().certificate().clone(),
            request.record().availability_receipt().clone(),
            request.record().transition_proof().clone(),
            request.record().parent_precommit_receipt().clone(),
        )?;
        let raw_record = canonical.encode();
        let state = StateCommitment::from_bytes(request.state_commitment())?;
        let candidate = canonical.candidate();
        if state != candidate.state() || state.encode().as_slice() != request.state_commitment() {
            return Err(CertifiedCutInstallError::StateCommitmentMismatch);
        }
        let state_nodes = ordered_state_nodes(request.state_nodes())?;
        match request.availability_queue() {
            Some(record) if record.key() == state.availability_queue_root() => {}
            Some(_) => return Err(CertifiedCutInstallError::AvailabilityQueueRootMismatch),
            None if state.availability_queue_root() != AvailabilityQueue::empty_root() => {
                return Err(CertifiedCutInstallError::AvailabilityQueueRootMismatch);
            }
            None => {}
        }
        if request.availability_queue().is_some() && request.availability_artifacts().is_none() {
            return Err(CertifiedCutInstallError::AvailabilityArtifactsRequired);
        }
        if request
            .registration()
            .is_some_and(|record| !record.entries().is_empty())
            && request.availability_artifacts().is_none()
        {
            return Err(CertifiedCutInstallError::AvailabilityArtifactsRequired);
        }
        if let Some(artifacts) = request.availability_artifacts() {
            let registration = request
                .registration()
                .ok_or(CertifiedCutInstallError::AvailabilityRegistrationRequired)?;
            let mut registered = registration
                .entries()
                .iter()
                .map(|entry| entry.registered().block_id())
                .collect::<Vec<_>>();
            registered.sort_unstable();
            if artifacts.record().selected_block_ids() != registered {
                return Err(CertifiedCutInstallError::AvailabilityRegistrationMismatch);
            }
            if !request.has_complete_history() {
                return Err(CertifiedCutInstallError::AvailabilityHistoryIncomplete);
            }
        }
        if request
            .state_values()
            .iter()
            .any(|record| record.key() == state.availability_queue_root())
        {
            return Err(CertifiedCutInstallError::AvailabilityQueueStateValueCollision);
        }
        let daa_state = request.daa_state();
        if daa_state.commitment() != state.daa_root() {
            return Err(CertifiedCutInstallError::DaaStateRootMismatch);
        }
        daa_state.require_post_state_height(state.height())?;
        let emission_state = request.emission_state();
        if emission_state.commitment() != state.emission_root() {
            return Err(CertifiedCutInstallError::EmissionStateRootMismatch);
        }
        emission_state.require_height(state.height())?;
        let emission_accounting = request.emission_accounting();
        if emission_accounting.commitment() != state.emission_accounting_root() {
            return Err(CertifiedCutInstallError::EmissionAccountingRootMismatch);
        }

        let predecessor = request.predecessor().decode()?;
        let commitment = candidate.commitment();
        if predecessor.chain_id() != commitment.chain_id()
            || predecessor.cut_id() != commitment.previous_cut_id()
            || predecessor.height().checked_add(1) != Some(commitment.height())
            || predecessor.pacing_slot().checked_add(1) != Some(commitment.pacing_slot())
        {
            return Err(CertifiedCutInstallError::PredecessorMismatch);
        }

        let head = head_bytes(&canonical)?;
        let finalized = tenrai_traidag::FinalizedHead::decode_record(&head)?;
        request.execution().require_finalized_cut(
            finalized,
            candidate.commitment(),
            limits.maximum_execution_work_ids(),
        )?;
        let execution_record = request.execution().encode();
        validate_records(request, state_nodes, limits.records())?;
        let finalized_transactions = prepare_new_install_records(
            store,
            request.finalized_transactions(),
            finalized,
            request.execution().work_ids(),
            request.maximum_finalized_transaction_records(),
        )?;
        let usage = preflight_budget(
            request,
            &raw_record,
            &execution_record,
            &finalized_transactions,
            state_nodes,
            limits.commit_budget(),
        )?;
        Ok(Self {
            request,
            raw_record,
            execution_record,
            head,
            finalized_transactions,
            state_nodes,
            usage,
        })
    }

    fn cut_id(&self) -> Hash384 {
        self.request.cut_id()
    }

    fn height(&self) -> u64 {
        self.request.record().candidate().commitment().height()
    }
}

impl TraiDagStore {
    /// Gives a waiting validator head read priority at maintenance boundaries.
    pub fn finalized_head_for_finality(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
    ) -> Result<FinalizedHead, FinalizedStateStoreError> {
        let _priority = CutCount::enter(&self.cuts_in_store);
        let started =
            tracing::enabled!(target: "tenrai_node::finality_timing", tracing::Level::DEBUG)
                .then(std::time::Instant::now);
        self.finalized_head_with_timing(genesis, rules, started)
    }

    /// Durably installs one already-validated certified cut in a synchronous batch.
    pub(crate) fn install_certified_cut(
        &self,
        request: &CertifiedCutInstall,
        limits: CertifiedCutInstallLimits,
    ) -> Result<CertifiedCutInstallOutcome, CertifiedCutInstallError> {
        let _guard = self.lock_install()?;
        let (prepared, current) = self.prepare_on_head(request, limits)?;
        let mut prechecked = self.take_prechecked(&prepared, current);
        let stored_ahead = prechecked.as_mut().and_then(PrecheckedState::take_stored);
        let stored_here = self.assert_new_records(&prepared, prechecked.is_some())?;
        let stored = stored_ahead.or(stored_here);
        let release = self.plan_install_release(&prepared, current, prechecked)?;
        let frames = self.frame_state_nodes(prepared.state_nodes)?;
        let height = prepared.height();
        let outcome = self.write_install(
            prepared,
            current,
            &release,
            frames.as_deref(),
            stored.as_ref(),
        )?;
        self.installed_nodes_of(height, release, request.state_nodes().to_vec())
            .apply();
        Ok(outcome)
    }

    fn installed_nodes_of(
        &self,
        height: u64,
        release: StateReleasePlan,
        written: Vec<StateWrite>,
    ) -> InstalledNodes {
        let (released, expired) = release.into_cache_changes();
        InstalledNodes {
            cache: Arc::clone(&self.nodes),
            hold: self.index_hold_for_install(),
            height,
            released,
            expired,
            written,
        }
    }

    /// Every check of `install_certified_cut` without the write, so callers can run the slow
    /// reads before they take their own locks. The release plan holds only on this same head.
    pub(crate) fn check_certified_cut(
        &self,
        request: CertifiedCutInstall,
        limits: CertifiedCutInstallLimits,
    ) -> Result<CheckedCutInstall, CertifiedCutInstallError> {
        let asked = std::time::Instant::now();
        let guard = self.lock_install()?;
        let started = std::time::Instant::now();
        let (prepared, current) = self.prepare_on_head(&request, limits)?;
        let prepare = started.elapsed();
        let mut prechecked = self.take_prechecked(&prepared, current);
        let stored_ahead = prechecked.as_mut().and_then(PrecheckedState::take_stored);
        let stored_here = self.assert_new_records(&prepared, prechecked.is_some())?;
        let stored = stored_ahead.or(stored_here);
        let records = started.elapsed();
        let release = self.plan_install_release(&prepared, current, prechecked)?;
        let releases = started.elapsed();
        let height = prepared.height();
        drop(guard);
        let frames = self.frame_state_nodes(request.state_nodes())?;
        tracing::debug!(
            height,
            lock_us = started.saturating_duration_since(asked).as_micros(),
            prepare = prepare.as_millis(),
            records = records.saturating_sub(prepare).as_millis(),
            releases = releases.saturating_sub(records).as_millis(),
            state_frames_us = started.elapsed().saturating_sub(releases).as_micros(),
            "store prepared a cut check"
        );
        Ok(CheckedCutInstall {
            install: request,
            limits,
            release,
            frames,
            stored,
            store: Arc::downgrade(&self.db),
        })
    }

    /// Writes a checked cut after confirming that its durable predecessor is still current.
    pub fn install_checked_cut(
        &self,
        checked: &CheckedCutInstall,
    ) -> Result<CertifiedCutInstallOutcome, CertifiedCutInstallError> {
        let outcome = self.write_checked_cut(checked)?;
        let height = checked.install.record().candidate().commitment().height();
        self.installed_nodes_of(
            height,
            checked.release.clone(),
            checked.state_nodes().to_vec(),
        )
        .apply();
        Ok(outcome)
    }

    /// Install the cut and hand deferred cache updates back to the caller.
    pub fn install_checked_cut_cached_later(
        &self,
        checked: CheckedCutInstall,
    ) -> Result<(CertifiedCutInstallOutcome, InstalledNodes), CertifiedCutInstallError> {
        let outcome = self.write_checked_cut(&checked)?;
        let height = checked.install.record().candidate().commitment().height();
        let nodes =
            self.installed_nodes_of(height, checked.release, checked.install.into_state_nodes());
        Ok((outcome, nodes))
    }

    fn write_checked_cut(
        &self,
        checked: &CheckedCutInstall,
    ) -> Result<CertifiedCutInstallOutcome, CertifiedCutInstallError> {
        if checked.store.as_ptr() != Arc::as_ptr(&self.db) {
            return Err(CertifiedCutInstallError::CheckedStoreMismatch);
        }
        let asked = std::time::Instant::now();
        let _guard = self.lock_install()?;
        let started = std::time::Instant::now();
        let (prepared, current) = self.prepare_on_head(&checked.install, checked.limits)?;
        let prepare = started.elapsed();
        let height = prepared.height();
        let outcome = self.write_install(
            prepared,
            current,
            &checked.release,
            checked.frames.as_deref(),
            checked.stored.as_ref(),
        )?;
        tracing::debug!(
            height,
            lock = started.saturating_duration_since(asked).as_millis(),
            lock_us = started.saturating_duration_since(asked).as_micros(),
            prepare = prepare.as_millis(),
            write = started.elapsed().saturating_sub(prepare).as_millis(),
            "store installed a cut"
        );
        Ok(outcome)
    }

    fn lock_install(&self) -> Result<CutInStore<'_>, CertifiedCutInstallError> {
        let counted = CutCount::enter(&self.cuts_in_store);
        let lock = self
            .acquire_install_lock()
            .map_err(|_| CertifiedCutInstallError::InstallLockPoisoned)?;
        Ok(CutInStore {
            _counted: counted,
            _lock: lock,
        })
    }

    /// Holds the install lock while `held` runs, as a slow cut check holds it.
    #[cfg(any(test, feature = "test-support"))]
    pub fn hold_install_lock_while(&self, held: impl FnOnce()) {
        let _guard = self
            .lock_install()
            .expect("the install lock is not poisoned");
        held();
    }

    /// Places the cut on the durable head, refusing replays, conflicting finality and stale or
    /// foreign predecessors.
    fn prepare_on_head<'a>(
        &self,
        request: &'a CertifiedCutInstall,
        limits: CertifiedCutInstallLimits,
    ) -> Result<(PreparedInstall<'a>, DecodedFinalizedHeadRecord), CertifiedCutInstallError> {
        self.assert_not_halted()?;
        let prepared = PreparedInstall::new(self, request, limits)?;
        self.assert_install_identity(&prepared)?;
        let current = match self.read_durable_head()? {
            None => return Err(CertifiedCutInstallError::GenesisHeadRequired),
            Some(current) => {
                if current.encode() == prepared.head {
                    self.assert_complete_replay(&prepared)?;
                    return Err(CertifiedCutInstallError::Replay);
                }
                if current.height() == prepared.height() {
                    self.persist_finality_conflict(
                        prepared.request.record(),
                        prepared.request.rules(),
                        current,
                        prepared.request.availability_limits(),
                        limits.commit_budget(),
                    )?;
                    return Err(CertifiedCutInstallError::FinalityConflict {
                        height: prepared.height(),
                    });
                }
                if current.height() > prepared.height() {
                    return Err(CertifiedCutInstallError::StaleCut);
                }
                if current.encode() != *request.predecessor().as_bytes() {
                    return Err(CertifiedCutInstallError::HeadMismatch);
                }
                current
            }
        };
        Ok((prepared, current))
    }

    /// `state_nodes_checked` when a check ahead of this install found the new state nodes clash
    /// with nothing stored.
    fn assert_new_records(
        &self,
        prepared: &PreparedInstall<'_>,
        state_nodes_checked: bool,
    ) -> Result<Option<StoredNodes>, CertifiedCutInstallError> {
        let started = std::time::Instant::now();
        self.assert_new_finality_records(prepared)?;
        let finality = started.elapsed();
        let stored = self.assert_immutable_state_records(prepared, state_nodes_checked)?;
        let state = started.elapsed();
        self.assert_committee_members(prepared)?;
        self.assert_availability_artifact_records(prepared)?;
        self.assert_new_application_records(prepared)?;
        tracing::debug!(
            height = prepared.height(),
            finality = finality.as_millis(),
            state = state.saturating_sub(finality).as_millis(),
            rest = started.elapsed().saturating_sub(state).as_millis(),
            state_nodes = prepared.state_nodes.len(),
            prechecked = state_nodes_checked,
            "store checked the new records of a cut"
        );
        Ok(stored)
    }

    fn plan_install_release(
        &self,
        prepared: &PreparedInstall<'_>,
        current: DecodedFinalizedHeadRecord,
        prechecked: Option<PrecheckedState>,
    ) -> Result<StateReleasePlan, CertifiedCutInstallError> {
        let after = StateCommitment::from_bytes(prepared.request.state_commitment())?;
        Ok(self.plan_state_release(current, &after, prepared.state_nodes, prechecked)?)
    }

    /// Check node conflicts and releases while the votes arrive. Reuse the result
    /// for the exact state and predecessor. Return `false` if the head changed.
    pub fn precheck_install_state(
        &self,
        head: &[u8],
        after: &[u8],
        state_nodes: Arc<[StateWrite]>,
    ) -> Result<bool, CertifiedCutInstallError> {
        let Some(current) = self.read_durable_head()? else {
            return Ok(false);
        };
        if current.encode().as_slice() != head {
            return Ok(false);
        }
        let after_state = StateCommitment::from_bytes(after)?;
        let Some(running) = self
            .state_history
            .begin_precheck(head, after, state_nodes.clone())
        else {
            return Ok(false);
        };
        let checking = std::time::Instant::now();
        #[cfg(feature = "measurement")]
        crate::rocks::clash_probe::label(after_state.height(), "precheck");
        let stored = self.stored_state_nodes(&state_nodes)?;
        let records = checking.elapsed();
        let (released, changes) = crate::rocks::reads::side_by_side(
            || {
                self.state_history
                    .keeps_recent()
                    .then(|| self.prechecked_release(current, &after_state, &state_nodes))
                    .flatten()
            },
            || self.prechecked_anchor_changes(current, &after_state, &state_nodes),
        );
        running.finish(PrecheckedState::new(released, changes).with_stored(stored));
        tracing::debug!(
            height = after_state.height(),
            nodes = state_nodes.len(),
            records = records.as_millis(),
            releases = checking.elapsed().saturating_sub(records).as_millis(),
            "store checked a cut's state ahead"
        );
        Ok(true)
    }

    fn take_prechecked(
        &self,
        prepared: &PreparedInstall<'_>,
        current: DecodedFinalizedHeadRecord,
    ) -> Option<PrecheckedState> {
        self.state_history.take_prechecked(
            &current.encode(),
            prepared.request.state_commitment(),
            prepared.state_nodes,
            PRECHECK_WAIT,
        )
    }

    /// Writes the cut under the install lock. A state node the store held byte for byte when it
    /// was checked is not written again while no node deletion was committed since; the release
    /// bookkeeping still names every node of the cut.
    fn write_install(
        &self,
        prepared: PreparedInstall<'_>,
        current: DecodedFinalizedHeadRecord,
        release: &StateReleasePlan,
        frames: Option<&[Vec<u8>]>,
        stored: Option<&StoredNodes>,
    ) -> Result<CertifiedCutInstallOutcome, CertifiedCutInstallError> {
        let finalized = FinalizedHead::decode_record(&prepared.head)?;
        // An archive needs every state, so the first deleted node ends its claim.
        let archive_checkpoint = self
            .next_archive_checkpoint(current, finalized, prepared.request.has_complete_history())?
            .filter(|_| !release.deletes_nodes());
        let skip = stored.and_then(|stored| {
            stored.skippable(
                self.state_history.node_deletions(),
                prepared.state_nodes.len(),
            )
        });
        let batching = std::time::Instant::now();
        let (batch, skipped) =
            self.install_batch(&prepared, archive_checkpoint, release, frames, skip)?;
        let syncing = std::time::Instant::now();
        self.write_sync(batch)?;
        if release.deletes_state_nodes() {
            self.state_history.note_node_deletions();
        }
        let synced = std::time::Instant::now();
        self.note_state_release(release);
        let deferring = std::time::Instant::now();
        self.defer_expiry_with(prepared.state_nodes, release);
        tracing::debug!(
            height = prepared.height(),
            batch = syncing.saturating_duration_since(batching).as_millis(),
            sync = synced.saturating_duration_since(syncing).as_millis(),
            release_us = deferring.saturating_duration_since(synced).as_micros(),
            deferred_us = deferring.elapsed().as_micros(),
            released = release.released(),
            taken_back = release.taken_back(),
            deleted = release.deleted(),
            nodes = prepared.state_nodes.len(),
            nodes_held = skipped.nodes,
            held_kib = skipped.bytes / 1024,
            held_checked = stored.is_some(),
            held_valid = skip.is_some(),
            "store wrote a cut"
        );
        Ok(CertifiedCutInstallOutcome::new(
            prepared.cut_id(),
            prepared.height(),
            prepared.usage,
        ))
    }

    /// Stores verified conflicting cut evidence and stops finality.
    pub fn record_verified_finality_conflict(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        record: &RawCertifiedCutRecord,
        limits: CertifiedCutInstallLimits,
    ) -> Result<(), CertifiedCutInstallError> {
        {
            let _guard = self
                .install_lock
                .lock()
                .map_err(|_| CertifiedCutInstallError::InstallLockPoisoned)?;
            self.assert_not_halted()?;
        }
        let record = self.verify_historical_finality_conflict(genesis, rules, record)?;
        let _guard = self
            .install_lock
            .lock()
            .map_err(|_| CertifiedCutInstallError::InstallLockPoisoned)?;
        self.assert_not_halted()?;

        let current = self
            .read_durable_head()?
            .ok_or(CertifiedCutInstallError::GenesisHeadRequired)?;
        let height = record.candidate().commitment().height();
        self.persist_finality_conflict(
            &record,
            rules.id_at(height),
            current,
            rules.widest().availability_batch_limits(),
            limits.commit_budget(),
        )?;
        Err(CertifiedCutInstallError::FinalityConflict { height })
    }

    fn verify_historical_finality_conflict(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        record: &RawCertifiedCutRecord,
    ) -> Result<RawCertifiedCutRecord, CertifiedCutInstallError> {
        let record = RawCertifiedCutRecord::decode_with_limits(
            &record.encode(),
            rules.widest_committee_limits().max_active_validators,
            rules.widest().availability_batch_limits(),
            Some(record.cut_id()),
        )?;
        let height = record.candidate().commitment().height();
        if height == 0 {
            return Err(CertifiedCutInstallError::FinalityConflictGenesis);
        }

        let head = self.finalized_head(genesis, rules)?;
        if height > head.height() {
            return Err(CertifiedCutInstallError::FinalityConflictFuture {
                height,
                head_height: head.height(),
            });
        }
        let stored_id = self
            .cut_id_at_height(height)?
            .ok_or(CertifiedCutInstallError::FinalityConflictHeightMissing { height })?;
        if stored_id == record.cut_id() {
            return Err(CertifiedCutInstallError::FinalityConflictSameCut);
        }

        let genesis_head = genesis.finalized_head();
        let genesis_state = self
            .finalized_state_at(
                genesis,
                rules,
                FinalizedStateLocator::new(0, genesis_head.cut_id(), genesis_head.state_root()),
            )?
            .resolved();
        let predecessor_height = height
            .checked_sub(1)
            .ok_or(CertifiedCutInstallError::FinalityConflictGenesis)?;
        let predecessor = if predecessor_height == 0 {
            genesis_state
        } else {
            let predecessor_locator = self
                .finalized_locator_at(genesis, rules, predecessor_height)?
                .ok_or(CertifiedCutInstallError::FinalityConflictHeightMissing {
                    height: predecessor_height,
                })?;
            self.finalized_state_at(genesis, rules, predecessor_locator)?
                .resolved()
        };
        let resolver = RocksEpochSnapshotResolver::new(self, rules, genesis, genesis_state)?;
        ConsensusCutVerifier::new(rules, genesis)?.verify(
            record.candidate(),
            record.certificate().clone(),
            record.transition_proof(),
            predecessor,
            &resolver,
        )?;
        Ok(record)
    }
}

#[cfg(test)]
#[path = "tests/apply.rs"]
mod tests;

/// A cut check or install while it waits for or holds the install lock; long reads of a view
/// step aside while any is counted.
struct CutInStore<'store> {
    _counted: CutCount<'store>,
    _lock: StoreInstallLockGuard<'store>,
}

struct CutCount<'store>(&'store std::sync::atomic::AtomicUsize);

impl<'store> CutCount<'store> {
    fn enter(count: &'store std::sync::atomic::AtomicUsize) -> Self {
        count.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        Self(count)
    }
}

impl Drop for CutCount<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}
