use super::*;
use tenrai_primitives::params::node::SYNC_GRACE_CUTS;

impl NodeHost {
    /// Stages a fetched body only for the certified sync cut that requested it. Its transactions
    /// are authorized outside the engine lock, so several bodies are checked at once.
    pub(crate) fn submit_owned_sync_work(
        &self,
        candidate_id: Hash384,
        header: WorkHeader,
        body: WorkBody,
        registration_height: u64,
        sync_owner: u64,
        times: &mut SyncWorkTimes,
    ) -> Result<Acceptance, HostError> {
        self.require_durable_commit_headroom()?;
        let started = Instant::now();
        self.verify_sync_pow(&header, registration_height);
        let asked = Instant::now();
        times.pow = asked.saturating_duration_since(started);
        let mut granted = asked;
        let prepared = self.write(|engine| {
            granted = Instant::now();
            engine.prepare_owned_sync_work(
                candidate_id,
                registration_height,
                sync_owner,
                header,
                body,
            )
        })??;
        let prepared_at = Instant::now();
        times.prepare_wait = granted.saturating_duration_since(asked);
        times.prepare = prepared_at.saturating_duration_since(granted);
        let Some(prepared) = prepared else {
            self.metrics.record_work(false);
            return Ok(Acceptance::Known);
        };
        let block_id = prepared.block_id();
        let authorized = match prepared.authorize() {
            Ok(authorized) => authorized,
            Err(error) => {
                let invalid = error.is_invalid();
                self.write(|engine| {
                    engine.refuse_owned_sync_work(
                        candidate_id,
                        sync_owner,
                        registration_height,
                        block_id,
                        invalid,
                    );
                })?;
                return Err(CutEngineError::RawWorkAuthorization(error).into());
            }
        };
        let asked = Instant::now();
        times.authorize = asked.saturating_duration_since(prepared_at);
        let mut granted = asked;
        let staged = self.write(|engine| {
            granted = Instant::now();
            engine.commit_owned_sync_work(authorized)
        })??;
        times.commit_wait = granted.saturating_duration_since(asked);
        times.commit = granted.elapsed();
        self.metrics.record_work(staged);
        Ok(if staged {
            Acceptance::Accepted
        } else {
            Acceptance::Known
        })
    }

    /// Verifies a new cut beyond sync grace and uses its height to gate mining work.
    pub(crate) fn check_ahead_cut(&self, cut: &CutAnnouncement) -> Result<AheadCut, HostError> {
        let height = cut.candidate.commitment().height();
        let head = self.head()?.height();
        if height <= head.saturating_add(SYNC_GRACE_CUTS)
            || self
                .verified_sync_height()
                .is_some_and(|verified| verified >= height)
        {
            return Ok(AheadCut::Unchecked);
        }
        Ok(match CutEngine::verified_ahead_height(&self.chain, cut) {
            Ok(Some(height)) => {
                self.note_verified_sync_height(height);
                AheadCut::Verified(height)
            }
            Ok(None) => AheadCut::OtherSet,
            Err(CutEngineError::Verify(tenrai_traidag::ConsensusCutVerifierError::Cut(
                tenrai_traidag::CutValidationError::Certificate(_),
            ))) => AheadCut::Refused,
            Err(error) => return Err(error.into()),
        })
    }

    /// Verifies a sync cut and reserves its stage for one worker-owned session.
    pub(crate) fn plan_sync_cut(
        &self,
        candidate: &CutAnnouncement,
        ahead: &[(tenrai_traidag::tsp2::cut_items::Tsp2CutItems, u64)],
        sync_owner: u64,
    ) -> Result<SyncCutPlan, HostError> {
        let height = candidate.candidate.commitment().height();
        if height <= self.head()?.height() {
            return Ok(SyncCutPlan::Historical);
        }
        let missing = self.write(|engine| engine.missing_owned_sync_work(candidate, sync_owner))?;
        match missing {
            Ok(missing) => {
                self.note_verified_sync_height(height);
                // Fetch private items for queued cuts during replay.
                // Defer relay items until the local head can validate them.
                self.read(|engine| {
                    engine.holds_private_items(&candidate.private, height);
                    for (items, at) in ahead {
                        engine.holds_private_items(items, *at);
                    }
                })?;
                Ok(SyncCutPlan::Missing(missing))
            }
            Err(error) => {
                let error = HostError::from(error);
                if recheck_historical_cut(&error) && height <= self.head()?.height() {
                    Ok(SyncCutPlan::Historical)
                } else {
                    Err(error)
                }
            }
        }
    }

    /// Releases an abandoned sync stage only when it still has the same owner.
    pub(crate) fn discard_owned_sync_stage(
        &self,
        candidate_id: Hash384,
        sync_owner: u64,
    ) -> Result<(), HostError> {
        self.write(|engine| engine.discard_owned_sync_stage(candidate_id, sync_owner))?;
        Ok(())
    }

    /// Revalidates and installs a received cut.
    pub fn submit_cut(&self, announcement: CutAnnouncement) -> Result<Acceptance, HostError> {
        let head = self.head()?;
        if announcement.candidate.commitment().height() <= head.height() {
            return self.submit_historical_cut(&announcement);
        }
        self.refuse_newer_rules(&announcement)?;
        let candidate_id = announcement.candidate.id();
        let result = (|| {
            let payload = self.resolve(announcement.clone())?;
            self.read(|engine| engine.validate_follow_context(&payload.candidate))??;
            self.write(|engine| engine.admit_cut_work(&payload))??;
            let replaying = Instant::now();
            let prepared = self
                .read(|engine| engine.builder())??
                .build(|engine| engine.prepare_certified_cut(payload))?;
            self.timings.record(CutStep::Replay, replaying.elapsed());
            let installing = Instant::now();
            self.require_durable_commit_headroom()?;
            let mut retire_through = None;
            let install = self.write_first(|engine| {
                engine.install_candidate_before_voted_work_retirement(prepared, &mut retire_through)
            })?;
            if let Some(height) = retire_through {
                CutEngine::retire_voted_work(self.chain.store(), height);
            }
            install?;
            self.timings.record(CutStep::Install, installing.elapsed());
            Ok(())
        })();
        if let Err(error) = result {
            let _ = self.write(|engine| engine.discard_unowned_staged_cut(candidate_id));
            if let Some(newer) = self.recognize_newer_rules(&error, &announcement) {
                return Err(newer);
            }
            if recheck_historical_cut(&error)
                && announcement.candidate.commitment().height() <= self.head()?.height()
            {
                return self.submit_historical_cut(&announcement);
            }
            return Err(error);
        }
        let _ = self.cuts.send(announcement);
        self.metrics.record_cut(true);
        Ok(Acceptance::Accepted)
    }

    /// Replays a cut only while its sync worker still owns the staged work.
    pub(crate) fn submit_owned_sync_cut(
        &self,
        announcement: CutAnnouncement,
        sync_owner: u64,
    ) -> Result<Acceptance, HostError> {
        let candidate_id = announcement.candidate.id();
        let head = self.head()?;
        if announcement.candidate.commitment().height() <= head.height() {
            self.discard_owned_sync_stage(candidate_id, sync_owner)?;
            return self.submit_historical_cut(&announcement);
        }
        if let Err(error) = self.refuse_newer_rules(&announcement) {
            self.discard_owned_sync_stage(candidate_id, sync_owner)?;
            return Err(error);
        }
        let registration_height = announcement.candidate.commitment().height();
        let result = (|| {
            let admitting = Instant::now();
            let payload = self.resolve(announcement.clone())?;
            self.read(|engine| engine.validate_follow_context(&payload.candidate))??;
            self.write(|engine| engine.admit_owned_sync_cut_work(&payload, sync_owner))??;
            let replaying = Instant::now();
            let builder = self.read(|engine| engine.builder())??;
            let copied = Instant::now();
            let prepared =
                builder.build(|engine| engine.prepare_owned_sync_cut(payload, sync_owner))?;
            self.timings.record(CutStep::Replay, replaying.elapsed());
            // Reuse a prefetched prefix only when its replay inputs still match.
            let ahead = match self.read(|engine| engine.prefix_run_after_prepared(&prepared)) {
                Ok(Ok(Some(run))) => {
                    self.sync_prefixes
                        .get_or_init(crate::chain::finality::PrefixWorker::start)
                        .request(run);
                    true
                }
                Ok(Err(error)) => {
                    tracing::debug!(
                        height = registration_height,
                        %error,
                        "the next synced cut's prefix cannot run before this cut installs"
                    );
                    false
                }
                Ok(Ok(None)) | Err(_) => false,
            };
            let installing = Instant::now();
            self.require_durable_commit_headroom()?;
            let mut retire_through = None;
            let install = self.write(|engine| {
                engine.install_owned_prepared_cut(
                    prepared,
                    candidate_id,
                    registration_height,
                    sync_owner,
                    &mut retire_through,
                )
            })?;
            if let Some(height) = retire_through {
                CutEngine::retire_voted_work(self.chain.store(), height);
            }
            install?;
            self.timings.record(CutStep::Install, installing.elapsed());
            // Otherwise it starts on the new head at once, beside the hand-over to the next replay.
            if !ahead && let Ok(Some(run)) = self.next_prefix_run() {
                self.sync_prefixes
                    .get_or_init(crate::chain::finality::PrefixWorker::start)
                    .request(run);
            }
            tracing::debug!(
                height = registration_height,
                admit = replaying.saturating_duration_since(admitting).as_millis(),
                copy = copied.saturating_duration_since(replaying).as_millis(),
                replay = installing.saturating_duration_since(replaying).as_millis(),
                install = installing.elapsed().as_millis(),
                "sync cut replayed"
            );
            Ok(())
        })();
        if let Err(error) = result {
            if !matches!(&error, HostError::StoragePressure) {
                let _ =
                    self.write(|engine| engine.discard_owned_sync_stage(candidate_id, sync_owner));
            }
            if let Some(newer) = self.recognize_newer_rules(&error, &announcement) {
                return Err(newer);
            }
            if recheck_historical_cut(&error)
                && announcement.candidate.commitment().height() <= self.head()?.height()
            {
                return self.submit_historical_cut(&announcement);
            }
            return Err(error);
        }
        let _ = self.cuts.send(announcement);
        self.metrics.record_cut(true);
        Ok(Acceptance::Accepted)
    }

    /// Rechecks a cut against durable history after the local head passed it.
    fn submit_historical_cut(
        &self,
        announcement: &CutAnnouncement,
    ) -> Result<Acceptance, HostError> {
        let conflict = self.read(|engine| {
            engine.verify_historical_cut(
                &announcement.candidate,
                &announcement.certificate,
                &announcement.availability_receipt,
                &announcement.transition_proof,
                &announcement.parent_precommit_receipt,
            )
        })??;
        if let Some(record) = conflict {
            let height =
                self.write(|engine| engine.record_verified_finality_conflict(&record))??;
            return Err(crate::chain::engine::CutEngineError::FinalityConflict { height }.into());
        }
        self.metrics.record_cut(false);
        Ok(Acceptance::Known)
    }

    pub(crate) fn next_prefix_run(&self) -> Result<Option<PrefixRun>, HostError> {
        Ok(self.read(CutEngine::next_prefix_run)??)
    }

    /// Produces a development cut from a locally certified availability receipt.
    pub fn produce(&self) -> Result<FinalizedHead, HostError> {
        self.require_durable_commit_headroom()?;
        self.require_validator_safety_state()?;
        let asked = Instant::now();
        // The builder copy holds no seat, so an epoch handoff is signed on the engine itself.
        let (builder, receipt, transition, read_wait, copy) =
            self.read(|engine| -> Result<_, CutEngineError> {
                let (waited, copying) = (asked.elapsed(), Instant::now());
                Ok((
                    engine.builder()?,
                    engine.development_availability_receipt()?,
                    engine.development_transition_proof()?,
                    waited,
                    copying.elapsed(),
                ))
            })??;
        let building = Instant::now();
        let build = builder.build(|engine| engine.build_receipt_candidate(transition, receipt));
        let build_time = building.elapsed();
        let build = build?;
        let asked = Instant::now();
        let (certificate, certify_wait, certify) = self.read(|engine| {
            let (waited, certifying) = (asked.elapsed(), Instant::now());
            (engine.certify_build(&build), waited, certifying.elapsed())
        })?;
        let certificate = certificate?;
        let preparing = Instant::now();
        let candidate =
            builder.build(|engine| engine.prepare_certified_candidate(build, certificate));
        drop(builder);
        let prepare = preparing.elapsed();
        let candidate = candidate?;
        self.require_durable_commit_headroom()?;
        let asked = Instant::now();
        let (installed, write_wait, install) = self.write_first(|engine| {
            let (waited, installing) = (asked.elapsed(), Instant::now());
            (
                engine.install_candidate(candidate),
                waited,
                installing.elapsed(),
            )
        })?;
        let head = installed?.head;
        for (step, took) in [
            (CutStep::LockWait, read_wait + certify_wait + write_wait),
            (CutStep::Copy, copy),
            (CutStep::Build, build_time),
            (CutStep::Certify, certify),
            (CutStep::Prepare, prepare),
            (CutStep::Install, install),
        ] {
            self.timings.record(step, took);
        }
        if [
            read_wait,
            copy,
            build_time,
            certify_wait,
            certify,
            prepare,
            write_wait,
            install,
        ]
        .iter()
        .any(|took| *took >= SLOW_CUT_STEP)
        {
            tracing::debug!(
                read_wait = read_wait.as_millis(),
                copy = copy.as_millis(),
                build = build_time.as_millis(),
                certify_wait = certify_wait.as_millis(),
                certify = certify.as_millis(),
                prepare = prepare.as_millis(),
                write_wait = write_wait.as_millis(),
                install = install.as_millis(),
                "development cut was slow"
            );
        }
        self.announce_finalized_cut(head)?;
        Ok(head)
    }

    /// Emits the stored announcement for a locally finalized cut.
    /// Announces a cut this node has just installed, as its install returned it.
    pub(crate) fn announce_installed_cut(&self, announcement: CutAnnouncement) {
        let _ = self.cuts.send(announcement);
    }

    pub(crate) fn announce_finalized_cut(&self, head: FinalizedHead) -> Result<(), HostError> {
        let announcement = self
            .cuts_from(head.height(), 1)?
            .into_iter()
            .next()
            .ok_or(HostError::FinalizedCutUnavailable)?;
        if FinalizedHead::from_candidate(announcement.candidate) != head {
            return Err(HostError::FinalizedCutMismatch);
        }
        let _ = self.cuts.send(announcement);
        Ok(())
    }

    /// Returns work still needed for a cut.
    pub fn missing_work(&self, announcement: &CutAnnouncement) -> Result<Vec<Hash384>, HostError> {
        self.write(|engine| engine.missing_work(announcement))?
            .map_err(HostError::from)
    }

    pub(super) fn resolve(&self, announcement: CutAnnouncement) -> Result<CutPayload, HostError> {
        let resolved = self.read(|engine| engine.resolve(announcement))?;
        match resolved {
            Ok(payload) => Ok(payload),
            Err(crate::chain::engine::CutEngineError::Pool(
                crate::chain::work_pool::WorkPoolError::MissingArtifact,
            )) => Err(HostError::MissingWork),
            Err(crate::chain::engine::CutEngineError::PrivateItemsMissing) => {
                Err(HostError::MissingPrivateItems)
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Tries the engine read lock before collecting private relay inventory.
    pub(crate) fn try_private_relay_turn(
        &self,
    ) -> Result<crate::chain::private_stage::PrivateRelayTurn, HostError> {
        self.try_read(|engine| engine.private_relay_turn())
    }

    /// The bytes of the private items a peer asks for, as many as one frame takes.
    pub(crate) fn private_items(
        &self,
        ids: &[Tsp2ItemId],
        maximum_bytes: usize,
    ) -> Result<Vec<(Tsp2ItemId, Vec<u8>)>, HostError> {
        self.read(|engine| {
            let mut items = Vec::new();
            let mut total = 0_usize;
            for id in ids {
                let Some(bytes) = engine.private_item(*id)? else {
                    continue;
                };
                total = total.saturating_add(bytes.len());
                if total > maximum_bytes {
                    break;
                }
                items.push((*id, bytes));
            }
            Ok::<_, crate::chain::engine::CutEngineError>(items)
        })?
        .map_err(HostError::from)
    }

    /// The actual verifier runs after the capture's engine read guard has been dropped.
    pub(crate) fn submit_private_class(
        &self,
        class: crate::chain::private_stage::PrivateAdmissionClass,
        bytes: &[u8],
    ) -> Result<Hash384, HostError> {
        let context = self.read(|engine| engine.private_admission_context())??;
        let checked = context.verify(class, None, bytes)?;
        let id = self.read(|engine| engine.commit_private_admission(checked))??;
        Ok(match id {
            Tsp2ItemId::Registration(id) => id,
            Tsp2ItemId::Statement(id) => id.digest,
        })
    }

    /// HTTP and every P2P caller share the same physical verifier gate and immutable capability.
    pub(crate) fn admit_private_item(
        &self,
        id: Tsp2ItemId,
        bytes: &[u8],
    ) -> Result<crate::chain::private_stage::PrivateItemAdmission, HostError> {
        let context = match self.read(|engine| engine.private_admission_context())? {
            Ok(context) => context,
            Err(_) => return Ok(crate::chain::private_stage::PrivateItemAdmission::Ignored),
        };
        let ahead = context.ahead(id);
        let checked = match context.verify(
            crate::chain::private_stage::PrivateAdmissionClass::of(id),
            Some(id),
            bytes,
        ) {
            Ok(checked) => checked,
            Err(error) => {
                return Ok(crate::chain::private_stage::classify_item(
                    Err(error),
                    ahead,
                ));
            }
        };
        let result = self.read(|engine| engine.commit_private_admission(checked))?;
        Ok(crate::chain::private_stage::classify_item(result, ahead))
    }

    /// Reports live work for the latency-sensitive relay inventory.
    pub fn has_work(&self, ids: &[Hash384]) -> Result<Vec<bool>, HostError> {
        self.read(|engine| {
            ids.iter()
                .map(|id| engine.pool().get(*id).is_some())
                .collect()
        })
    }

    /// The blocks in the pool that wait for an availability proposal.
    pub(crate) fn try_pending_availability_ids(&self) -> Result<Vec<Hash384>, HostError> {
        self.try_read(|engine| engine.pool().pending_availability_ids())
    }

    /// Those of them this node held for `held_for`, as `lingering_availability_ids` picks them.
    pub(crate) fn try_lingering_availability_ids(
        &self,
        held_for: std::time::Duration,
        limit: usize,
        round: usize,
    ) -> Result<Vec<Hash384>, HostError> {
        self.try_read(|engine| {
            engine
                .pool()
                .lingering_availability_ids(held_for, limit, round)
        })
    }

    /// Pooled transactions waiting for `held_for` or longer, as the mempool picks them.
    pub(crate) fn try_lingering_transaction_ids(
        &self,
        held_for: std::time::Duration,
        limit: usize,
        round: usize,
    ) -> Result<Vec<Hash384>, HostError> {
        let pending = self.try_read(|engine| engine.mempool().lingering_transactions(held_for))?;
        // Sort after releasing the engine so a cut can install while we pick the batch.
        Ok(pending.into_ids(limit, round))
    }

    /// Checks live work inventory without disk reads on the swarm reactor.
    pub(crate) fn try_has_work(&self, ids: &[Hash384]) -> Result<Vec<bool>, HostError> {
        Ok(ids.iter().map(|id| self.served.holds_work(id)).collect())
    }

    /// Returns retained work: held work from the served index, the rest from history, neither
    /// behind the engine lock.
    pub fn work(&self, id: Hash384) -> Result<Option<RawWorkPayload>, HostError> {
        match self.served.work(&id) {
            Some(held) => Ok(Some(raw_work(&held))),
            None => historical_work(&self.chain, id),
        }
    }

    /// As `work` for each of `ids`. The pool drops a finalized block only after its cut install
    /// wrote it, so one that leaves the index meanwhile is in history.
    pub(crate) fn works(&self, ids: &[Hash384]) -> Result<Vec<Option<RawWorkPayload>>, HostError> {
        #[cfg(test)]
        if self.test_history_work_paused.load(Ordering::Acquire) {
            return Err(HostError::Busy);
        }
        let live = ids
            .iter()
            .map(|id| self.served.work(id).map(|held| raw_work(&held)))
            .collect();
        works_or_history(&self.chain, ids, live)
    }

    /// Whether the work pool can still take a block nobody asked for. A busy engine counts as
    /// room: the fetch then goes out as it always did.
    pub(crate) fn work_pool_has_room(&self) -> bool {
        self.try_read(|engine| engine.pool().has_room())
            .unwrap_or(true)
    }

    /// Reads retained work for a history request, as `works` does.
    pub(crate) fn serve_works(
        &self,
        ids: &[Hash384],
    ) -> Result<Vec<Option<RawWorkPayload>>, HostError> {
        self.works(ids)
    }
}

#[cfg(test)]
#[path = "../tests/sync/ahead_certificate.rs"]
mod ahead_certificate_tests;
