use super::*;
use crate::api::submissions::{CandidateProgress, CandidateValidation, MiningBusyReason};

impl NodeHost {
    /// What this node's swarm has moved.
    pub fn metrics(&self) -> Arc<crate::p2p::metrics::SwarmMetrics> {
        self.metrics.clone()
    }

    pub fn network_status(&self) -> Arc<crate::p2p::network_status::NetworkStatus> {
        self.network.load()
    }

    pub(crate) fn publish_network_status(&self, status: crate::p2p::network_status::NetworkStatus) {
        self.network.store(status);
    }

    pub fn head(&self) -> Result<FinalizedHead, HostError> {
        self.require_healthy_engine()?;
        self.chain.finalized_head().map_err(HostError::from)
    }

    /// Reads the finalized head without waiting behind finality or storage installs. While a
    /// cut is being written the head of a moment ago answers.
    pub(crate) fn try_head(&self) -> Result<FinalizedHead, HostError> {
        #[cfg(test)]
        if TEST_HEAD_BUSY.get() {
            return Err(HostError::Busy);
        }
        self.require_healthy_engine()?;
        match self
            .chain
            .try_finalized_head()
            .map_err(nonblocking_chain_error)
        {
            Ok(head) => {
                if let Ok(mut last) = self.last_status.lock()
                    && let Some(status) = last.as_mut()
                {
                    status.head = head;
                }
                Ok(head)
            }
            Err(HostError::Busy) => self
                .last_status()
                .map(|status| status.head)
                .ok_or(HostError::Busy),
            Err(error) => Err(error),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_busy_head_for_test<T>(&self, f: impl FnOnce() -> T) -> T {
        struct Reset(bool);
        impl Drop for Reset {
            fn drop(&mut self) {
                TEST_HEAD_BUSY.set(self.0);
            }
        }
        let _reset = Reset(TEST_HEAD_BUSY.replace(true));
        f()
    }

    pub(super) fn last_status(&self) -> Option<LocalSyncStatus> {
        self.last_status.lock().ok().and_then(|last| *last)
    }

    /// Reads that skip the engine lock still stop once a panic poisoned it.
    fn require_healthy_engine(&self) -> Result<(), HostError> {
        if self.engine.is_poisoned() {
            return Err(HostError::Poisoned);
        }
        Ok(())
    }

    /// Returns the local finalized context for one automatic validator heartbeat.
    pub fn validator_heartbeat_snapshot(
        &self,
        validator_id: Hash384,
        expected_consensus_key: &[u8; MLDSA65_PUBLIC_KEY_BYTES],
        fee_reserves: &[OutPoint],
    ) -> Result<crate::chain::heartbeat_snapshot::ValidatorHeartbeatSnapshot, HostError> {
        // Only finalized state: it may wait for a cut install, but not with the engine locked.
        self.require_healthy_engine()?;
        self.chain
            .validator_heartbeat_snapshot(validator_id, expected_consensus_key, fee_reserves)
            .map_err(HostError::from)
    }

    /// Whether a held double-signature proof would still slash its validator.
    pub fn equivocation_status(
        &self,
        evidence: &EquivocationEvidence,
    ) -> Result<crate::chain::equivocation_status::EquivocationStatus, HostError> {
        self.read(|engine| engine.chain().equivocation_status(evidence))?
            .map_err(HostError::from)
    }

    pub fn chain_id(&self) -> Result<Hash384, HostError> {
        self.read(|engine| engine.chain().genesis().chain_id())
    }

    /// Committee authority for the next finality round.
    pub(crate) fn successor_committee(&self) -> Result<ActiveCommittee, HostError> {
        self.read(CutEngine::successor_committee)?
            .map_err(HostError::from)
    }

    pub(crate) fn chain_store(&self) -> Result<crate::chain::bootstrap::ChainStore, HostError> {
        Ok(self.chain.clone())
    }

    /// Fixed when the chain is opened, so it needs no engine lock.
    pub fn rules(&self) -> Result<RuleSchedule, HostError> {
        Ok(self.chain.rules())
    }

    pub(crate) fn storage_status(&self) -> Result<crate::StorageStatus, HostError> {
        self.read(|engine| engine.chain().storage_status())?
            .map_err(HostError::from)
    }

    pub(crate) fn storage_capability(&self) -> StorageCapability {
        StorageCapability::from_config(self.chain.storage_config(), self.chain.archive_capable())
    }

    pub(crate) fn sync_history_anchor_floor(&self) -> Result<u64, HostError> {
        self.read(|engine| engine.chain().sync_history_anchor_floor())?
            .map_err(HostError::from)
    }

    /// Returns the current sync advertisement.
    /// Retention commits return `Busy` rather than an outdated history floor.
    pub(crate) fn try_sync_status(&self) -> Result<LocalSyncStatus, HostError> {
        self.require_healthy_engine()?;
        match self.read_sync_status() {
            Ok(status) => {
                if let Ok(mut last) = self.last_status.lock() {
                    *last = Some(status);
                }
                Ok(status)
            }
            Err(HostError::Busy) => Err(HostError::Busy),
            Err(error) => Err(error),
        }
    }

    fn read_sync_status(&self) -> Result<LocalSyncStatus, HostError> {
        #[cfg(test)]
        if TEST_SYNC_STATUS_BUSY.get() {
            return Err(HostError::Busy);
        }
        let chain = &self.chain;
        let history_floor = chain.try_sync_history_anchor_floor().map_err(|error| {
            tracing::debug!(%error, "public sync status could not read its history floor");
            nonblocking_chain_error(error)
        })?;
        let head = chain.try_finalized_head().map_err(|error| {
            tracing::debug!(%error, "public sync status could not read its finalized head");
            nonblocking_chain_error(error)
        })?;
        Ok(LocalSyncStatus {
            head,
            history_floor,
            storage: self.storage_capability(),
        })
    }

    #[cfg(test)]
    pub(crate) fn with_busy_sync_status_for_test<T>(&self, f: impl FnOnce() -> T) -> T {
        struct Reset(bool);
        impl Drop for Reset {
            fn drop(&mut self) {
                TEST_SYNC_STATUS_BUSY.set(self.0);
            }
        }
        let _reset = Reset(TEST_SYNC_STATUS_BUSY.replace(true));
        f()
    }

    /// Validates a relayed raw work block at the local successor height.
    pub fn submit_live_work(
        &self,
        header: WorkHeader,
        body: WorkBody,
    ) -> Result<Acceptance, HostError> {
        self.require_optional_ingress()?;
        let announcement = RawWorkPayload {
            header: header.clone(),
            body: body.clone(),
        };
        for attempt in 0..2 {
            let prepared =
                self.write(|engine| engine.prepare_live_work(header.clone(), body.clone()))??;
            let authorized = self.authorize_live_work(prepared)?;
            let result = self.optional_write(|engine| engine.commit_live_work(authorized))?;
            if matches!(result, Err(CutEngineError::LiveWorkAdmissionStale)) && attempt == 0 {
                continue;
            }
            return self.finish_live_work(announcement, result);
        }
        unreachable!("the bounded admission retry always returns")
    }

    /// Admits mined work, waiting until `deadline` for cut work to release the engine. A block the
    /// node already holds is known whichever check finds it, so a miner repeating a lost answer
    /// is not told its block is invalid.
    pub(crate) fn submit_mined_work(
        &self,
        header: WorkHeader,
        body: WorkBody,
        deadline: Instant,
    ) -> Result<Acceptance, HostError> {
        let started = Instant::now();
        let block_id = header.block_id();
        let mut progress = CandidateProgress::default();
        let mut reason = MiningBusyReason::EngineDeadline;
        let result = match self.admit_mined_work(
            header,
            body,
            deadline,
            block_id,
            &mut progress,
            &mut reason,
        ) {
            Err(
                HostError::Engine(CutEngineError::Pool(
                    crate::chain::work_pool::WorkPoolError::Duplicate,
                ))
                | HostError::Work(crate::chain::work_pool::WorkPoolError::Duplicate),
            ) => {
                self.metrics.record_work(false);
                Ok(Acceptance::Known)
            }
            other => other,
        };
        match result.as_ref() {
            Err(HostError::Busy) => {
                self.submissions
                    .mining
                    .busy(reason, Some(block_id), progress, started.elapsed());
            }
            Ok(acceptance) => {
                let outcome = match acceptance {
                    Acceptance::Accepted => "accepted",
                    Acceptance::Known => "known",
                };
                self.submissions
                    .mining
                    .acknowledged(block_id, progress, outcome);
            }
            Err(_) => {}
        }
        result
    }

    fn admit_mined_work(
        &self,
        header: WorkHeader,
        body: WorkBody,
        deadline: Instant,
        block_id: Hash384,
        progress: &mut CandidateProgress,
        reason: &mut MiningBusyReason,
    ) -> Result<Acceptance, HostError> {
        self.require_optional_ingress()?;
        if !self.read_by(deadline, |engine| {
            engine.pool().has_room_for_mined(block_id)
        })? {
            return Err(HostError::Work(
                crate::chain::work_pool::WorkPoolError::Full,
            ));
        }
        if self.precheck_live_work(&header, deadline)? {
            progress.validation = CandidateValidation::WorkVerified;
        }
        let announcement = RawWorkPayload {
            header: header.clone(),
            body: body.clone(),
        };
        for attempt in 0..2 {
            let prepared = self.prepare_live_work_by(&header, &body, deadline)?;
            progress.window_end = Some(prepared.registration_end());
            progress.validation = progress.validation.max(CandidateValidation::WorkVerified);
            let authorized = self.authorize_live_work(prepared)?;
            progress.validation = CandidateValidation::BodyAuthorized;
            let result =
                self.optional_write_by(deadline, |engine| engine.commit_live_work(authorized))?;
            if matches!(result, Err(CutEngineError::LiveWorkAdmissionStale)) {
                if attempt == 0 {
                    continue;
                }
                *reason = MiningBusyReason::StaleAdmission;
                return Err(HostError::Busy);
            }
            return self.finish_live_work(announcement, result);
        }
        unreachable!("the bounded admission retry always returns")
    }

    #[track_caller]
    fn precheck_live_work(
        &self,
        header: &WorkHeader,
        deadline: Instant,
    ) -> Result<bool, HostError> {
        while Instant::now() < deadline {
            let check = self.read_by(deadline, |engine| engine.live_work_precheck(header))?;
            match check {
                Ok(Some((cache, anchor))) => {
                    cache
                        .verify(header, anchor)
                        .map_err(crate::chain::work_pool::WorkPoolError::TenQ)?;
                    return Ok(true);
                }
                Ok(None) => return Ok(false),
                Err(CutEngineError::Chain(ChainStoreError::FinalizedState(
                    FinalizedStateStoreError::Busy,
                ))) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    std::thread::sleep(remaining.min(LOCK_POLL));
                }
                Err(error) => return Err(error.into()),
            }
        }
        Err(HostError::Busy)
    }

    #[track_caller]
    pub(super) fn prepare_live_work_by(
        &self,
        header: &WorkHeader,
        body: &WorkBody,
        deadline: Instant,
    ) -> Result<PreparedRawWorkAdmission, HostError> {
        use crate::chain::engine::LiveWorkEvidence;
        use tenrai_traidag_storage::FinalizedAnchorStoreError;

        while Instant::now() < deadline {
            let started = Instant::now();
            let evidence = LiveWorkEvidence::read(&self.chain, header);
            let evidence_elapsed = started.elapsed();
            let prepared = match evidence {
                Ok(evidence) => self.write_by(deadline, |engine| {
                    if Instant::now() >= deadline {
                        return Err(HostError::Busy);
                    }
                    Ok(engine.try_prepare_live_work(header, body, evidence))
                })??,
                Err(error) => Err(error),
            };
            if started.elapsed() >= Duration::from_millis(100) {
                tracing::debug!(
                    target: "tenrai_node::mining_timing",
                    block = %header.block_id(),
                    evidence_us = evidence_elapsed.as_micros(),
                    prepare_us = started.elapsed().saturating_sub(evidence_elapsed).as_micros(),
                    "slow work admission preparation"
                );
            }
            match prepared {
                Err(
                    CutEngineError::LiveWorkAdmissionStale
                    | CutEngineError::FinalizedState(FinalizedStateStoreError::Busy)
                    | CutEngineError::Chain(ChainStoreError::FinalizedState(
                        FinalizedStateStoreError::Busy,
                    ))
                    | CutEngineError::FinalizedAnchor(FinalizedAnchorStoreError::State(
                        FinalizedStateStoreError::Busy,
                    )),
                ) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    std::thread::sleep(remaining.min(LOCK_POLL));
                }
                result => return result.map_err(HostError::from),
            }
        }
        Err(HostError::Busy)
    }

    pub(crate) fn try_submit_live_work(&self, work: LiveWork) -> LiveWorkAdmission {
        match work {
            LiveWork::Full(raw) => self.try_submit_live_raw(raw),
            LiveWork::Compact(compact) => self.try_submit_compact(compact),
        }
    }

    /// Rebuilds a compact block from the mempool. A peer is asked for the rest only once the
    /// block's proof of work holds, so a forged header costs no transfer.
    fn try_submit_compact(&self, compact: CompactWork) -> LiveWorkAdmission {
        if let Err(error) = self.require_optional_ingress() {
            return LiveWorkAdmission::Rejected(error);
        }
        let soon = || Instant::now() + LIVE_WORK_ENGINE_WAIT;
        let candidates = match self.read_by(soon(), |engine| {
            compact
                .transactions
                .iter()
                .map(|listed| engine.mempool().get(listed.transaction_id).cloned())
                .collect::<Vec<_>>()
        }) {
            Ok(candidates) => candidates,
            Err(HostError::Busy) => return LiveWorkAdmission::Busy(LiveWork::Compact(compact)),
            Err(error) => return LiveWorkAdmission::Rejected(error),
        };
        let limits = self.chain.rules().widest().execution_rules().work_body();
        let partial = match compact.with_candidates(candidates).rebuild(limits) {
            Ok(Rebuilt::Work(raw)) => return self.try_submit_live_raw(raw),
            Ok(Rebuilt::Missing(partial)) => partial,
            Err(error) => return LiveWorkAdmission::Rejected(error.into()),
        };
        let checked = self.write_by(soon(), |engine| {
            engine.prepare_live_header(partial.header())
        });
        match checked {
            Ok(Ok((cache, anchor))) => match cache.verify(partial.header(), anchor) {
                Ok(_) => LiveWorkAdmission::Incomplete(Box::new(partial)),
                Err(error) => LiveWorkAdmission::Rejected(
                    crate::chain::work_pool::WorkPoolError::TenQ(error).into(),
                ),
            },
            // An unknown anchor leaves the proof of work unchecked, so nothing is fetched yet.
            Ok(Err(CutEngineError::Pool(crate::chain::work_pool::WorkPoolError::Anchor(
                tenrai_traidag::AnchorIndexError::UnknownWorkReference,
            )))) => LiveWorkAdmission::Early(LiveWork::Compact(partial.into_compact())),
            Ok(Err(error)) => LiveWorkAdmission::Rejected(error.into()),
            Err(HostError::Busy) => {
                LiveWorkAdmission::Busy(LiveWork::Compact(partial.into_compact()))
            }
            Err(error) => LiveWorkAdmission::Rejected(error),
        }
    }

    /// Admits work a peer sent. Each step waits a moment for the engine, as the engine is rarely
    /// free at the instant a block arrives, and comes back busy after that, so the block is
    /// queued again instead of sitting behind a long cut install.
    pub(crate) fn try_submit_live_raw(&self, raw: RawWorkPayload) -> LiveWorkAdmission {
        if let Err(error) = self.require_optional_ingress() {
            return LiveWorkAdmission::Rejected(error);
        }
        let soon = || Instant::now() + LIVE_WORK_ENGINE_WAIT;
        match self.precheck_live_work(&raw.header, soon()) {
            Ok(_) => {}
            Err(HostError::Busy) => return LiveWorkAdmission::Busy(raw.into()),
            Err(error) => return LiveWorkAdmission::Rejected(error),
        }
        let prepared = match self.prepare_live_work_by(&raw.header, &raw.body, soon()) {
            Ok(prepared) => prepared,
            Err(HostError::Engine(CutEngineError::Pool(
                crate::chain::work_pool::WorkPoolError::Anchor(
                    tenrai_traidag::AnchorIndexError::UnknownWorkReference,
                ),
            ))) => return LiveWorkAdmission::Early(raw.into()),
            Err(HostError::Busy) => return LiveWorkAdmission::Busy(raw.into()),
            Err(error) => return LiveWorkAdmission::Rejected(error),
        };
        let authorized = match self.try_authorize_live_raw(prepared) {
            Ok(authorized) => authorized,
            Err(HostError::Busy) => return LiveWorkAdmission::Busy(raw.into()),
            Err(error) => return LiveWorkAdmission::Rejected(error),
        };
        let result =
            match self.optional_write_by(soon(), |engine| engine.commit_live_work(authorized)) {
                Ok(Err(CutEngineError::LiveWorkAdmissionStale)) | Err(HostError::Busy) => {
                    return LiveWorkAdmission::Busy(raw.into());
                }
                Ok(result) => result,
                Err(error) => return LiveWorkAdmission::Rejected(error),
            };
        let announcement = raw.clone();
        match self.finish_live_work(announcement, result) {
            Ok(acceptance) => LiveWorkAdmission::Accepted(acceptance),
            Err(error) => LiveWorkAdmission::Rejected(error),
        }
    }

    fn authorize_live_work(
        &self,
        prepared: PreparedRawWorkAdmission,
    ) -> Result<AuthorizedRawWorkAdmission, HostError> {
        let block_id = prepared.block_id();
        let height = prepared.evaluation_height();
        match prepared.authorize() {
            Ok(authorized) => Ok(authorized),
            Err(error) => {
                if error.is_invalid() {
                    self.write(|engine| engine.reject_raw_work(height, block_id))?;
                }
                Err(CutEngineError::RawWorkAuthorization(error).into())
            }
        }
    }

    fn try_authorize_live_raw(
        &self,
        prepared: PreparedRawWorkAdmission,
    ) -> Result<AuthorizedRawWorkAdmission, HostError> {
        let block_id = prepared.block_id();
        let height = prepared.evaluation_height();
        match prepared.authorize() {
            Ok(authorized) => Ok(authorized),
            Err(error) if error.is_invalid() => {
                match self.try_write(|engine| engine.reject_raw_work(height, block_id)) {
                    Ok(()) => Err(CutEngineError::RawWorkAuthorization(error).into()),
                    Err(error) => Err(error),
                }
            }
            Err(error) => Err(CutEngineError::RawWorkAuthorization(error).into()),
        }
    }

    fn finish_live_work(
        &self,
        announcement: RawWorkPayload,
        result: Result<(), crate::chain::engine::CutEngineError>,
    ) -> Result<Acceptance, HostError> {
        match result {
            Ok(()) => {
                tracing::debug!(block = %announcement.header.block_id().to_hex(), "work block accepted");
                let _ = self.work.send(announcement);
                self.metrics.record_work(true);
                Ok(Acceptance::Accepted)
            }
            Err(crate::chain::engine::CutEngineError::Pool(
                crate::chain::work_pool::WorkPoolError::Duplicate,
            )) => {
                self.metrics.record_work(false);
                Ok(Acceptance::Known)
            }
            Err(error) => {
                tracing::debug!(
                    block = %announcement.header.block_id().to_hex(),
                    %error,
                    "work block rejected"
                );
                Err(error.into())
            }
        }
    }

    /// Validates a body fetched for the leading certified cut.
    pub fn submit_sync_work(
        &self,
        candidate_id: Hash384,
        header: WorkHeader,
        body: WorkBody,
        registration_height: u64,
    ) -> Result<Acceptance, HostError> {
        self.require_optional_ingress()?;
        self.verify_sync_pow(&header, registration_height);
        let result = self.write(|engine| {
            engine.stage_sync_work(candidate_id, registration_height, header, body)
        })?;
        match result {
            Ok(true) => {
                self.metrics.record_work(true);
                Ok(Acceptance::Accepted)
            }
            Ok(false) => {
                self.metrics.record_work(false);
                Ok(Acceptance::Known)
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Runs TenQ under the read lock's copy of the verifier; staging then finds the value in the
    /// shared cache instead of evaluating it under the write lock.
    pub(super) fn verify_sync_pow(&self, header: &WorkHeader, registration_height: u64) {
        if let Ok(Some((cache, anchor))) =
            self.read(|engine| engine.sync_pow_check(header, registration_height))
        {
            let _ = cache.verify(header, anchor);
        }
    }
}
