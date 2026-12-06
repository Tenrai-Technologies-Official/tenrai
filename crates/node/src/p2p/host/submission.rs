use super::*;

impl NodeHost {
    pub fn submit_transaction_bytes(&self, bytes: &[u8]) -> Result<Hash384, HostError> {
        self.require_optional_ingress()?;
        let candidate = self.decode_transaction_candidate(bytes)?;
        self.submit_transaction_candidate(candidate.submitted_here())
    }

    /// Decodes a canonical transaction once before worker-owned admission.
    pub(crate) fn decode_transaction_candidate(
        &self,
        bytes: &[u8],
    ) -> Result<TransactionCandidate, HostError> {
        TransactionCandidate::decode(self.rules()?, bytes)
            .map_err(|_| HostError::MalformedTransaction)
    }

    /// Admits a transaction that has already passed canonical wire decoding.
    pub(crate) fn submit_transaction_candidate(
        &self,
        candidate: TransactionCandidate,
    ) -> Result<Hash384, HostError> {
        self.require_optional_ingress()?;
        for attempt in 0..2 {
            let prepared = self
                .read(|engine| engine.prepare_transaction_admission(candidate.clone()))?
                .map_err(Self::transaction_admission_failure)?
                .validate()
                .map_err(Self::transaction_admission_failure)?;
            let result = self.optional_write(|engine| {
                let result = engine.commit_transaction_admission(prepared);
                self.report_displaced(engine);
                result
            })?;
            if matches!(
                &result,
                Err(crate::chain::engine::CutEngineError::TransactionAdmission(
                    crate::chain::transaction_admission::TransactionAdmissionError::SnapshotStale
                ))
            ) && attempt == 0
            {
                continue;
            }
            return self.finish_transaction_admission(result);
        }
        unreachable!("the transaction admission retry count is fixed")
    }

    /// Admits relayed transactions with one engine read for all of them and one write for all
    /// that passed their checks, where one at a time takes a read and a write each. Each keeps
    /// the result it would get alone; those whose snapshot went stale meanwhile, as when a cut
    /// installed, are checked once more.
    pub(crate) fn submit_transaction_candidates(
        &self,
        candidates: Vec<TransactionCandidate>,
    ) -> Result<Vec<Result<Hash384, HostError>>, HostError> {
        self.require_optional_ingress()?;
        let mut results = candidates.iter().map(|_| None).collect::<Vec<_>>();
        let mut pending = (0..candidates.len()).collect::<Vec<_>>();
        for attempt in 0..2 {
            if pending.is_empty() {
                break;
            }
            let batch = pending
                .iter()
                .map(|index| candidates[*index].clone())
                .collect::<Vec<_>>();
            let checked = self
                .read(|engine| engine.prepare_transaction_admissions(batch))?
                .into_iter()
                .map(|prepared| {
                    prepared
                        .and_then(crate::chain::transaction_admission::PreparedTransactionAdmission::validate)
                        .map_err(Self::transaction_admission_failure)
                })
                .collect::<Vec<_>>();
            let committed = self.optional_write(|engine| {
                let committed = checked
                    .into_iter()
                    .map(|checked| {
                        checked.map(|prepared| engine.commit_transaction_admission(prepared))
                    })
                    .collect::<Vec<_>>();
                self.report_displaced(engine);
                committed
            })?;
            let mut stale = Vec::new();
            for (index, outcome) in pending.into_iter().zip(committed) {
                match outcome {
                    Err(error) => results[index] = Some(Err(error)),
                    Ok(result) if attempt == 0 && is_stale_admission(&result) => stale.push(index),
                    Ok(result) => results[index] = Some(self.finish_transaction_admission(result)),
                }
            }
            pending = stale;
        }
        Ok(results
            .into_iter()
            .map(|result| result.expect("every candidate ends with a result"))
            .collect())
    }

    /// Admits a public transaction, waiting until `deadline` for cut installs to release the engine.
    pub(crate) fn submit_public_transaction(
        &self,
        candidate: TransactionCandidate,
        deadline: Instant,
    ) -> Result<Hash384, HostError> {
        self.require_optional_ingress()?;
        for attempt in 0..2 {
            let started = Instant::now();
            let mut read_acquired = started;
            let prepared = self
                .read_by(deadline, |engine| {
                    read_acquired = Instant::now();
                    engine.prepare_transaction_admission(candidate.clone())
                })?
                .map_err(Self::transaction_admission_failure)?;
            let validating = Instant::now();
            let prepared = prepared
                .validate()
                .map_err(Self::transaction_admission_failure)?;
            let committing = Instant::now();
            let mut write_acquired = committing;
            let result = self.optional_write_by(deadline, |engine| {
                write_acquired = Instant::now();
                let result = engine.commit_transaction_admission(prepared);
                self.report_displaced(engine);
                result
            })?;
            if started.elapsed() >= std::time::Duration::from_millis(10) {
                tracing::debug!(
                    target: "tenrai_node::mining_timing",
                    attempt,
                    read_wait_us = (read_acquired - started).as_micros(),
                    prepare_us = (validating - read_acquired).as_micros(),
                    validate_us = (committing - validating).as_micros(),
                    write_wait_us = (write_acquired - committing).as_micros(),
                    commit_us = write_acquired.elapsed().as_micros(),
                    accepted = result.is_ok(),
                    "transaction engine timing"
                );
            }
            if matches!(
                &result,
                Err(crate::chain::engine::CutEngineError::TransactionAdmission(
                    crate::chain::transaction_admission::TransactionAdmissionError::SnapshotStale
                ))
            ) && attempt == 0
            {
                continue;
            }
            return self.finish_transaction_admission(result);
        }
        unreachable!("the transaction admission retry count is fixed")
    }

    pub(super) fn finish_transaction_admission(
        &self,
        result: Result<Hash384, crate::chain::engine::CutEngineError>,
    ) -> Result<Hash384, HostError> {
        match result {
            Ok(id) => {
                tracing::debug!(transaction = %id.to_hex(), "transaction entered the mempool");
                let _ = self.transactions.send(id);
                self.metrics.record_transaction(true);
                Ok(id)
            }
            Err(error) => {
                tracing::debug!(%error, "transaction rejected");
                self.metrics.record_transaction(false);
                Err(Self::transaction_admission_failure(error))
            }
        }
    }

    fn transaction_admission_failure(error: crate::chain::engine::CutEngineError) -> HostError {
        match error {
            crate::chain::engine::CutEngineError::Mempool(error) => HostError::Mempool(error),
            error => HostError::Engine(error),
        }
    }

    /// Reannounces an existing local mempool transaction.
    pub fn reannounce_transaction(&self, id: Hash384) -> Result<bool, HostError> {
        self.read(|engine| {
            if engine.mempool().get(id).is_none() {
                return false;
            }
            let _ = self.transactions.send(id);
            true
        })
    }

    /// Whether this node can already serve these cuts.
    pub fn has_cuts(&self, ids: &[Hash384]) -> Result<Vec<bool>, HostError> {
        self.read(|engine| engine.holds_cuts(ids))
    }

    /// Checks cut inventory without waiting behind finality.
    pub(crate) fn try_has_cuts(&self, ids: &[Hash384]) -> Result<Vec<bool>, HostError> {
        self.try_read(|engine| engine.holds_cuts(ids))
    }

    pub fn has_transactions(&self, ids: &[Hash384]) -> Result<Vec<bool>, HostError> {
        self.read(|engine| engine.holds_transactions(ids))
    }

    /// Checks transaction inventory without waiting behind finality; confirmed transactions count
    /// as known.
    pub(crate) fn try_has_transactions(&self, ids: &[Hash384]) -> Result<Vec<bool>, HostError> {
        self.try_read(|engine| engine.knows_transactions(ids))
    }

    /// A pooled transaction's canonical bytes, from the served index without the engine lock.
    pub fn transaction_bytes(&self, id: Hash384) -> Result<Option<Vec<u8>>, HostError> {
        Ok(self
            .served
            .transaction(&id)
            .map(|transaction| transaction.canonical_bytes()))
    }

    /// As `transaction_bytes` for each of `ids`.
    pub(crate) fn transactions_bytes(
        &self,
        ids: &[Hash384],
    ) -> Result<Vec<Option<Vec<u8>>>, HostError> {
        ids.iter().map(|id| self.transaction_bytes(*id)).collect()
    }

    /// Returns cuts for synchronization.
    pub fn cuts_from(
        &self,
        from_height: u64,
        maximum: usize,
    ) -> Result<Vec<CutAnnouncement>, HostError> {
        // The worker may wait for a live install, but it must still reject a
        // poisoned engine or a store whose finality has been halted.
        self.head()?;
        let chain = &self.chain;
        if from_height <= chain.sync_history_anchor_floor()? {
            return Ok(Vec::new());
        }
        let mut cuts = Vec::new();
        let mut height = from_height;
        while cuts.len() < maximum {
            let Some(cut) = historical_cut(chain, height)? else {
                break;
            };
            cuts.push(cut);
            let Some(next) = height.checked_add(1) else {
                break;
            };
            height = next;
        }
        Ok(cuts)
    }

    /// Tests nonblocking history reads; production serving waits on its bounded worker.
    #[cfg(test)]
    pub(crate) fn try_cuts_from(
        &self,
        from_height: u64,
        maximum: usize,
    ) -> Result<Vec<CutAnnouncement>, HostError> {
        let chain = &self.chain;
        let floor = self.try_sync_status()?.history_floor;
        if from_height <= floor {
            return Ok(Vec::new());
        }
        let mut cuts = Vec::new();
        let mut height = from_height;
        while cuts.len() < maximum {
            let Some(cut) = historical_cut_after_floor(
                chain,
                height,
                floor,
                ChainStore::try_note_unservable_history,
            )?
            else {
                break;
            };
            cuts.push(cut);
            let Some(next) = height.checked_add(1) else {
                break;
            };
            height = next;
        }
        Ok(cuts)
    }

    /// Reads a retained cut without waiting behind a finality transition.
    #[cfg(test)]
    pub(crate) fn try_cut_at(&self, height: u64) -> Result<Option<CutAnnouncement>, HostError> {
        let chain = self.try_read(|engine| engine.chain().clone())?;
        try_historical_cut(&chain, height)
    }

    /// The accounting, settlement and DAA roots this node has committed to.
    #[cfg(test)]
    pub(crate) fn finalized_roots(&self) -> Result<CommittedRoots, HostError> {
        self.read(|engine| {
            let chain = engine.chain();
            let view = chain
                .store()
                .finalized_state(chain.genesis(), chain.rules())?;
            Ok::<_, crate::chain::bootstrap::ChainStoreError>((
                *view.emission_accounting_record()?.commitment().as_bytes(),
                *view.settlement_record()?.commitment().as_bytes(),
                *view.daa_record()?.commitment().as_bytes(),
            ))
        })?
        .map_err(HostError::from)
    }

    pub fn subscribe_work(&self) -> broadcast::Receiver<RawWorkPayload> {
        self.work.subscribe()
    }

    pub fn subscribe_cuts(&self) -> broadcast::Receiver<CutAnnouncement> {
        self.cuts.subscribe()
    }

    /// Asks the public swarm to fetch work this validator needs to vote, first from `holders`.
    pub(crate) fn request_work(&self, ids: Vec<Hash384>, holders: Vec<libp2p::PeerId>) {
        let _ = self.wanted_work.send(WantedWork { ids, holders });
    }

    pub(crate) fn subscribe_wanted_work(&self) -> broadcast::Receiver<WantedWork> {
        self.wanted_work.subscribe()
    }

    /// The public swarm's own peer, named in this validator's holdings reports.
    pub(crate) fn note_swarm_peer(&self, peer: libp2p::PeerId) {
        let _ = self.swarm_peer.set(peer);
    }

    pub(crate) fn swarm_peer(&self) -> Option<libp2p::PeerId> {
        self.swarm_peer.get().copied()
    }

    pub fn subscribe_transactions(&self) -> broadcast::Receiver<Hash384> {
        self.transactions.subscribe()
    }

    /// Subscribe to local pool evictions so peers can offer those transactions again.
    pub(crate) fn subscribe_displaced_transactions(&self) -> broadcast::Receiver<Hash384> {
        self.displaced_transactions.subscribe()
    }

    fn report_displaced(&self, engine: &mut crate::chain::engine::CutEngine) {
        for id in engine.take_displaced_transactions() {
            let _ = self.displaced_transactions.send(id);
        }
    }

    /// Receives recovery handoffs from the selected sync source.
    pub fn subscribe_history_recovery(&self) -> broadcast::Receiver<HistoryRecoveryNotice> {
        self.history_recovery.subscribe()
    }

    pub(crate) fn has_history_recovery_subscriber(&self) -> bool {
        self.history_recovery.receiver_count() != 0
    }

    pub(crate) fn notify_history_recovery_at(
        &self,
        notice: HistoryRecoveryNotice,
        now: Instant,
    ) -> bool {
        if !self.has_history_recovery_subscriber() {
            return false;
        }

        let mut last = self
            .last_history_recovery
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if last.as_ref().is_some_and(|previous| {
            previous.head == notice.local_head
                && now
                    .checked_duration_since(previous.emitted_at)
                    .is_some_and(|elapsed| elapsed < HISTORY_RECOVERY_MIN_INTERVAL)
        }) {
            return false;
        }
        if self.history_recovery.send(notice).is_err() {
            return false;
        }
        *last = Some(HistoryRecoveryEmission {
            head: notice.local_head,
            emitted_at: now,
        });
        true
    }

    /// Attaches the local finality service to authenticated consensus ingress.
    pub(crate) fn take_consensus_inbox(&self) -> Option<ConsensusInbox> {
        self.consensus.take_inbox()
    }

    /// The validator overlay owns the outbound receiver for its full process lifetime.
    pub(crate) fn take_consensus_outbox(&self) -> Option<ConsensusOutbox> {
        self.consensus.take_outbox()
    }

    /// Claims the local finality-result receiver.
    pub(crate) fn take_consensus_ingress_results(&self) -> Option<ConsensusIngressResultInbox> {
        self.consensus.take_ingress_results()
    }

    /// Queues one verified-peer message for the local finality service.
    pub(crate) fn admit_consensus(
        &self,
        event: ConsensusEvent,
    ) -> Result<(), ConsensusChannelError> {
        self.consensus.try_send_inbound(event)
    }

    /// Queues a locally produced finality message for the validator overlay.
    pub(crate) fn publish_consensus(
        &self,
        message: ConsensusMessage,
    ) -> Result<(), ConsensusChannelError> {
        self.consensus.try_send_outbound(message)
    }

    /// Reports a local finality result without writing to the wire.
    pub(crate) fn report_consensus_ingress(
        &self,
        result: ConsensusIngressResult,
    ) -> Result<(), ConsensusChannelError> {
        self.consensus.try_send_ingress_result(result)
    }

    /// Attaches validator availability certification to authenticated ingress.
    pub(crate) fn take_availability_inbox(&self) -> Option<AvailabilityInbox> {
        self.availability.take_inbox()
    }

    /// The validator overlay owns availability output for its lifetime.
    pub(crate) fn take_availability_outbox(&self) -> Option<AvailabilityOutbox> {
        self.availability.take_outbox()
    }

    /// Claims the local availability ingress-result receiver.
    pub(crate) fn take_availability_ingress_results(
        &self,
    ) -> Option<AvailabilityIngressResultInbox> {
        self.availability.take_ingress_results()
    }

    /// Queues one authenticated availability message for validator processing.
    pub(crate) fn admit_availability(
        &self,
        event: AvailabilityEvent,
    ) -> Result<(), AvailabilityChannelError> {
        self.availability.try_send_inbound(event)
    }

    /// Queues locally produced availability traffic for the validator overlay.
    pub(crate) fn publish_availability(
        &self,
        outbound: AvailabilityOutbound,
    ) -> Result<(), AvailabilityChannelError> {
        self.availability.try_send_outbound(outbound)
    }

    /// Reports the outcome of local availability validation to the overlay.
    pub(crate) fn report_availability_ingress(
        &self,
        result: AvailabilityIngressResult,
    ) -> Result<(), AvailabilityChannelError> {
        self.availability.try_send_ingress_result(result)
    }
}

pub(super) const LOCK_POLL: Duration = Duration::from_millis(2);

/// How long one step of taking a peer's block waits for the engine before the block is queued
/// again. Longer than the engine is usually held, shorter than a slow cut install.
pub(crate) const LIVE_WORK_ENGINE_WAIT: Duration = Duration::from_millis(250);

/// Development cut steps slower than this show up in the debug log.
pub(super) const SLOW_CUT_STEP: Duration = Duration::from_millis(100);

pub(super) fn lock_error<T>(error: TryLockError<T>) -> HostError {
    match error {
        TryLockError::WouldBlock => HostError::Busy,
        TryLockError::Poisoned(_) => HostError::Poisoned,
    }
}

/// A held block as it goes out, copied outside every lock.
pub(super) fn raw_work(held: &crate::chain::work_pool::AdmittedWork) -> RawWorkPayload {
    RawWorkPayload {
        header: held.header.clone(),
        body: held.body.clone(),
    }
}

/// Fills in from history what the pool no longer held.
pub(super) fn works_or_history(
    chain: &ChainStore,
    ids: &[Hash384],
    live: Vec<Option<RawWorkPayload>>,
) -> Result<Vec<Option<RawWorkPayload>>, HostError> {
    ids.iter()
        .zip(live)
        .map(|(id, live)| live.map_or_else(|| historical_work(chain, *id), |work| Ok(Some(work))))
        .collect()
}

/// The state a transaction was checked against changed before it could be pooled.
fn is_stale_admission(result: &Result<Hash384, crate::chain::engine::CutEngineError>) -> bool {
    matches!(
        result,
        Err(crate::chain::engine::CutEngineError::TransactionAdmission(
            crate::chain::transaction_admission::TransactionAdmissionError::SnapshotStale
        ))
    )
}
