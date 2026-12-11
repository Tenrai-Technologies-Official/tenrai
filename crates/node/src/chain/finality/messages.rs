use super::*;
use std::ops::Bound::{Excluded, Unbounded};
use tenrai_traidag_storage::AvailabilityViewRetention;

impl FinalityActor {
    pub(super) fn defer_message(&mut self, message: ConsensusMessage) -> Result<(), FinalityError> {
        let (id, encoded_len) = self.deferred_message_parts(&message)?;
        self.defer_message_with_id(id, message, encoded_len)
    }

    pub(super) fn defer_verified_vote(&mut self, vote: Vote) -> Result<(), FinalityError> {
        let id = vote_semantic_id(&vote);
        let message = ConsensusMessage::Vote(vote);
        let encoded_len = message
            .validated_encoded_len(self.wire)
            .map_err(|_| FinalityError::OutboundMalformed)?;
        self.defer_message_with_id(id, message, encoded_len)
    }

    fn defer_message_with_id(
        &mut self,
        id: Hash384,
        message: ConsensusMessage,
        encoded_len: usize,
    ) -> Result<(), FinalityError> {
        if self.deferred.contains_key(&id) {
            return Ok(());
        }
        if !self.has_deferred_capacity(encoded_len) {
            self.ingress_needs_retry = true;
            return Ok(());
        }
        let next_bytes = self
            .deferred_bytes
            .checked_add(encoded_len)
            .expect("deferred capacity was checked");
        self.deferred.insert(
            id,
            DeferredMessage {
                message,
                encoded_len,
            },
        );
        self.deferred_bytes = next_bytes;
        Ok(())
    }

    pub(super) fn can_defer_message(
        &self,
        message: &ConsensusMessage,
    ) -> Result<bool, FinalityError> {
        let (id, encoded_len) = self.deferred_message_parts(message)?;
        Ok(self.deferred.contains_key(&id) || self.has_deferred_capacity(encoded_len))
    }

    fn deferred_message_parts(
        &self,
        message: &ConsensusMessage,
    ) -> Result<(Hash384, usize), FinalityError> {
        let id = message.id().map_err(|_| FinalityError::OutboundMalformed)?;
        let encoded_len = message
            .validated_encoded_len(self.wire)
            .map_err(|_| FinalityError::OutboundMalformed)?;
        Ok((id, encoded_len))
    }

    fn has_deferred_capacity(&self, encoded_len: usize) -> bool {
        self.deferred.len() < MAX_DEFERRED_MESSAGES
            && self
                .deferred_bytes
                .checked_add(encoded_len)
                .is_some_and(|next| next <= MAX_DEFERRED_BYTES)
    }

    pub(super) fn retry_deferred(&mut self) {
        let after = self.deferred_retry_after.map_or(Unbounded, Excluded);
        // A deferred message can requeue itself.
        // Resume after the last attempt so other messages can advance.
        let ids: Vec<_> = self
            .deferred
            .range((after, Unbounded))
            .chain(&self.deferred)
            .take(self.deferred.len().min(MAX_DEFERRED_RETRIES))
            .map(|(&id, _)| id)
            .collect();
        for id in ids {
            let Some(entry) = self.deferred.remove(&id) else {
                continue;
            };
            self.deferred_retry_after = Some(id);
            self.deferred_bytes = self.deferred_bytes.saturating_sub(entry.encoded_len);
            if let Err(error) = self.admit(entry.message) {
                tracing::debug!(%error, "deferred consensus message rejected");
            }
        }
    }

    /// Drops a deferred message that can no longer be admitted.
    pub(super) fn forget_deferred(&mut self, message: &ConsensusMessage) {
        let Ok(id) = message.id() else {
            return;
        };
        if let Some(entry) = self.deferred.remove(&id) {
            self.deferred_bytes = self.deferred_bytes.saturating_sub(entry.encoded_len);
        }
    }

    pub(super) fn clear_deferred(&mut self) {
        self.deferred.clear();
        self.deferred_bytes = 0;
        self.deferred_retry_after = None;
    }

    pub(super) fn persist_view_recovery(&mut self) -> Result<(), FinalityError> {
        let (recovery, height, minimum_view, keep_view) = {
            let round = self.round();
            (
                round.recovery_state(),
                round.context().height(),
                round.retained_view_floor(),
                round.valid_value().map(|value| value.view()),
            )
        };
        let chain = self.chain()?;
        let (_, availability_context, _) =
            self.with_engine_read(|engine| engine.availability_receipt_context())?;
        let limits = ProposalEnvelopeLimits::for_rules(chain.rules())?;
        let parent = self.observed_head.cut_id();
        let retention =
            (availability_context.target_height() == height).then(|| AvailabilityViewRetention {
                rules: chain.rules().id_at(height),
                context: availability_context,
                exclusive_view: minimum_view,
                maximum_records: (FINALITY_VIEW_RETENTION * 3) as usize,
            });
        if retention.is_some()
            && (availability_context.protocol_version() != recovery.context().protocol_version()
                || availability_context.validator_set_id() != recovery.validator_set_id())
        {
            return Err(FinalityError::AvailabilityContext);
        }
        if self.protected_values_context != Some((recovery.context(), parent))
            || self.durable_round_recovery.as_ref() != Some(&recovery)
        {
            self.persist_recovery_checkpoint(&chain, &recovery, parent, limits, retention)?;
        } else if let Some(retention) = retention {
            chain.store().prune_availability_intents_before_view(
                retention.rules,
                self.seat.signer_index,
                retention.context,
                retention.exclusive_view,
                retention.maximum_records,
            )?;
        } else {
            chain
                .store()
                .sync_logged()
                .map_err(ProtectedRoundValueStoreError::from)?;
        }
        if retention.is_none() {
            // Sync may install a cut after we read the round snapshot.
            return Ok(());
        }
        chain.store().prune_vote_intents_before_view(
            self.seat.signer_index,
            recovery.context(),
            recovery.validator_set_id(),
            minimum_view,
            usize::try_from(FINALITY_VIEW_RETENTION.saturating_mul(2)).unwrap_or(64),
        )?;
        chain.store().prune_proposal_intents_before_view(
            self.seat.signer_index,
            recovery.context(),
            recovery.validator_set_id(),
            minimum_view,
            usize::try_from(FINALITY_VIEW_RETENTION).unwrap_or(32),
        )?;
        chain.store().prune_validator_outbound_before_view(
            height,
            minimum_view,
            MAX_VALIDATOR_OUTBOX_PAGE,
        )?;
        chain.store().prune_prepared_proposals_before_view(
            height,
            minimum_view,
            keep_view,
            MAX_VALIDATOR_PREPARED_PROPOSALS,
            limits,
        )?;

        self.retain_current_view_data();
        Ok(())
    }

    fn persist_recovery_checkpoint(
        &mut self,
        chain: &ChainStore,
        recovery: &RoundRecoveryState,
        parent: Hash384,
        limits: ProposalEnvelopeLimits,
        retention: Option<AvailabilityViewRetention>,
    ) -> Result<(), FinalityError> {
        let context = (recovery.context(), parent);
        let existing = if self.protected_values_context == Some(context) {
            self.protected_values.as_slice()
        } else {
            &[]
        };
        let wanted: BTreeSet<_> = recovery
            .locked()
            .map(|value| (value.view(), value.value_digest()))
            .into_iter()
            .chain(
                recovery
                    .valid()
                    .map(|value| (value.view(), value.value_digest())),
            )
            .collect();
        let mut proofs = Vec::with_capacity(wanted.len());
        for (view, value) in wanted {
            if let Some(proof) = existing.iter().find(|proof| {
                let body = proof.envelope().proposal().body();
                body.view() == view && body.candidate_id() == value
            }) {
                proofs.push(proof.clone());
                continue;
            }
            let slot = PreparedProposalSlot::new(
                recovery.context().protocol_version(),
                recovery.validator_set_id(),
                recovery.context().height(),
                view,
            );
            let envelope = chain
                .store()
                .prepared_proposal(slot, limits)?
                .filter(|envelope| envelope.candidate().id() == value)
                .ok_or(FinalityError::MissingProtectedRoundValue)?;
            let prevote = self
                .round()
                .prevote_evidence_at(view)?
                .filter(|proof| proof.body().value_digest() == value)
                .ok_or(FinalityError::MissingProtectedRoundValue)?;
            proofs.push(ProtectedRoundValueProof::new(
                recovery.context(),
                parent,
                self.round().committee(),
                envelope,
                prevote,
                limits,
            )?);
        }
        // A failed sync cannot qualify a later retry as durable.
        self.durable_round_recovery = None;
        let mut costs = super::store_costs::StoreCosts::default();
        let stored = costs.measure("round_recovery", || {
            chain.store().store_round_recovery_with_availability(
                self.seat.signer_index,
                recovery,
                parent,
                &proofs,
                limits,
                retention,
            )
        });
        costs.log(
            "round recovery",
            recovery.context().height(),
            std::time::Duration::from_millis(10),
        );
        stored?;
        self.protected_values = proofs;
        self.protected_values_context = Some(context);
        self.durable_round_recovery = Some(recovery.clone());
        Ok(())
    }

    fn retain_current_view_data(&mut self) {
        let (minimum_view, maximum_view, keep_views) = {
            let round = self.round();
            (
                round.retained_view_floor(),
                round.retained_view_ceiling(),
                [
                    round.locked_value().map(|value| value.view()),
                    round.valid_value().map(|value| value.view()),
                ],
            )
        };
        let retains_view = |view: u64| {
            (minimum_view..=maximum_view).contains(&view)
                || keep_views.into_iter().flatten().any(|keep| keep == view)
        };
        let protected_ids = [
            self.round()
                .locked_value()
                .map(|value| value.value_digest()),
            self.round().valid_value().map(|value| value.value_digest()),
        ];
        self.prepared.retain(|id, prepared| {
            protected_ids
                .into_iter()
                .flatten()
                .any(|protected| protected == *id)
                || retains_view(prepared.envelope().proposal().body().view())
        });
        self.pending_outbound.retain(|message| {
            Self::message_retainable(message, minimum_view, maximum_view, keep_views)
        });
        self.outbound_ids.clear();
        for message in &self.pending_outbound {
            if let Ok(id) = message.id() {
                self.outbound_ids.insert(id);
            }
        }
        let stale: Vec<_> = self
            .deferred
            .iter()
            .filter_map(|(id, entry)| {
                (!Self::message_retainable(&entry.message, minimum_view, maximum_view, keep_views))
                    .then_some(*id)
            })
            .collect();
        for id in stale {
            if let Some(entry) = self.deferred.remove(&id) {
                self.deferred_bytes = self.deferred_bytes.saturating_sub(entry.encoded_len);
            }
        }
    }

    fn message_retainable(
        message: &ConsensusMessage,
        minimum_view: u64,
        maximum_view: u64,
        keep_views: [Option<u64>; 2],
    ) -> bool {
        match message {
            ConsensusMessage::Proposal(envelope) => {
                let view = envelope.proposal().body().view();
                (minimum_view..=maximum_view).contains(&view)
                    || keep_views.into_iter().flatten().any(|keep| keep == view)
            }
            ConsensusMessage::Vote(vote) => {
                (minimum_view..=maximum_view).contains(&vote.body().view())
            }
            // A valid precommit certificate remains useful after the rolling window moves.
            ConsensusMessage::Certificate(_) => true,
            ConsensusMessage::HandoffVote(_) | ConsensusMessage::HandoffCertificate(_) => true,
        }
    }

    pub(super) fn rebase(&mut self) -> Result<(), FinalityError> {
        let stale_round = self.round.as_ref().map(|round| {
            (
                self.seat.signer_index,
                round.context(),
                round.validator_set_id(),
            )
        });
        if let Some((signer_index, context, validator_set_id)) = stale_round {
            self.clear_finalized_round_journal(signer_index, context, validator_set_id)?;
        }
        let round = self.fresh_round()?;
        let handoff = if round.is_some() {
            self.fresh_handoff_state()?
        } else {
            None
        };
        self.round = round;
        self.handoff = handoff;
        self.authorized_handoff = None;
        self.availability_receipt = None;
        self.prepared.clear();
        self.checking.clear();
        self.failed_checks.clear();
        self.protected_values.clear();
        self.protected_values_context = None;
        self.durable_round_recovery = None;
        self.blocked_certificates.clear();
        self.certified_catchup.clear();
        self.stale_proposals.clear();
        self.clear_deferred();
        self.future_view_progress.clear();
        self.certified_future_view = None;
        self.pending_outbound.clear();
        self.outbound_ids.clear();
        self.restore_outbox()
    }

    pub(super) fn defer_local_proposal_build_failure(
        &mut self,
        error: FinalityError,
        height: u64,
        view: u64,
    ) -> Result<(), FinalityError> {
        if error.is_local_proposal_build_unavailable() {
            tracing::warn!(height, view, %error, "local proposal build is unavailable");
            return Ok(());
        }
        Err(error)
    }

    fn clear_finalized_round_journal(
        &self,
        signer_index: u32,
        context: tenrai_traidag::RoundContext,
        validator_set_id: Hash384,
    ) -> Result<(), FinalityError> {
        let head = self.checked_head()?;
        if head.height() < context.height() {
            return Ok(());
        }

        let chain = self.chain()?;
        let store = chain.store();
        store.clear_vote_intents_for_round(
            signer_index,
            context,
            validator_set_id,
            MAX_VALIDATOR_OUTBOX_PAGE,
        )?;
        store.clear_proposal_intents_for_round(
            signer_index,
            context,
            validator_set_id,
            MAX_VALIDATOR_OUTBOX_PAGE,
        )?;
        let limits = ProposalEnvelopeLimits::for_rules(chain.rules())?;
        store.clear_prepared_proposals_for_height(
            context.height(),
            MAX_VALIDATOR_PREPARED_PROPOSALS,
            limits,
        )?;

        while store.prune_validator_outbound_before(context.height(), MAX_VALIDATOR_OUTBOX_PAGE)?
            == MAX_VALIDATOR_OUTBOX_PAGE
        {}
        while store.prune_validator_outbound_before_view(
            context.height(),
            u64::MAX,
            MAX_VALIDATOR_OUTBOX_PAGE,
        )? == MAX_VALIDATOR_OUTBOX_PAGE
        {}
        Ok(())
    }

    /// Rebuild the round after sync. Own installs advance it through `finish_install`.
    pub(crate) fn reconcile_head(&mut self) -> Result<bool, FinalityError> {
        if self.installing.is_some() {
            return Ok(false);
        }
        let head = self.checked_head()?;
        if head == self.observed_head {
            return Ok(false);
        }
        self.rebase()?;
        Ok(true)
    }

    pub(super) fn head_changed(&self, predecessor: FinalizedHead) -> Result<bool, FinalityError> {
        Ok(self.checked_head()? != predecessor)
    }

    pub(super) fn activate_if_eligible(&mut self) -> Result<bool, FinalityError> {
        self.reconcile_head()?;
        if self.round.is_some() {
            return Ok(true);
        }
        let head = self.checked_head()?;
        if self.inactive_head == Some(head) {
            return Ok(false);
        }
        let Some(round) = self.fresh_round()? else {
            return Ok(false);
        };
        self.round = Some(round);
        self.handoff = self.fresh_handoff_state()?;
        self.authorized_handoff = None;
        self.availability_receipt = None;
        self.restore_outbox()?;
        Ok(true)
    }

    pub(super) fn checked_head(&self) -> Result<FinalizedHead, FinalityError> {
        if self.engine.is_poisoned() {
            return Err(FinalityError::LockPoisoned);
        }
        let head = self
            .chain
            .finalized_head_for_finality()
            .map_err(CutEngineError::from)?;
        if self.engine.is_poisoned() {
            return Err(FinalityError::LockPoisoned);
        }
        Ok(head)
    }

    pub(super) fn fresh_round(&mut self) -> Result<Option<RoundState>, FinalityError> {
        let shared = Arc::clone(&self.engine);
        let engine = shared.read().map_err(|_| FinalityError::LockPoisoned)?;
        let head = engine
            .chain()
            .finalized_head()
            .map_err(CutEngineError::from)?;
        let round = engine.finality_round(&mut self.seat, self.config.round_limits());
        match round {
            Ok(round) => {
                engine
                    .chain()
                    .require_validator_signer_continuity(self.seat.seed.public_key().as_bytes())
                    .map_err(CutEngineError::from)?;
                drop(engine);
                self.inactive_head = None;
                self.observed_head = head;
                Ok(Some(round))
            }
            Err(CutEngineError::InactiveSeat) => {
                drop(engine);
                if self.inactive_head.is_none() {
                    tracing::debug!(
                        height = head.height(),
                        "this validator's seat is not active, it does not vote"
                    );
                }
                self.inactive_head = Some(head);
                self.observed_head = head;
                Ok(None)
            }
            Err(error) => {
                drop(engine);
                Err(error.into())
            }
        }
    }

    pub(super) fn fresh_handoff_state(&self) -> Result<Option<HandoffState>, FinalityError> {
        self.with_engine_read(|engine| Ok(engine.handoff_descriptor()?.map(HandoffState::new)))
    }

    pub(super) fn enqueue_outbound(
        &mut self,
        message: ConsensusMessage,
    ) -> Result<(), FinalityError> {
        let id = message.id().map_err(|_| FinalityError::OutboundMalformed)?;
        if self.outbound_ids.contains(&id) {
            return Ok(());
        }
        if self.pending_outbound.len() >= MAX_PENDING_OUTBOUND
            || self.outbound_ids.len() >= MAX_VALIDATOR_OUTBOX_MESSAGES
        {
            return Err(FinalityError::OutboundQueueFull);
        }
        self.outbound_ids.insert(id);
        self.pending_outbound.push_back(message);
        Ok(())
    }

    pub(super) fn chain(&self) -> Result<ChainStore, FinalityError> {
        Ok(self.chain.clone())
    }

    pub(super) fn handoff_signer_id(&self) -> Hash384 {
        sha384_domain_hash(
            HANDOFF_SIGNER_ID_DOMAIN,
            &[self.seat.seed.public_key().as_bytes()],
        )
    }

    #[track_caller]
    pub(super) fn with_engine_read<T>(
        &self,
        operation: impl FnOnce(&CutEngine) -> Result<T, CutEngineError>,
    ) -> Result<T, FinalityError> {
        let (at, asked) = (std::panic::Location::caller(), std::time::Instant::now());
        let engine: RwLockReadGuard<'_, CutEngine> = self
            .engine
            .read()
            .map_err(|_| FinalityError::LockPoisoned)?;
        let granted = std::time::Instant::now();
        let result = operation(&engine);
        drop(engine);
        super::super::engine::note_engine_lock(at, asked, granted);
        Ok(result?)
    }

    /// Sync is collecting work for the open height's certified cut.
    pub(in crate::chain) fn follows_sync(&self) -> bool {
        let open = self.position().0;
        open != 0
            && self
                .with_engine_read(|engine| Ok(engine.sync_staged_height()))
                .is_ok_and(|staged| staged == Some(open))
    }

    pub(in crate::chain) fn next_prefix_run(&self) -> Result<Option<PrefixRun>, FinalityError> {
        self.with_engine_read(CutEngine::next_prefix_run)
    }

    /// Schedule the proposal's state check and its successor's speculative prefix once.
    pub(in crate::chain) fn next_install_precheck(
        &mut self,
    ) -> Option<(
        crate::chain::install_precheck::InstallPrecheck,
        Option<PrefixRun>,
    )> {
        if self.installing.is_some() {
            return None;
        }
        let (candidate_id, prepared) = self
            .prepared
            .iter()
            .max_by_key(|(_, prepared)| prepared.envelope().proposal().body().view())?;
        if self.prechecked == Some(*candidate_id) {
            return None;
        }
        let candidate_id = *candidate_id;
        let next_height = prepared.candidate().commitment().height().saturating_add(1);
        let state_nodes = prepared.written_nodes();
        let next_prefix = self
            .with_engine_read(|engine| {
                engine.prefix_run_after(
                    prepared.predecessor(),
                    prepared.candidate(),
                    prepared.queue(),
                    Arc::clone(&state_nodes),
                )
            })
            .unwrap_or_else(|error| {
                tracing::debug!(height = next_height, %error, "cut prefix waits for the install");
                None
            });
        // A prefix run before the install reads these paths itself.
        let next_outputs = if next_prefix.is_some() {
            Vec::new()
        } else {
            self.with_engine_read(|engine| {
                Ok(engine.prefix_outputs_after(prepared.queue(), next_height))
            })
            .unwrap_or_default()
        };
        let registered = self
            .with_engine_read(|engine| prepared.registered_work(engine))
            .ok();
        let precheck = prepared.install_precheck(
            self.chain.clone(),
            state_nodes,
            next_outputs,
            registered,
            Arc::clone(&self.prechecked_availability),
        );
        self.prechecked = Some(candidate_id);
        Some((precheck, next_prefix))
    }

    /// The paths the next cut reads, for when its prefix is held or still running.
    pub(in crate::chain) fn next_cut_paths(&self) -> Result<CutPaths, FinalityError> {
        self.with_engine_read(CutEngine::next_cut_paths)
    }

    /// Runs read-only cut work on a copy, so work and transactions keep arriving while it runs.
    #[track_caller]
    pub(super) fn with_engine_copy<T>(
        &self,
        operation: impl FnOnce(&CutEngine) -> Result<T, CutEngineError>,
    ) -> Result<T, FinalityError> {
        let (at, asked) = (std::panic::Location::caller(), std::time::Instant::now());
        let engine = self
            .engine
            .read()
            .map_err(|_| FinalityError::LockPoisoned)?;
        let granted = std::time::Instant::now();
        let builder = engine.builder();
        drop(engine);
        super::super::engine::note_engine_lock(at, asked, granted);
        let waited = granted.saturating_duration_since(asked);
        if waited >= std::time::Duration::from_millis(25) {
            let (height, view) = self.position();
            tracing::debug!(
                target: "tenrai_node::finality_timing",
                height,
                view,
                %at,
                waited_ms = waited.as_millis(),
                "finality engine copy waited for the reader lock"
            );
        }
        Ok(builder?.build(operation)?)
    }
}
