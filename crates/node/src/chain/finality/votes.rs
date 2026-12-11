use super::*;

impl FinalityActor {
    pub(super) fn admit_vote(&mut self, vote: Vote) -> Result<(), FinalityError> {
        match self.round().validate_vote(&vote) {
            Ok(()) => {
                if let Some(earlier) = self.round().contradicted_vote(&vote) {
                    self.note_equivocation(&earlier, &vote);
                }
                let previous_valid = self.round().valid_value();
                let (signer, body) = (vote.signer_index(), vote.body());
                self.round
                    .as_mut()
                    .expect("active finality round")
                    .admit_vote(vote)?;
                if self.round().valid_value() != previous_valid {
                    self.persist_view_recovery()?;
                }
                tracing::debug!(
                    signer,
                    phase = ?body.phase(),
                    height = body.height(),
                    view = body.view(),
                    nil = body.value_digest() == nil_value(),
                    "finality vote received"
                );
                Ok(())
            }
            Err(RoundError::FutureView) => {
                // The payload window must not hide a distant honest committee after an
                // outage. Verify its existing full vote identity before keeping a hint.
                self.round().validate_view_progress_vote(&vote)?;
                let (signer, view) = (vote.signer_index(), vote.body().view());
                if signer != self.seat.signer_index && view > self.round().view() {
                    let latest = self.future_view_progress.entry(signer).or_insert(view);
                    *latest = (*latest).max(view);
                }
                if self.round().retains_view(view) {
                    self.defer_verified_vote(vote)
                } else {
                    self.ingress_needs_retry = true;
                    Ok(())
                }
            }
            Err(error) => Err(error.into()),
        }
    }

    pub(super) fn waiting_for_certified_proposal(&self) -> Result<bool, FinalityError> {
        let round = self.round();
        let view = round.view();
        let Some(certificate) = round.precommit_evidence_at(view)? else {
            return Ok(false);
        };
        Ok(certificate.body().value_digest() != nil_value() && !round.has_proposal_at(view))
    }

    pub(super) fn try_propose(&mut self) -> Result<Option<ProposalBody>, FinalityError> {
        self.reconcile_head()?;
        let (context, view, valid) = {
            let round = self.round();
            let view = round.view();
            if !round.local_is_proposer()?
                || round.has_proposal_at(view)
                || round.has_precommit_evidence_at(view)?
            {
                return Ok(None);
            }
            (round.context(), view, round.valid_value())
        };

        let started = std::time::Instant::now();
        let cpu_started = tenrai_platform::thread_cpu_time();
        let mut timing = tracing::enabled!(
            target: "tenrai_node::finality_timing",
            tracing::Level::DEBUG
        )
        .then(|| super::super::engine::StepClock::new(started));
        let (
            candidate,
            parent_precommit_receipt,
            transition,
            registration_ids,
            availability_receipt,
            private_items,
            valid_round,
            polc,
            built,
        ) = if let Some(valid) = valid {
            let Some(prepared) = self.prepared.get(&valid.value_digest()) else {
                return Ok(None);
            };
            if prepared.candidate().id() != valid.value_digest() {
                return Ok(None);
            }
            let Some(polc) = self.round().valid_polc()? else {
                return Ok(None);
            };
            (
                prepared.candidate(),
                prepared.envelope().parent_precommit_receipt().clone(),
                prepared.transition_proof().clone(),
                prepared.envelope().registration_ids().to_vec(),
                prepared.envelope().availability_receipt().clone(),
                prepared.envelope().private().clone(),
                Some(valid.view()),
                Some(polc),
                None,
            )
        } else {
            let Some(receipt) = self.availability_receipt.clone() else {
                return Ok(None);
            };
            let handoff = self.authorized_handoff.clone();
            let transition = match handoff {
                Some(proof) => CutTransitionProof::epoch_handoff(proof),
                None => CutTransitionProof::ordinary(),
            };
            let (local, now) = (self.seat.signer_index, std::time::Instant::now());
            let predecessor = context.height().saturating_sub(1);
            // As for the availability proposal: a member that precommitted the predecessor has
            // it, or will in a moment.
            let signers = self.finalized_signers(predecessor);
            let can_vote = |member: u32, finalized: u64| {
                finalized >= predecessor || signers.is_some_and(|signers| signers.contains(&member))
            };
            let committee = self.round().committee();
            let held = |candidates: &[Hash384]| {
                self.private_holders
                    .as_ref()?
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .quorum_held(
                        committee,
                        local,
                        candidates,
                        can_vote,
                        &super::super::holdings::SilentMembers::default(),
                        now,
                    )
                    .map(|held| held.blocks)
            };
            let build = match self.with_engine_copy(|engine| {
                engine.build_receipt_candidate_choosing(
                    transition,
                    receipt,
                    super::super::private_stage::PrivateChoice::SelectHeld(&held),
                )
            }) {
                Ok(build) => build,
                Err(FinalityError::Engine(CutEngineError::HandoffRequired)) => return Ok(None),
                Err(FinalityError::Engine(CutEngineError::HeadMoved)) => {
                    self.rebase()?;
                    return Ok(None);
                }
                Err(error) => {
                    self.defer_local_proposal_build_failure(error, context.height(), view)?;
                    return Ok(None);
                }
            };
            (
                build.candidate(),
                build.parent_precommit_receipt().clone(),
                build.transition_proof().clone(),
                build
                    .registrations()
                    .iter()
                    .map(|registration| registration.registered.block_id())
                    .collect(),
                build.availability_receipt().clone(),
                build.private_items().clone(),
                None,
                None,
                Some(build),
            )
        };

        let candidate_cpu_ms = timing.as_mut().map(|timing| {
            timing.done("build");
            super::super::engine::cpu_millis_since(cpu_started)
        });
        let body = ProposalBody::new(
            context.chain_id(),
            context.protocol_version(),
            candidate.commitment().validator_set_id(),
            context.height(),
            view,
            candidate.id(),
            valid_round,
            polc.as_ref().map(polc_digest).unwrap_or(Hash384::ZERO),
        )?;
        let chain = self.chain()?;
        let slot = ProposalIntentSlot::new(
            body.protocol_version(),
            body.validator_set_id(),
            body.height(),
            body.view(),
        );
        if chain
            .store()
            .proposal_intent(self.seat.signer_index, slot)?
            .is_some_and(|intent| intent != body)
        {
            return Ok(None);
        }
        self.persist_view_recovery()?;
        chain
            .store()
            .reserve_proposal_body(self.seat.signer_index, body)?;
        if let Some(timing) = &mut timing {
            timing.done("reserve");
        }

        let mut randomness = [0_u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES];
        OsRng
            .try_fill_bytes(&mut randomness)
            .map_err(|_| FinalityError::Randomness)?;
        let proposal = Proposal::sign(body, self.seat.signer_index, &self.seat.seed, randomness)?;
        let limits = ProposalEnvelopeLimits::for_rules(chain.rules())?;
        let envelope = ProposalEnvelope::new(
            ProposalEnvelopeParts {
                proposal,
                candidate,
                parent_precommit_receipt,
                transition,
                registration_ids,
                availability_receipt,
                polc,
            },
            limits,
        )?
        .with_private(private_items);
        if let Some(timing) = &mut timing {
            timing.done("sign_and_frame");
        }
        chain.store().record_prepared_proposal(&envelope, limits)?;
        let message = ConsensusMessage::Proposal(Box::new(envelope.clone()));
        let outbound = ValidatorOutboundMessage::new(
            ValidatorOutboundClass::Proposal,
            body.chain_id(),
            body.height(),
            body.view(),
            validator_proposal_outbound_id(self.seat.signer_index, body),
            message
                .encode()
                .map_err(|_| FinalityError::OutboundMalformed)?,
        )?;
        chain
            .store()
            .record_local_proposal(self.seat.signer_index, body, outbound)?;

        self.enqueue_outbound(message)?;
        if let Some(timing) = &mut timing {
            timing.done("journal_and_enqueue");
            tracing::debug!(
                target: "tenrai_node::finality_timing",
                height = body.height(),
                view = body.view(),
                candidate = %body.candidate_id(),
                ?candidate_cpu_ms,
                phases_ms = %timing.report(),
                "finality proposal queued"
            );
        }
        let build_time = started.elapsed();
        let build_cpu = super::super::engine::cpu_millis_since(cpu_started);
        self.admit_proposal_with(envelope, built)?;
        tracing::debug!(
            height = body.height(),
            view = body.view(),
            build_millis = build_time.as_millis(),
            build_cpu,
            millis = started.elapsed().as_millis(),
            cpu = super::super::engine::cpu_millis_since(cpu_started),
            "finality proposal signed"
        );
        Ok(self
            .round
            .as_ref()
            .filter(|round| {
                round.context() == context && round.view() == view && round.has_proposal_at(view)
            })
            .map(|_| body))
    }

    pub(super) fn sign_vote(
        &mut self,
        signer_index: u32,
        body: VoteBody,
    ) -> Result<(), FinalityError> {
        if signer_index != self.seat.signer_index {
            return Err(FinalityError::OutboundMalformed);
        }

        #[cfg(test)]
        if body.phase() == VotePhase::Prevote
            && let Some(before) = self.before_local_prevote.take()
        {
            before();
        }

        let started = std::time::Instant::now();
        self.persist_view_recovery()?;
        let previous_lock = self.round().locked_value();
        let chain = self.chain()?;
        chain
            .store()
            .reserve_vote_body(self.seat.signer_index, body)?;
        let mut randomness = [0_u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES];
        OsRng
            .try_fill_bytes(&mut randomness)
            .map_err(|_| FinalityError::Randomness)?;
        // Persist the private items before voting. A certified cut must survive
        // all voters restarting, even if nobody else holds its items.
        if let Some(prepared) = self.prepared.get(&body.value_digest()) {
            let items = prepared.private_item_bytes();
            if !items.is_empty() {
                chain
                    .store()
                    .record_voted_private_items(body.height(), items)
                    .map_err(CutEngineError::from)?;
            }
        }
        let vote = Vote::sign(body, self.seat.signer_index, &self.seat.seed, randomness)?;
        let message = ConsensusMessage::Vote(vote);
        let outbound = ValidatorOutboundMessage::new(
            ValidatorOutboundClass::Vote,
            body.chain_id(),
            body.height(),
            body.view(),
            validator_vote_outbound_id(self.seat.signer_index, body),
            message
                .encode()
                .map_err(|_| FinalityError::OutboundMalformed)?,
        )?;
        let entry = chain
            .store()
            .record_local_vote(self.seat.signer_index, body, outbound)?;
        if entry.message().class() != ValidatorOutboundClass::Vote
            || entry.message().chain_id() != body.chain_id()
            || entry.message().target_height() != body.height()
            || entry.message().target_view() != body.view()
            || entry.message().dedup_id()
                != validator_vote_outbound_id(self.seat.signer_index, body)
        {
            return Err(FinalityError::OutboundMalformed);
        }
        let stored = ConsensusMessage::from_bytes(entry.message().payload(), self.wire)
            .map_err(|_| FinalityError::OutboundMalformed)?;
        let ConsensusMessage::Vote(vote) = stored.clone() else {
            return Err(FinalityError::OutboundMalformed);
        };
        if vote.signer_index() != self.seat.signer_index || vote.body() != body {
            return Err(FinalityError::OutboundMalformed);
        }
        vote.verify(self.round().committee())?;
        self.enqueue_outbound(stored)?;
        let round = self.round.as_mut().expect("active finality round");
        round.confirm_local_vote(body)?;
        round.admit_vote(vote)?;
        if self.round().locked_value() != previous_lock {
            self.persist_view_recovery()?;
        }
        if tracing::enabled!(target: "tenrai_node::finality_timing", tracing::Level::DEBUG) {
            let millis = started.elapsed().as_millis();
            let nil = body.value_digest() == nil_value();
            if body.view() > 0 || nil || millis >= 100 {
                tracing::debug!(
                    target: "tenrai_node::finality_timing",
                    height = body.height(),
                    view = body.view(),
                    signer = signer_index,
                    phase = ?body.phase(),
                    value = %body.value_digest(),
                    nil,
                    millis,
                    "finality vote recorded"
                );
            }
        }
        tracing::debug!(
            phase = ?body.phase(),
            height = body.height(),
            view = body.view(),
            nil = body.value_digest() == nil_value(),
            millis = started.elapsed().as_millis(),
            "finality vote signed"
        );
        Ok(())
    }

    pub(super) fn install_certificate(
        &mut self,
        certificate: Certificate,
    ) -> Result<FinalityProgress, FinalityError> {
        if self.installing.is_some() {
            return Ok(FinalityProgress::Pending);
        }
        let started = std::time::Instant::now();
        let candidate_id = certificate.body().value_digest();
        if self.blocked_certificates.contains(&candidate_id) {
            return Ok(FinalityProgress::Pending);
        }
        let Some(prepared) = self.prepared.get(&candidate_id) else {
            return Ok(FinalityProgress::Pending);
        };
        if prepared.candidate().id() != candidate_id {
            return Err(FinalityError::MissingPreparedProposal);
        }
        let predecessor = prepared.predecessor();
        if self.head_changed(predecessor)? {
            self.rebase()?;
            return Ok(FinalityProgress::Pending);
        }
        match self.with_engine_read(|engine| engine.ensure_prepared_proposal_artifacts(prepared)) {
            Ok(()) => {}
            Err(FinalityError::Engine(CutEngineError::Pool(WorkPoolError::MissingArtifact))) => {
                let retry = ConsensusMessage::Proposal(Box::new(prepared.envelope().clone()));
                if self.can_defer_message(&retry)? {
                    self.defer_message(retry)?;
                }
                return Ok(FinalityProgress::Pending);
            }
            Err(FinalityError::Engine(CutEngineError::HeadMoved)) => {
                self.rebase()?;
                return Ok(FinalityProgress::Pending);
            }
            Err(FinalityError::Engine(error)) => {
                if self.head_changed(predecessor)? {
                    self.rebase()?;
                    return Ok(FinalityProgress::Pending);
                }
                tracing::warn!(%error, "certified proposal artifacts could not be prepared");
                self.blocked_certificates.insert(candidate_id);
                return Ok(FinalityProgress::Pending);
            }
            Err(error) => return Err(error),
        }
        let mut steps = super::super::engine::StepClock::new(started);
        steps.done("artifacts");
        let body = certificate.body();
        let message = ConsensusMessage::Certificate(certificate.clone());
        let outbound = ValidatorOutboundMessage::new(
            ValidatorOutboundClass::Certificate,
            body.chain_id(),
            body.height(),
            body.view(),
            validator_certificate_outbound_id(body),
            message
                .encode()
                .map_err(|_| FinalityError::OutboundMalformed)?,
        )?;
        let prepared = self
            .prepared
            .remove(&candidate_id)
            .expect("the prepared proposal was checked above");
        let prechecked = self
            .prechecked_availability
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        self.installing = Some(Installing {
            certificate: certificate.clone(),
            predecessor,
            since: started,
            cancelled: Arc::clone(&cancelled),
        });
        let job = installer::InstallJob {
            prepared,
            certificate,
            prechecked,
            journal: (body, outbound),
            cancelled,
            steps,
        };
        let job = match &self.installer {
            Some(installer) => match installer.submit(job) {
                None => return Ok(FinalityProgress::Pending),
                Some(job) => job,
            },
            None => job,
        };
        let (done, leftovers) = installer::install(&self.engine, job);
        leftovers.finish(self.chain.store());
        self.finish_install(done)
    }

    /// A cut is being installed and the next signing round is still closed.
    pub(crate) const fn is_installing(&self) -> bool {
        self.installing.is_some()
    }

    /// Install a prepared cut during sync without advancing the voting round.
    pub(crate) fn install_current_certificate(
        &mut self,
    ) -> Result<FinalityProgress, FinalityError> {
        if self.installing.is_some() || self.handoff.is_some() || self.protected_recovery_pending {
            return Ok(FinalityProgress::Pending);
        }
        let Some(round) = self.round.as_ref() else {
            return Ok(FinalityProgress::Pending);
        };
        let Some(certificate) = round.pending_finality_certificate()? else {
            return Ok(FinalityProgress::Pending);
        };
        self.install_certificate(certificate)
    }

    /// Start of the install for cut pacing.
    pub(crate) fn installing_since(&self) -> Option<std::time::Instant> {
        self.installing.as_ref().map(|installing| installing.since)
    }

    /// Open the next round after the install completes.
    pub(super) fn finish_install(
        &mut self,
        done: installer::InstallDone,
    ) -> Result<FinalityProgress, FinalityError> {
        let Some(installing) = self.installing.take() else {
            return Ok(FinalityProgress::Pending);
        };
        let installer::InstallDone { result, mut steps } = done;
        steps.done("handed_back");
        let installed = match result {
            Ok(installed) => installed,
            Err(installer::InstallFailure::Panicked(panic)) => std::panic::resume_unwind(panic),
            Err(installer::InstallFailure::Prepare(error)) => {
                return self.after_failed_prepare(&installing, error);
            }
            Err(installer::InstallFailure::Write(FinalityError::Engine(
                CutEngineError::HeadMoved,
            ))) => {
                self.rebase()?;
                return Ok(FinalityProgress::Pending);
            }
            Err(installer::InstallFailure::Write(error)) => return Err(error),
        };
        let certificate = installing.certificate;
        let chain = self.chain()?;
        let cleanup_limits = ProposalEnvelopeLimits::for_rules(chain.rules())?;
        let body = certificate.body();
        let signers = certificate
            .signatures()
            .iter()
            .map(|signed| signed.signer_index)
            .collect::<BTreeSet<_>>();
        let head = installed.head;
        self.installed_cut = Some(installed.announcement);
        let signer = self.seat.signer_index;
        let round = tenrai_traidag::RoundContext::new(
            body.chain_id(),
            body.protocol_version(),
            body.height(),
        );
        let mut costs = super::store_costs::StoreCosts::default();
        if let Some(retain_from) = head.height().checked_add(1)
            && let Err(error) = costs.measure("availability_signer_safety", || {
                chain
                    .store()
                    .prune_availability_signer_safety(head.height(), retain_from)
            })
        {
            tracing::warn!(%error, "availability signer-safety cleanup failed");
        }
        costs.measure("vote_intents", || {
            chain.store().clear_vote_intents_for_round(
                signer,
                round,
                body.validator_set_id(),
                MAX_VALIDATOR_OUTBOX_PAGE,
            )
        })?;
        costs.measure("proposal_intents", || {
            chain.store().clear_proposal_intents_for_round(
                signer,
                round,
                body.validator_set_id(),
                MAX_VALIDATOR_OUTBOX_PAGE,
            )
        })?;
        if let Err(error) = costs.measure("prepared_proposals", || {
            chain.store().clear_prepared_proposals_for_height(
                body.height(),
                MAX_VALIDATOR_PREPARED_PROPOSALS,
                cleanup_limits,
            )
        }) {
            tracing::warn!(%error, "prepared proposal cleanup failed");
        }
        steps.done("cleanup");

        self.prepared.clear();
        self.protected_values.clear();
        self.protected_values_context = None;
        self.durable_round_recovery = None;
        self.blocked_certificates.clear();
        self.certified_catchup.clear();
        self.stale_proposals.clear();
        self.clear_deferred();
        self.future_view_progress.clear();
        self.certified_future_view = None;
        self.outbound_ids.clear();
        for queued in &self.pending_outbound {
            let id = queued.id().map_err(|_| FinalityError::OutboundMalformed)?;
            self.outbound_ids.insert(id);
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
        self.finalized_signers = Some((head.height(), signers));
        steps.done("round");
        let _ = costs.measure("outbox", || {
            chain
                .store()
                .prune_validator_outbound_before(head.height(), MAX_VALIDATOR_OUTBOX_PAGE)
        });
        steps.done("outbox");
        costs.log(
            "installed cut cleanup",
            body.height(),
            std::time::Duration::ZERO,
        );
        tracing::debug!(
            height = body.height(),
            view = body.view(),
            millis = installing.since.elapsed().as_millis(),
            steps = %steps.report(),
            "finality certificate installed"
        );
        Ok(FinalityProgress::Finalized(head))
    }

    fn after_failed_prepare(
        &mut self,
        installing: &Installing,
        error: FinalityError,
    ) -> Result<FinalityProgress, FinalityError> {
        match error {
            FinalityError::Engine(CutEngineError::HeadMoved) => {
                self.rebase()?;
                Ok(FinalityProgress::Pending)
            }
            FinalityError::Engine(CutEngineError::Pool(WorkPoolError::MissingArtifact)) => Err(
                FinalityError::Engine(CutEngineError::Pool(WorkPoolError::MissingArtifact)),
            ),
            FinalityError::Engine(error) => {
                if self.head_changed(installing.predecessor)? {
                    self.rebase()?;
                    return Ok(FinalityProgress::Pending);
                }
                tracing::warn!(%error, "certified proposal could not be prepared");
                self.blocked_certificates
                    .insert(installing.certificate.body().value_digest());
                Ok(FinalityProgress::Pending)
            }
            error => Err(error),
        }
    }
}

pub(super) struct Installing {
    certificate: Certificate,
    predecessor: FinalizedHead,
    since: std::time::Instant,
    cancelled: Arc<std::sync::atomic::AtomicBool>,
}

impl Installing {
    pub(super) fn cancel(&self) {
        self.cancelled
            .store(true, std::sync::atomic::Ordering::Release);
    }
}
