use super::*;

impl FinalityActor {
    /// Receipts of deferred proposals. Their signers can supply the missing work.
    pub(in crate::chain) fn deferred_proposal_receipts(
        &self,
    ) -> impl Iterator<Item = &AvailabilityReceipt> {
        self.deferred
            .values()
            .filter_map(|entry| match &entry.message {
                ConsensusMessage::Proposal(envelope) => Some(envelope.availability_receipt()),
                _ => None,
            })
    }

    /// The announcement of the cut this actor installed as `head`, once.
    pub(in crate::chain) fn take_installed_cut(
        &mut self,
        head: FinalizedHead,
    ) -> Option<crate::chain::follow::CutAnnouncement> {
        self.installed_cut
            .take()
            .filter(|cut| FinalizedHead::from_candidate(cut.candidate) == head)
    }

    pub(in crate::chain) fn deferred_proposal_work(&self) -> Vec<Hash384> {
        self.deferred
            .values()
            .filter_map(|entry| match &entry.message {
                ConsensusMessage::Proposal(envelope) => Some(envelope),
                _ => None,
            })
            .flat_map(|envelope| envelope.availability_receipt().outcome().descriptors())
            .map(|descriptor| descriptor.block_id())
            .collect()
    }

    pub(crate) fn want_work(&self, ids: Vec<Hash384>) -> Result<Vec<Hash384>, FinalityError> {
        let (at, asked) = (std::panic::Location::caller(), std::time::Instant::now());
        let mut engine = self
            .engine
            .write()
            .map_err(|_| FinalityError::LockPoisoned)?;
        let granted = std::time::Instant::now();
        let height = self.observed_head.height().saturating_add(1);
        let wanted = engine.want_work(height, ids);
        drop(engine);
        super::super::engine::note_engine_lock(at, asked, granted);
        Ok(wanted)
    }

    pub(crate) fn summary(&self) -> String {
        let Some(round) = self.round.as_ref() else {
            return "inactive".to_owned();
        };
        let view = round.view();
        let proposer = round
            .expected_proposer(view)
            .map(|id| id.to_hex()[..8].to_owned())
            .unwrap_or_default();
        let (prevotes, precommits) = round.votes_at_view();
        format!(
            "proposer={proposer} local_proposer={} proposal={} receipt={} prevotes={prevotes} \
             precommits={precommits} deferred={} prepared={}",
            round.local_is_proposer().unwrap_or(false),
            round.has_proposal_at(view),
            self.availability_receipt.is_some(),
            self.deferred.len(),
            self.prepared.len(),
        )
    }

    /// Height and view of the open round, for logs; zero while no round is open.
    pub(crate) fn position(&self) -> (u64, u64) {
        self.round
            .as_ref()
            .map_or((0, 0), |round| (round.context().height(), round.view()))
    }

    /// Supplies the receipt that may authorize one proposal at the current head.
    pub(crate) fn supply_availability_receipt(
        &mut self,
        receipt: AvailabilityReceipt,
    ) -> Result<bool, FinalityError> {
        self.reconcile_head()?;
        if self.availability_receipt.is_some() {
            return Ok(false);
        }
        self.validate_certified_availability_receipt(&receipt)?;
        let checked = self.with_engine_read(|engine| {
            engine.rebuild_receipt_availability_plan(&receipt)?;
            Ok(())
        });
        match checked {
            Ok(()) => {}
            Err(FinalityError::Engine(CutEngineError::HeadMoved)) => {
                self.reconcile_head()?;
                return Ok(false);
            }
            Err(FinalityError::Engine(CutEngineError::AvailabilityReceiptContextMismatch)) => {
                self.reconcile_head()?;
                return Ok(false);
            }
            Err(error) => return Err(error),
        }
        if self.reconcile_head()? {
            return Ok(false);
        }
        let (height, view) = self.position();
        if crate::block_trace::on() {
            let leader = receipt.proposal().proposer_index();
            for descriptor in receipt.outcome().descriptors() {
                crate::block_trace::note(
                    &descriptor.block_id(),
                    crate::block_trace::Stage::Certified,
                    format_args!("height={height} view={view} leader={leader}"),
                );
            }
        }
        self.availability_receipt = Some(receipt);
        tracing::debug!(
            target: "tenrai_node::finality_timing",
            height,
            view,
            "finality availability receipt installed"
        );
        Ok(true)
    }

    /// Checks that the current availability leader authorized this batch.
    pub(crate) fn validate_current_availability_proposal(
        &self,
        proposal: &AvailabilityProposal,
    ) -> Result<(), FinalityError> {
        let round = self.round();
        if proposal.view() != round.view() {
            return Err(FinalityError::AvailabilityContext);
        }
        self.validate_retained_availability_proposal(proposal)
    }

    /// Checks a receipt leader that is still inside the local finality view window.
    pub(crate) fn validate_retained_availability_proposal(
        &self,
        proposal: &AvailabilityProposal,
    ) -> Result<(), FinalityError> {
        let round = self.round();
        let expected = round.expected_proposer(proposal.view())?;
        let proposer = round
            .committee()
            .validator(proposal.proposer_index())
            .ok_or(FinalityError::AvailabilityContext)?;
        if proposer.validator_id != expected {
            return Err(FinalityError::AvailabilityContext);
        }
        proposal.verify_member_signature(round.committee())?;
        Ok(())
    }

    /// Validates a certified receipt after its live leader slot may have aged out.
    pub(crate) fn validate_certified_availability_receipt(
        &self,
        receipt: &AvailabilityReceipt,
    ) -> Result<(), FinalityError> {
        let round = self.round();
        if round.retains_view(receipt.proposal().view()) {
            self.validate_retained_availability_proposal(receipt.proposal())?;
        } else {
            receipt
                .proposal()
                .verify_member_signature(round.committee())?;
        }
        receipt.verify(round.committee())?;
        Ok(())
    }

    /// Handles only non-canonical consensus state. Call `drive` separately.
    pub(crate) fn admit(&mut self, message: ConsensusMessage) -> Result<(), FinalityError> {
        if !self.activate_if_eligible()? {
            return Ok(());
        }
        if self.handoff.is_some() {
            return self.admit_handoff(message);
        }
        let result = match message {
            ConsensusMessage::Proposal(_) if self.installing.is_some() => {
                self.ingress_needs_retry = true;
                Ok(())
            }
            ConsensusMessage::Proposal(envelope) => self.admit_proposal(*envelope),
            ConsensusMessage::Vote(vote) => self.admit_vote(vote),
            ConsensusMessage::Certificate(certificate) => self.admit_certificate(certificate),
            ConsensusMessage::HandoffVote(_) | ConsensusMessage::HandoffCertificate(_) => {
                Err(FinalityError::UnexpectedHandoff)
            }
        };
        if let Some(installing) = &self.installing
            && result
                .as_ref()
                .is_err_and(|error| error.requires_finality_halt())
        {
            installing.cancel();
        }
        result
    }

    /// Only retained or fully processed payloads may stay deduplicated by the relay.
    /// Progress hints and bounded-cache drops must be retryable after the round catches up.
    pub(crate) fn admit_for_ingress(
        &mut self,
        message: ConsensusMessage,
    ) -> Result<bool, FinalityError> {
        self.ingress_needs_retry = false;
        self.admit(message)?;
        Ok(!self.ingress_needs_retry)
    }

    #[cfg(test)]
    pub(crate) fn drive(&mut self) -> Result<FinalityProgress, FinalityError> {
        self.drive_with_finality(true)
    }

    /// Advances votes and proposals while optionally holding a ready certificate.
    pub(crate) fn drive_with_finality(
        &mut self,
        permit_finality: bool,
    ) -> Result<FinalityProgress, FinalityError> {
        if self.installing.is_some() {
            return Ok(FinalityProgress::Pending);
        }
        if !self.activate_if_eligible()? {
            return Ok(FinalityProgress::Pending);
        }
        if self.protected_recovery_pending {
            self.restore_outbox()?;
            if self.protected_recovery_pending {
                return Ok(FinalityProgress::Pending);
            }
        }
        if self.handoff.is_some() {
            return self.drive_handoff(permit_finality);
        }
        if let Some(certificate) = self.ready_certified_catchup() {
            return if permit_finality {
                self.install_certificate(certificate)
            } else {
                Ok(FinalityProgress::Pending)
            };
        }
        if let Some(certificate) = self.round().pending_finality_certificate()? {
            return if permit_finality {
                self.install_certificate(certificate)
            } else {
                Ok(FinalityProgress::Pending)
            };
        }
        if self.waiting_for_certified_proposal()? {
            return Ok(FinalityProgress::Pending);
        }

        let mut local_proposal = self.try_propose()?;
        loop {
            if let Some(certificate) = self.round().pending_finality_certificate()? {
                return if permit_finality {
                    self.install_certificate(certificate)
                } else {
                    Ok(FinalityProgress::Pending)
                };
            }
            match self
                .round
                .as_mut()
                .expect("active finality round")
                .next_action()?
            {
                None => return Ok(FinalityProgress::Pending),
                Some(RoundAction::SignVote { signer_index, body }) => {
                    if let Some(proposal) = local_proposal.take()
                        && signer_index == self.seat.signer_index
                        && body.phase() == VotePhase::Prevote
                        && body.chain_id() == proposal.chain_id()
                        && body.protocol_version() == proposal.protocol_version()
                        && body.validator_set_id() == proposal.validator_set_id()
                        && body.height() == proposal.height()
                        && body.view() == proposal.view()
                        && body.value_digest() == proposal.candidate_id()
                        && let Some(node) = self.early_proposal_host.clone()
                    {
                        self.flush_outbound(&node)?;
                    }
                    self.sign_vote(signer_index, body)?;
                }
                Some(RoundAction::Finalize(certificate)) => {
                    return if permit_finality {
                        self.install_certificate(certificate)
                    } else {
                        Ok(FinalityProgress::Pending)
                    };
                }
            }
        }
    }

    fn timeout_round_context(&self) -> Option<(tenrai_traidag::RoundContext, Hash384, u64)> {
        self.round
            .as_ref()
            .map(|round| (round.context(), round.validator_set_id(), round.view()))
    }

    #[cfg(test)]
    pub(crate) fn on_proposal_timeout(&mut self) -> Result<FinalityProgress, FinalityError> {
        self.on_proposal_timeout_with_finality(true)
    }

    pub(crate) fn on_proposal_timeout_with_finality(
        &mut self,
        permit_finality: bool,
    ) -> Result<FinalityProgress, FinalityError> {
        if self.installing.is_some() {
            return Ok(FinalityProgress::Pending);
        }
        // The service's timer belongs to the round it observed before reconciliation.
        // Public sync can install its cut without the cut-feed notice being handled yet.
        let timed_round = self.timeout_round_context();
        if !self.activate_if_eligible()? {
            return Ok(FinalityProgress::Pending);
        }
        if self.timeout_round_context() != timed_round {
            return Ok(FinalityProgress::Pending);
        }
        if self.protected_recovery_pending {
            return self.drive_with_finality(permit_finality);
        }
        if self.handoff.is_some() {
            return self.drive_handoff(permit_finality);
        }
        self.retry_deferred();
        // Retrying deferred messages can advance the certified head.
        if self.timeout_round_context() != timed_round {
            return Ok(FinalityProgress::Pending);
        }
        if self.waiting_for_certified_proposal()? {
            return Ok(FinalityProgress::Pending);
        }
        if permit_finality && self.round().pending_finality_certificate()?.is_some() {
            return self.drive_with_finality(true);
        }
        self.round
            .as_mut()
            .expect("active finality round")
            .on_proposal_timeout()?;
        self.drive_with_finality(permit_finality)
    }

    #[cfg(test)]
    pub(crate) fn on_prevote_timeout(&mut self) -> Result<FinalityProgress, FinalityError> {
        self.on_prevote_timeout_with_finality(true)
    }

    pub(crate) fn on_prevote_timeout_with_finality(
        &mut self,
        permit_finality: bool,
    ) -> Result<FinalityProgress, FinalityError> {
        if self.installing.is_some() {
            return Ok(FinalityProgress::Pending);
        }
        // The service's timer belongs to the round it observed before reconciliation.
        // Public sync can install its cut without the cut-feed notice being handled yet.
        let timed_round = self.timeout_round_context();
        if !self.activate_if_eligible()? {
            return Ok(FinalityProgress::Pending);
        }
        if self.timeout_round_context() != timed_round {
            return Ok(FinalityProgress::Pending);
        }
        if self.protected_recovery_pending {
            return self.drive_with_finality(permit_finality);
        }
        if self.handoff.is_some() {
            return self.drive_handoff(permit_finality);
        }
        self.retry_deferred();

        if self.timeout_round_context() != timed_round {
            return Ok(FinalityProgress::Pending);
        }
        if self.waiting_for_certified_proposal()? {
            return Ok(FinalityProgress::Pending);
        }
        if permit_finality && self.round().pending_finality_certificate()?.is_some() {
            return self.drive_with_finality(true);
        }
        self.round
            .as_mut()
            .expect("active finality round")
            .on_prevote_timeout()?;
        self.drive_with_finality(permit_finality)
    }

    pub(crate) fn on_precommit_timeout_with_finality(
        &mut self,
        permit_finality: bool,
    ) -> Result<FinalityProgress, FinalityError> {
        if self.installing.is_some() {
            return Ok(FinalityProgress::Pending);
        }
        // The service's timer belongs to the round it observed before reconciliation.
        // Public sync can install its cut without the cut-feed notice being handled yet.
        let timed_round = self.timeout_round_context();
        if !self.activate_if_eligible()? {
            return Ok(FinalityProgress::Pending);
        }
        if self.timeout_round_context() != timed_round {
            return Ok(FinalityProgress::Pending);
        }
        if self.protected_recovery_pending {
            return self.drive_with_finality(permit_finality);
        }
        if self.handoff.is_some() {
            return self.drive_handoff(permit_finality);
        }
        self.retry_deferred();

        if self.timeout_round_context() != timed_round {
            return Ok(FinalityProgress::Pending);
        }
        if self.waiting_for_certified_proposal()? {
            return Ok(FinalityProgress::Pending);
        }
        if permit_finality && self.round().pending_finality_certificate()?.is_some() {
            return self.drive_with_finality(true);
        }
        self.round
            .as_mut()
            .expect("active finality round")
            .on_precommit_timeout()?;
        self.persist_view_recovery()?;
        self.drive_with_finality(permit_finality)
    }

    /// Gives the validator overlay as many messages as its bounded channel accepts, after the
    /// journal records that protect them are on disk.
    pub(crate) fn flush_outbound(&mut self, node: &NodeHost) -> Result<(), FinalityError> {
        let round = self
            .round
            .as_ref()
            .map(|round| crate::p2p::host::OwnVoteRound {
                context: round.context(),
                validator_set: round.validator_set_id(),
                view: round.view(),
                signer: self.seat.signer_index,
            });
        node.follow_own_vote_round(round, self.handoff.is_some())?;
        if self.pending_outbound.is_empty() {
            return Ok(());
        }
        let sync_started = tracing::enabled!(
            target: "tenrai_node::finality_timing",
            tracing::Level::DEBUG
        )
        .then(std::time::Instant::now);
        self.chain()?
            .store()
            .sync_logged()
            .map_err(ValidatorJournalError::from)?;
        let sync_millis = sync_started.map(|started| started.elapsed().as_millis());
        while let Some(message) = self.pending_outbound.front().cloned() {
            match node.publish_consensus(message) {
                Ok(()) => {
                    let published = self
                        .pending_outbound
                        .pop_front()
                        .expect("the queued consensus message was present");
                    if let ConsensusMessage::Proposal(envelope) = &published {
                        let body = envelope.proposal().body();
                        tracing::debug!(
                            target: "tenrai_node::finality_timing",
                            height = body.height(),
                            view = body.view(),
                            candidate = %body.candidate_id(),
                            ?sync_millis,
                            "finality proposal published to overlay"
                        );
                    }
                    node.pin_durable_own_message(published)?;
                }
                Err(ConsensusChannelError::Full | ConsensusChannelError::Unavailable) => break,
                Err(ConsensusChannelError::Invalid) => {
                    return Err(FinalityError::OutboundMalformed);
                }
            }
        }
        Ok(())
    }

    fn admit_handoff(&mut self, message: ConsensusMessage) -> Result<(), FinalityError> {
        match message {
            ConsensusMessage::HandoffVote(vote) => self.admit_handoff_vote(vote),
            ConsensusMessage::HandoffCertificate(proof) => self.admit_handoff_certificate(proof),
            message => self.defer_message(message),
        }
    }

    fn admit_handoff_vote(&mut self, vote: Vote) -> Result<(), FinalityError> {
        let incoming = self.round().committee().clone();
        let Some(handoff) = self.handoff.as_mut() else {
            return Err(FinalityError::UnexpectedHandoff);
        };
        handoff.admit_vote(vote, &incoming)?;
        Ok(())
    }

    fn admit_handoff_certificate(
        &mut self,
        proof: IncomingHandoffProof,
    ) -> Result<(), FinalityError> {
        let incoming = self.round().committee().clone();
        let Some(handoff) = self.handoff.as_mut() else {
            return Err(FinalityError::UnexpectedHandoff);
        };
        handoff.admit_certificate(proof, &incoming)?;
        Ok(())
    }

    fn drive_handoff(&mut self, permit_finality: bool) -> Result<FinalityProgress, FinalityError> {
        if let Some(proof) = self
            .handoff
            .as_ref()
            .and_then(HandoffState::certificate)
            .cloned()
        {
            self.persist_handoff_certificate(proof.clone())?;
            self.authorized_handoff = Some(proof);
            self.handoff = None;
            self.retry_deferred();
            return self.drive_with_finality(permit_finality);
        }

        self.try_handoff_vote()?;
        if self
            .handoff
            .as_ref()
            .and_then(HandoffState::certificate)
            .is_some()
        {
            return self.drive_handoff(permit_finality);
        }
        Ok(FinalityProgress::Pending)
    }

    fn try_handoff_vote(&mut self) -> Result<(), FinalityError> {
        let should_vote = self
            .handoff
            .as_ref()
            .is_some_and(|handoff| !handoff.has_vote(self.seat.signer_index));
        if !should_vote {
            return Ok(());
        }

        let body = self
            .handoff
            .as_ref()
            .expect("handoff vote requires an active handoff state")
            .vote_body()?;
        let chain = self.chain()?;
        chain
            .store()
            .reserve_handoff_vote(self.handoff_signer_id(), body)?;
        let mut randomness = [0_u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES];
        OsRng
            .try_fill_bytes(&mut randomness)
            .map_err(|_| FinalityError::Randomness)?;
        let vote = Vote::sign(body, self.seat.signer_index, &self.seat.seed, randomness)?;
        let message = ConsensusMessage::HandoffVote(vote);
        let outbound = ValidatorOutboundMessage::new(
            ValidatorOutboundClass::HandoffVote,
            body.chain_id(),
            body.height(),
            body.view(),
            validator_handoff_vote_outbound_id(self.seat.signer_index, body),
            message
                .encode()
                .map_err(|_| FinalityError::OutboundMalformed)?,
        )?;
        let entry = chain.store().record_local_handoff_vote(
            self.handoff_signer_id(),
            self.seat.signer_index,
            body,
            outbound,
        )?;
        let stored = ConsensusMessage::from_bytes(entry.message().payload(), self.wire)
            .map_err(|_| FinalityError::OutboundMalformed)?;
        let ConsensusMessage::HandoffVote(vote) = stored.clone() else {
            return Err(FinalityError::OutboundMalformed);
        };
        self.enqueue_outbound(stored)?;
        self.admit_handoff_vote(vote)
    }

    fn persist_handoff_certificate(
        &mut self,
        proof: IncomingHandoffProof,
    ) -> Result<(), FinalityError> {
        let descriptor = proof.descriptor();
        let message = ConsensusMessage::HandoffCertificate(proof.clone());
        let outbound = ValidatorOutboundMessage::new(
            ValidatorOutboundClass::HandoffCertificate,
            descriptor.chain_id(),
            descriptor.first_incoming_height()?,
            0,
            validator_handoff_certificate_outbound_id(descriptor),
            message
                .encode()
                .map_err(|_| FinalityError::OutboundMalformed)?,
        )?;
        let chain = self.chain()?;
        let entry = chain
            .store()
            .record_handoff_certificate(descriptor, outbound)?;
        let stored = ConsensusMessage::from_bytes(entry.message().payload(), self.wire)
            .map_err(|_| FinalityError::OutboundMalformed)?;
        let ConsensusMessage::HandoffCertificate(first) = &stored else {
            return Err(FinalityError::OutboundMalformed);
        };
        if first.descriptor() != descriptor {
            return Err(FinalityError::OutboundMalformed);
        }
        first
            .verify(self.round().committee())
            .map_err(HandoffLaneError::from)?;
        self.enqueue_outbound(stored)
    }

    pub(super) fn restore_handoff_outbound(
        &mut self,
        stored: &ValidatorOutboundMessage,
        message: &ConsensusMessage,
    ) -> Result<(), FinalityError> {
        match (stored.class(), message) {
            (ValidatorOutboundClass::Proposal, ConsensusMessage::Proposal(_))
            | (ValidatorOutboundClass::Vote, ConsensusMessage::Vote(_))
            | (ValidatorOutboundClass::Certificate, ConsensusMessage::Certificate(_)) => Ok(()),
            (ValidatorOutboundClass::HandoffVote, ConsensusMessage::HandoffVote(vote)) => {
                let body = vote.body();
                if body.phase() != VotePhase::Handoff
                    || stored.target_height() != body.height()
                    || stored.target_view() != body.view()
                    || stored.dedup_id()
                        != validator_handoff_vote_outbound_id(vote.signer_index(), body)
                {
                    return Err(FinalityError::OutboundMalformed);
                }
                self.admit_handoff_vote(vote.clone())
            }
            (
                ValidatorOutboundClass::HandoffCertificate,
                ConsensusMessage::HandoffCertificate(proof),
            ) => {
                let descriptor = proof.descriptor();
                if stored.target_height() != descriptor.first_incoming_height()?
                    || stored.target_view() != 0
                    || stored.dedup_id() != validator_handoff_certificate_outbound_id(descriptor)
                {
                    return Err(FinalityError::OutboundMalformed);
                }
                self.admit_handoff_certificate(proof.clone())
            }
            _ => Err(FinalityError::OutboundMalformed),
        }
    }
}
