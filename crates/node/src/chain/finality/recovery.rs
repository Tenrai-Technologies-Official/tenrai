use super::{FinalityActor, FinalityError, MAX_PENDING_OUTBOUND};
use crate::{chain::bootstrap::ChainStore, p2p::consensus::ConsensusMessage};
use rand_core::{OsRng, RngCore};
use tenrai_auth::ML_DSA65_SIGNING_RANDOMNESS_BYTES;
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    Certificate, ProposalEnvelopeLimits, RoundContext, Vote, VoteBody, VotePhase,
};
use tenrai_traidag_storage::{
    PreparedProposalSlot, ProposalIntentSlot, ValidatorOutboundClass, ValidatorOutboundMessage,
    VoteIntentSlot, validator_certificate_outbound_id, validator_proposal_outbound_id,
    validator_vote_outbound_id,
};

impl FinalityActor {
    fn message_is_retained(&self, message: &ConsensusMessage) -> bool {
        match message {
            ConsensusMessage::Proposal(envelope) => {
                self.round().retains_view(envelope.proposal().body().view())
            }
            ConsensusMessage::Vote(vote) => self.round().retains_view(vote.body().view()),
            // A certificate may complete a cut after the local view window moved on.
            ConsensusMessage::Certificate(_) => true,
            ConsensusMessage::HandoffVote(_) | ConsensusMessage::HandoffCertificate(_) => true,
        }
    }

    /// Restores local signing state before replaying durable traffic.
    pub(crate) fn restore_outbox(&mut self) -> Result<(), FinalityError> {
        self.protected_recovery_pending = true;
        let Some((context, validator_set_id)) = self
            .round
            .as_ref()
            .map(|round| (round.context(), round.validator_set_id()))
        else {
            self.protected_recovery_pending = false;
            return Ok(());
        };
        let chain = self.chain()?;
        let limits = ProposalEnvelopeLimits::for_rules(chain.rules())?;
        if let Some(state) = chain
            .store()
            .round_recovery(self.seat.signer_index, context)?
        {
            self.round
                .as_mut()
                .expect("active finality round")
                .restore_recovery_state(&state)?;
        }
        if !self.restore_protected_values(&chain, context, limits)? {
            return Ok(());
        }
        let (minimum_view, maximum_view) = {
            let round = self.round();
            (round.retained_view_floor(), round.retained_view_ceiling())
        };
        let entries = chain
            .store()
            .validator_outbound_for_height_all(context.height())?;
        if entries.len() > MAX_PENDING_OUTBOUND {
            return Err(FinalityError::RecoveryOutboxOverflow);
        }

        let intents = self.restore_local_vote_intents(
            &chain,
            context,
            validator_set_id,
            minimum_view,
            maximum_view,
        )?;
        self.round
            .as_mut()
            .expect("active finality round")
            .resume_from_durable_intents()?;
        // A lone local precommit resumes the same view.
        // Persist it after reconstructing and checking the prepared data and proofs.
        let (minimum_view, maximum_view) = {
            let round = self.round();
            (round.retained_view_floor(), round.retained_view_ceiling())
        };
        let Some(locally_signed_proposals) = self.restore_prepared_proposals(
            &chain,
            context,
            validator_set_id,
            minimum_view,
            maximum_view,
            limits,
        )?
        else {
            return Ok(());
        };
        let mut signed_votes = Vec::new();
        let mut outbound = Vec::with_capacity(entries.len());
        for entry in entries {
            let message = ConsensusMessage::from_bytes(entry.message().payload(), self.wire)
                .map_err(|_| FinalityError::OutboundMalformed)?;
            if !self.message_is_retained(&message) {
                continue;
            }
            if let Some(body) = self.restore_outbound(&chain, entry.message(), &message, limits)? {
                signed_votes.push(body);
            }
            // A kept certificate completes the height here; it is not sent again.
            if !matches!(message, ConsensusMessage::Certificate(_)) {
                outbound.push(message);
            }
        }
        for message in outbound {
            self.enqueue_outbound(message)?;
        }
        for message in locally_signed_proposals {
            self.enqueue_outbound(message)?;
        }
        for body in intents {
            if !signed_votes.contains(&body) {
                self.replay_local_vote(body)?;
            }
        }
        if self.round.as_ref().map(|round| round.context()) == Some(context) {
            self.persist_view_recovery()?;
            self.protected_recovery_pending = false;
        }
        Ok(())
    }

    /// Restores at most the two saved locked/valid proofs, including views outside the
    /// rolling journal window. Database bytes never authorize a value without fresh crypto
    /// verification and execution on this node's actual certified predecessor.
    fn restore_protected_values(
        &mut self,
        chain: &ChainStore,
        context: RoundContext,
        limits: ProposalEnvelopeLimits,
    ) -> Result<bool, FinalityError> {
        let parent = self.observed_head.cut_id();
        if self.protected_values_context != Some((context, parent)) {
            self.durable_round_recovery = None;
            let proofs = chain.store().protected_round_values(
                self.seat.signer_index,
                context,
                parent,
                self.round().committee(),
                limits,
            )?;
            self.protected_values = proofs;
            self.protected_values_context = Some((context, parent));
        }
        let proofs = self.protected_values.clone();
        let wanted: std::collections::BTreeSet<_> = self
            .round()
            .locked_value()
            .map(|value| (value.view(), value.value_digest()))
            .into_iter()
            .chain(
                self.round()
                    .valid_value()
                    .map(|value| (value.view(), value.value_digest())),
            )
            .collect();
        let present: std::collections::BTreeSet<_> = proofs
            .iter()
            .map(|proof| {
                let body = proof.envelope().proposal().body();
                (body.view(), body.candidate_id())
            })
            .collect();
        if wanted != present {
            return Err(FinalityError::MissingProtectedRoundValue);
        }
        for proof in proofs {
            let envelope = proof.envelope().clone();
            self.validate_certified_availability_receipt(envelope.availability_receipt())?;
            let Some(prepared) = self.run_proposed_cut(&envelope)? else {
                // Missing data is retried from the same authenticated protected proof.
                return Ok(false);
            };
            if self.round.as_ref().map(|round| round.context()) != Some(context)
                || self.observed_head.cut_id() != parent
            {
                return Ok(false);
            }
            if prepared.candidate().id() != envelope.candidate().id() {
                return Err(FinalityError::MissingPreparedProposal);
            }
            self.round
                .as_mut()
                .expect("active finality round")
                .restore_protected_value(
                    envelope.proposal().clone(),
                    envelope.polc(),
                    proof.prevote().clone(),
                )?;
            self.prepared
                .entry(envelope.candidate().id())
                .or_insert(prepared);
        }
        Ok(true)
    }

    fn restore_local_vote_intents(
        &mut self,
        chain: &ChainStore,
        context: RoundContext,
        validator_set_id: Hash384,
        minimum_view: u64,
        maximum_view: u64,
    ) -> Result<Vec<VoteBody>, FinalityError> {
        let mut intents = Vec::new();
        for view in minimum_view..=maximum_view {
            for phase in [VotePhase::Prevote, VotePhase::Precommit] {
                let slot = VoteIntentSlot::new(
                    context.protocol_version(),
                    validator_set_id,
                    context.height(),
                    view,
                    phase,
                );
                let Some(body) = chain.store().vote_intent(self.seat.signer_index, slot)? else {
                    continue;
                };
                self.round
                    .as_mut()
                    .expect("active finality round")
                    .restore_local_vote_intent(body)?;
                intents.push(body);
            }
        }
        Ok(intents)
    }

    /// The proposals this validator signed, to send again; `None` when the sync installed the
    /// height meanwhile, and the rebase that found it restored the next height in its place.
    fn restore_prepared_proposals(
        &mut self,
        chain: &ChainStore,
        context: RoundContext,
        validator_set_id: Hash384,
        minimum_view: u64,
        maximum_view: u64,
        limits: ProposalEnvelopeLimits,
    ) -> Result<Option<Vec<ConsensusMessage>>, FinalityError> {
        let mut locally_signed = Vec::new();
        for view in minimum_view..=maximum_view {
            let slot = PreparedProposalSlot::new(
                context.protocol_version(),
                validator_set_id,
                context.height(),
                view,
            );
            let Some(envelope) = chain.store().prepared_proposal(slot, limits)? else {
                continue;
            };
            let local = envelope.proposal().proposer_index() == self.seat.signer_index;
            if local {
                let body = envelope.proposal().body();
                let slot = ProposalIntentSlot::new(
                    body.protocol_version(),
                    body.validator_set_id(),
                    body.height(),
                    body.view(),
                );
                if chain
                    .store()
                    .proposal_intent(self.seat.signer_index, slot)?
                    != Some(body)
                {
                    return Err(FinalityError::OutboundMalformed);
                }
            }
            self.admit_proposal(envelope.clone())?;
            if self.round.as_ref().map(|round| round.context()) != Some(context) {
                return Ok(None);
            }
            if local {
                locally_signed.push(ConsensusMessage::Proposal(Box::new(envelope)));
            }
        }
        Ok(Some(locally_signed))
    }

    fn restore_outbound(
        &mut self,
        chain: &ChainStore,
        stored: &ValidatorOutboundMessage,
        message: &ConsensusMessage,
        limits: ProposalEnvelopeLimits,
    ) -> Result<Option<VoteBody>, FinalityError> {
        match (stored.class(), message) {
            (ValidatorOutboundClass::Proposal, ConsensusMessage::Proposal(envelope)) => {
                let proposal = envelope.proposal();
                let body = proposal.body();
                if proposal.proposer_index() != self.seat.signer_index
                    || stored.chain_id() != body.chain_id()
                    || stored.target_height() != body.height()
                    || stored.target_view() != body.view()
                    || stored.dedup_id()
                        != validator_proposal_outbound_id(proposal.proposer_index(), body)
                {
                    return Err(FinalityError::OutboundMalformed);
                }
                let slot = PreparedProposalSlot::from_body(body);
                if chain.store().prepared_proposal(slot, limits)?.as_ref() != Some(envelope) {
                    return Err(FinalityError::OutboundMalformed);
                }
                Ok(None)
            }
            (ValidatorOutboundClass::Vote, ConsensusMessage::Vote(vote)) => {
                let body = vote.body();
                if vote.signer_index() != self.seat.signer_index
                    || stored.chain_id() != body.chain_id()
                    || stored.target_height() != body.height()
                    || stored.target_view() != body.view()
                    || stored.dedup_id() != validator_vote_outbound_id(vote.signer_index(), body)
                {
                    return Err(FinalityError::OutboundMalformed);
                }
                let slot = VoteIntentSlot::new(
                    body.protocol_version(),
                    body.validator_set_id(),
                    body.height(),
                    body.view(),
                    body.phase(),
                );
                if chain.store().vote_intent(self.seat.signer_index, slot)? != Some(body) {
                    return Err(FinalityError::OutboundMalformed);
                }
                self.round
                    .as_mut()
                    .expect("active finality round")
                    .restore_local_vote(vote.clone())?;
                Ok(Some(body))
            }
            (ValidatorOutboundClass::Certificate, ConsensusMessage::Certificate(certificate)) => {
                self.restore_certificate_outbound(stored, certificate)?;
                Ok(None)
            }
            _ => {
                self.restore_handoff_outbound(stored, message)?;
                Ok(None)
            }
        }
    }

    fn restore_certificate_outbound(
        &mut self,
        stored: &ValidatorOutboundMessage,
        certificate: &Certificate,
    ) -> Result<(), FinalityError> {
        let body = certificate.body();
        if stored.chain_id() != body.chain_id()
            || stored.target_height() != body.height()
            || stored.target_view() != body.view()
            || stored.dedup_id() != validator_certificate_outbound_id(body)
        {
            return Err(FinalityError::OutboundMalformed);
        }
        self.admit_certificate(certificate.clone())
    }

    fn replay_local_vote(&mut self, body: VoteBody) -> Result<(), FinalityError> {
        let chain = self.chain()?;
        chain
            .store()
            .reserve_vote_body(self.seat.signer_index, body)?;
        let mut randomness = [0_u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES];
        OsRng
            .try_fill_bytes(&mut randomness)
            .map_err(|_| FinalityError::Randomness)?;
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
        let stored = ConsensusMessage::from_bytes(entry.message().payload(), self.wire)
            .map_err(|_| FinalityError::OutboundMalformed)?;
        let ConsensusMessage::Vote(vote) = stored.clone() else {
            return Err(FinalityError::OutboundMalformed);
        };
        if vote.signer_index() != self.seat.signer_index || vote.body() != body {
            return Err(FinalityError::OutboundMalformed);
        }
        self.round
            .as_mut()
            .expect("active finality round")
            .restore_local_vote(vote)?;
        self.enqueue_outbound(stored)
    }
}
