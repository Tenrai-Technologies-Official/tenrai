use super::*;

#[cfg(test)]
#[path = "receipt_validation_tests.rs"]
mod receipt_validation_tests;

impl AvailabilityActor {
    pub(super) fn validate_current_proposal_identity(
        &self,
        finality: &FinalityActor,
        proposal: &AvailabilityProposal,
    ) -> Result<(), FinalityError> {
        let context = self.context.ok_or(FinalityError::AvailabilityContext)?;
        if proposal.outcome().context() != context {
            return Err(FinalityError::AvailabilityContext);
        }
        finality.validate_current_availability_proposal(proposal)?;
        Ok(())
    }

    pub(super) fn retry_deferred_proposal(
        &mut self,
        finality: &mut FinalityActor,
    ) -> Result<Vec<AvailabilityMessage>, FinalityError> {
        let Some(proposal) = self.deferred_proposal.clone() else {
            return Ok(Vec::new());
        };
        let local = proposal.proposer_index() == finality.seat.signer_index;
        if local && !self.has_outbound_capacity(3) {
            return Ok(Vec::new());
        }
        let outbound = self.admit_proposal(finality, proposal.clone(), true)?;
        if local
            && self
                .proposal
                .as_ref()
                .is_some_and(|accepted| same_proposal_slot(accepted, &proposal))
        {
            self.enqueue_outbound(AvailabilityMessage::Proposal(proposal))?;
        }
        Ok(outbound)
    }

    pub(in crate::chain::finality) fn vote_for_current_proposal(
        &mut self,
        finality: &mut FinalityActor,
    ) -> Result<Vec<AvailabilityMessage>, FinalityError> {
        let proposal = self
            .proposal
            .as_ref()
            .ok_or(FinalityError::AvailabilityContext)?;
        if proposal.view() != finality.round().view()
            || self.votes.contains_key(&finality.seat.signer_index)
            || !self.has_outbound_capacity(2)
        {
            return Ok(Vec::new());
        }

        let started = std::time::Instant::now();
        let outcome = proposal.outcome().clone();
        if !self.keep_voted_work(finality, &outcome)? {
            // Keep signed custody promises within the durable work budget.
            // An existing receipt or an empty result can still close the height.
            return Ok(Vec::new());
        }
        let Some(vote) = self.sign_precommit(finality, &outcome)? else {
            return Ok(Vec::new());
        };
        tracing::debug!(
            view = vote.body().view(),
            millis = started.elapsed().as_millis(),
            "availability vote signed"
        );
        let outbound = vec![AvailabilityMessage::Vote(vote.clone())];
        self.record_vote(finality, vote, true)?;
        Ok(outbound)
    }

    /// A certificate tells the committee that a quorum holds this work, so the work must outlive a
    /// restart of that quorum. It goes to disk with the vote's journal record, before the vote leaves.
    fn keep_voted_work(
        &mut self,
        finality: &FinalityActor,
        outcome: &AvailabilityOutcome,
    ) -> Result<bool, FinalityError> {
        let missing = outcome
            .descriptors()
            .iter()
            .map(|descriptor| descriptor.block_id())
            .filter(|block_id| !self.kept_work.contains(block_id))
            .collect::<Vec<_>>();
        if missing.is_empty() {
            return Ok(true);
        }
        let works = finality.with_engine_read(|engine| engine.voted_work(&missing))?;
        let stored = finality.chain()?.store().record_voted_work(
            outcome.context().target_height(),
            works.iter().map(|(header, body)| (header, body)),
        );
        match stored {
            Ok(()) => {}
            Err(
                tenrai_traidag_storage::VotedWorkError::Capacity
                | tenrai_traidag_storage::VotedWorkError::ClosedHeight,
            ) => return Ok(false),
            Err(error) => return Err(CutEngineError::from(error).into()),
        }
        let room = MAX_KEPT_WORK_HINTS.saturating_sub(self.kept_work.len());
        self.kept_work.extend(missing.into_iter().take(room));
        Ok(true)
    }

    fn sign_precommit(
        &self,
        finality: &FinalityActor,
        outcome: &AvailabilityOutcome,
    ) -> Result<Option<AvailabilityVote>, FinalityError> {
        let body = vote_body(outcome, finality.round().view());
        let chain = finality.chain()?;
        let rules = chain.rules().id_at(outcome.context().target_height());
        match chain.store().reserve_availability_vote(
            rules,
            finality.seat.signer_index,
            outcome,
            body,
        ) {
            Ok(()) => {}
            Err(AvailabilitySignerSafetyStoreError::Equivocation) => {
                tracing::warn!(view = body.view(), "availability vote is already reserved");
                return Ok(None);
            }
            Err(error) => return Err(error.into()),
        }
        let mut randomness = [0_u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES];
        OsRng
            .try_fill_bytes(&mut randomness)
            .map_err(|_| FinalityError::Randomness)?;
        Ok(Some(AvailabilityVote::sign(
            body,
            finality.seat.signer_index,
            &finality.seat.seed,
            randomness,
        )?))
    }

    pub(super) fn admit_vote(
        &mut self,
        finality: &mut FinalityActor,
        vote: AvailabilityVote,
        allow_certificate: bool,
    ) -> Result<Vec<AvailabilityMessage>, FinalityError> {
        if self.proposal_conflicted {
            return Err(FinalityError::AvailabilityContext);
        }
        self.validate_current_vote(finality, &vote)?;
        let Some(proposal) = self.proposal.as_ref() else {
            self.defer_vote(vote)?;
            return Ok(Vec::new());
        };
        if vote.body().outcome_id() != proposal.outcome().id() {
            return Err(FinalityError::AvailabilityContext);
        }
        self.record_vote(finality, vote, allow_certificate)?;
        Ok(Vec::new())
    }

    fn validate_current_vote(
        &self,
        finality: &FinalityActor,
        vote: &AvailabilityVote,
    ) -> Result<(), FinalityError> {
        let context = self.context.ok_or(FinalityError::AvailabilityContext)?;
        let body = vote.body();
        if body.chain_id() != context.chain_id()
            || body.protocol_version() != context.protocol_version()
            || body.params_hash() != context.params_hash()
            || body.validator_set_id() != context.validator_set_id()
            || body.predecessor_height() != context.predecessor_height()
            || body.predecessor_cut_id() != context.predecessor_cut_id()
            || body.predecessor_state_root() != context.predecessor_state_root()
            || body.target_height() != context.target_height()
            || body.phase() != AvailabilityVotePhase::Precommit
            || body.view() != finality.round().view()
        {
            return Err(FinalityError::AvailabilityContext);
        }
        vote.verify(
            self.committee
                .as_ref()
                .ok_or(FinalityError::AvailabilityContext)?,
        )?;
        Ok(())
    }

    fn defer_vote(&mut self, vote: AvailabilityVote) -> Result<(), FinalityError> {
        match self.deferred_votes.get(&vote.signer_index()) {
            Some(existing) if existing.body() == vote.body() => Ok(()),
            Some(_) => Err(FinalityError::AvailabilityVoteConflict),
            None if self.deferred_votes.len() >= MAX_DEFERRED_VOTES => {
                Err(FinalityError::OutboundQueueFull)
            }
            None => {
                self.deferred_votes.insert(vote.signer_index(), vote);
                Ok(())
            }
        }
    }

    pub(super) fn admit_deferred_votes(
        &mut self,
        finality: &mut FinalityActor,
        allow_certificate: bool,
    ) -> Result<(), FinalityError> {
        let outcome_id = self
            .proposal
            .as_ref()
            .ok_or(FinalityError::AvailabilityContext)?
            .outcome()
            .id();
        let deferred = std::mem::take(&mut self.deferred_votes);
        for vote in deferred.into_values() {
            if vote.body().outcome_id() == outcome_id {
                self.record_vote(finality, vote, allow_certificate)?;
            }
        }
        Ok(())
    }

    fn record_vote(
        &mut self,
        finality: &mut FinalityActor,
        vote: AvailabilityVote,
        allow_certificate: bool,
    ) -> Result<(), FinalityError> {
        let proposal = self
            .proposal
            .as_ref()
            .ok_or(FinalityError::AvailabilityContext)?;
        if vote.body().outcome_id() != proposal.outcome().id()
            || vote.body().view() != proposal.view()
        {
            return Err(FinalityError::AvailabilityContext);
        }
        match self.votes.get(&vote.signer_index()) {
            Some(existing) if existing.body() == vote.body() => return Ok(()),
            Some(_) => return Err(FinalityError::AvailabilityVoteConflict),
            None => {
                self.votes.insert(vote.signer_index(), vote);
            }
        }
        if allow_certificate {
            self.certify_pending(finality)?;
        }
        Ok(())
    }

    pub(super) fn certify_pending(
        &mut self,
        finality: &mut FinalityActor,
    ) -> Result<(), FinalityError> {
        if self.proposal_conflicted || self.certified || finality.availability_receipt.is_some() {
            return Ok(());
        }
        let proposal = match self.proposal.clone() {
            Some(proposal) if proposal.view() == finality.round().view() => proposal,
            _ => return Ok(()),
        };
        if !self.has_outbound_capacity(1) {
            return Ok(());
        }
        let committee = self
            .committee
            .as_ref()
            .ok_or(FinalityError::AvailabilityContext)?;
        let weight = self.votes.keys().try_fold(0_u128, |total, signer_index| {
            let validator = committee
                .validator(*signer_index)
                .ok_or(FinalityError::AvailabilityContext)?;
            total
                .checked_add(validator.weight)
                .ok_or(FinalityError::AvailabilityContext)
        })?;
        if weight < committee.quorum_weight() {
            return Ok(());
        }

        let certificate =
            AvailabilityCertificate::from_votes(self.votes.values().cloned().collect())?;
        let height = proposal.outcome().context().target_height();
        let receipt = AvailabilityReceipt::new(
            proposal,
            certificate,
            finality
                .chain()?
                .rules()
                .at(height)
                .availability_batch_limits(),
            u32::try_from(committee.active().len())
                .expect("validated committees fit their configured member count"),
        )?;
        receipt.verify(committee)?;
        match finality.supply_availability_receipt(receipt.clone()) {
            Ok(true) => {
                self.certified = true;
                tracing::debug!(votes = self.votes.len(), "availability certified");
                return self.deliver_receipt(finality);
            }
            Ok(false) => {}
            Err(error) if error.is_missing_work() => {
                self.defer_missing_proposal(receipt.proposal().clone());
            }
            Err(error) => return Err(error),
        }
        Ok(())
    }

    fn defer_missing_proposal(&mut self, proposal: AvailabilityProposal) {
        self.proposal = None;
        self.deferred_proposal = Some(proposal);
    }

    pub(super) fn admit_receipt(
        &mut self,
        finality: &mut FinalityActor,
        receipt: AvailabilityReceipt,
    ) -> Result<(), FinalityError> {
        let context = self.context.ok_or(FinalityError::AvailabilityContext)?;
        if receipt.outcome().context() != context {
            return Err(FinalityError::AvailabilityContext);
        }
        // Even a receipt waiting for its blocks must authenticate its exact leader and
        // quorum before the relay may remember its signature-independent identity.
        finality.validate_certified_availability_receipt(&receipt)?;
        if let Err(error) = finality
            .with_engine_read(|engine| engine.validate_availability_outcome(receipt.outcome()))
        {
            if error.is_missing_work() {
                self.deferred_receipt = Some(receipt);
                return Ok(());
            }
            return Err(error);
        }
        if finality.supply_availability_receipt(receipt)? {
            self.certified = true;
            tracing::debug!("availability receipt accepted");
        }
        Ok(())
    }

    /// Send the receipt to the current and next proposers this node helps.
    /// Other members receive it with the proposal.
    pub(super) fn deliver_receipt(
        &mut self,
        finality: &FinalityActor,
    ) -> Result<(), FinalityError> {
        let Some(receipt) = finality.availability_receipt.as_ref() else {
            return Ok(());
        };
        let members = receipt_recipients(finality.round(), finality.seat.signer_index)?
            .into_iter()
            .filter(|member| !self.receipt_sent.contains(member))
            .collect::<Vec<_>>();
        if members.is_empty() {
            return Ok(());
        }
        self.enqueue_receipt(receipt.clone(), members)
    }

    /// A proposer that proposes availability although this node holds a receipt lacks one, as
    /// after a restart or lost votes; it gets this node's receipt once per view.
    pub(super) fn answer_proposer(
        &mut self,
        finality: &FinalityActor,
        proposal: &AvailabilityProposal,
    ) -> Result<(), FinalityError> {
        let proposer = proposal.proposer_index();
        if proposer == finality.seat.signer_index
            || self.context != Some(proposal.outcome().context())
            || self.receipt_asked.contains(&(proposer, proposal.view()))
        {
            return Ok(());
        }
        finality.validate_retained_availability_proposal(proposal)?;
        let Some(receipt) = finality.availability_receipt.clone() else {
            return Ok(());
        };
        self.receipt_asked.insert((proposer, proposal.view()));
        self.enqueue_receipt(receipt, vec![proposer])
    }

    fn enqueue_receipt(
        &mut self,
        receipt: AvailabilityReceipt,
        members: Vec<u32>,
    ) -> Result<(), FinalityError> {
        if !self.has_outbound_capacity(1) {
            return Err(FinalityError::OutboundQueueFull);
        }
        self.receipt_sent.extend(members.iter().copied());
        self.pending_outbound
            .push_back(AvailabilityOutbound::members(
                AvailabilityMessage::Receipt(Box::new(receipt)),
                members,
            ));
        Ok(())
    }

    pub(super) fn has_outbound_capacity(&self, additional: usize) -> bool {
        self.pending_outbound
            .len()
            .checked_add(additional)
            .is_some_and(|total| total <= MAX_PENDING_OUTBOUND)
    }

    /// A local proposal whose view ended without a receipt waited in vain for the members of
    /// its quorum that did not vote.
    fn note_failed_own_proposal(&mut self) {
        if let Some(relied_on) = self.own_proposal.take()
            && !self.certified
        {
            let silent = relied_on
                .into_iter()
                .filter(|member| !self.votes.contains_key(member))
                .collect::<Vec<_>>();
            self.silent.failed(silent, std::time::Instant::now());
        }
    }

    pub(super) fn clear_head_state(&mut self) {
        self.own_proposal = None;
        self.kept_work.clear();
        self.proposal = None;
        self.deferred_proposal = None;
        self.deferred_receipt = None;
        self.proposal_conflicted = false;
        self.votes.clear();
        self.deferred_votes.clear();
        self.certified = false;
        self.pending_outbound.clear();
        self.outbound_ids.clear();
        self.receipt_sent.clear();
        self.receipt_asked.clear();
    }

    pub(in crate::chain::finality) fn clear_uncertified_view(&mut self) {
        self.note_failed_own_proposal();
        self.proposal = None;
        self.deferred_proposal = None;
        self.proposal_conflicted = false;
        self.votes.clear();
        self.deferred_votes.clear();
        self.certified = false;
        self.pending_outbound
            .retain(|outbound| matches!(outbound.message, AvailabilityMessage::Receipt(_)));
        self.outbound_ids.clear();
    }

    pub(super) fn clear(&mut self) {
        self.head = None;
        self.context = None;
        self.committee = None;
        self.view = None;
        self.clear_head_state();
    }

    pub(super) fn abstain_from_conflicted_proposal(&mut self) {
        self.clear_uncertified_view();
        self.proposal_conflicted = true;
    }

    /// Flushes local availability traffic to the overlay, after the journal records that
    /// protect it are on disk.
    pub(in crate::chain::finality) fn flush_outbound(
        &mut self,
        finality: &FinalityActor,
        node: &NodeHost,
    ) -> Result<(), FinalityError> {
        if self.pending_outbound.is_empty() {
            return Ok(());
        }
        if self.head.is_some()
            && let Err(error) = self.reconcile(finality)
        {
            if matches!(error, FinalityError::Engine(CutEngineError::HeadMoved)) {
                return Ok(());
            }
            return Err(error);
        }
        finality
            .chain()?
            .store()
            .sync_logged()
            .map_err(tenrai_traidag_storage::ValidatorJournalError::from)?;
        while let Some(outbound) = self.pending_outbound.front().cloned() {
            match node.publish_availability(outbound) {
                Ok(()) => {
                    let sent = self
                        .pending_outbound
                        .pop_front()
                        .expect("the queued availability message was present");
                    self.outbound_ids.remove(&sent.message.id());
                }
                Err(AvailabilityChannelError::Full | AvailabilityChannelError::Unavailable) => {
                    break;
                }
                Err(AvailabilityChannelError::Invalid) => {
                    return Err(FinalityError::AvailabilityContext);
                }
            }
        }
        Ok(())
    }

    pub(in crate::chain::finality) fn enqueue_all(
        &mut self,
        messages: impl IntoIterator<Item = AvailabilityMessage>,
    ) -> Result<(), FinalityError> {
        for message in messages {
            self.enqueue_outbound(message)?;
        }
        Ok(())
    }

    pub(super) fn enqueue_outbound(
        &mut self,
        message: AvailabilityMessage,
    ) -> Result<(), FinalityError> {
        let id = message.id();
        if self.outbound_ids.contains(&id) {
            return Ok(());
        }
        if !self.has_outbound_capacity(1) {
            return Err(FinalityError::OutboundQueueFull);
        }
        self.outbound_ids.insert(id);
        self.pending_outbound
            .push_back(AvailabilityOutbound::committee(message));
        Ok(())
    }
}

/// The proposers of the current and the next view that build from a receipt and have this
/// node among their helpers.
pub(in crate::chain::finality) fn receipt_recipients(
    round: &RoundState,
    local: u32,
) -> Result<Vec<u32>, FinalityError> {
    let committee = round.committee().active();
    let size = u64::try_from(committee.len()).map_err(|_| FinalityError::AvailabilityContext)?;
    let mut members = Vec::with_capacity(2);
    for view in [round.view(), round.view().saturating_add(1)] {
        let proposer = round.expected_proposer(view)?;
        let index = committee
            .iter()
            .position(|validator| validator.validator_id == proposer)
            .and_then(|index| u32::try_from(index).ok())
            .ok_or(FinalityError::AvailabilityContext)?;
        let behind = (u64::from(local) + size - u64::from(index)) % size;
        if (1..=u64::from(RECEIPT_HELPERS)).contains(&behind) && !members.contains(&index) {
            members.push(index);
        }
    }
    Ok(members)
}

pub(super) fn same_proposal_slot(
    left: &AvailabilityProposal,
    right: &AvailabilityProposal,
) -> bool {
    left.view() == right.view()
        && left.proposer_index() == right.proposer_index()
        && left.outcome().id() == right.outcome().id()
}

pub(in crate::chain::finality) fn vote_body(
    outcome: &AvailabilityOutcome,
    view: u64,
) -> AvailabilityVoteBody {
    let context = outcome.context();
    AvailabilityVoteBody::new(
        context.chain_id(),
        context.protocol_version(),
        context.params_hash(),
        context.validator_set_id(),
        context.predecessor_height(),
        context.predecessor_cut_id(),
        context.predecessor_state_root(),
        context.target_height(),
        view,
        AvailabilityVotePhase::Precommit,
        outcome.id(),
    )
}
