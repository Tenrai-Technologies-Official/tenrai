use super::*;

impl RoundState {
    pub fn new(
        context: RoundContext,
        committee: ActiveCommittee,
        priority: ProposerPriorityState,
        local_signer_index: u32,
        limits: RoundLimits,
    ) -> Result<Self, RoundError> {
        if committee.validator(local_signer_index).is_none() {
            return Err(RoundError::UnknownLocalSigner);
        }
        let state = Self {
            context,
            committee,
            schedule: ViewSchedule::new(priority),
            local_signer_index,
            limits,
            view: 0,
            proposals: BTreeMap::new(),
            prevotes: BTreeMap::new(),
            precommits: BTreeMap::new(),
            prevote_certificates: BTreeMap::new(),
            precommit_certificates: BTreeMap::new(),
            local_prevotes: BTreeMap::new(),
            local_precommits: BTreeMap::new(),
            proposal_timeouts: BTreeSet::new(),
            prevote_timeouts: BTreeSet::new(),
            locked: None,
            valid: None,
            finalized: None,
            finality_emitted: false,
        };
        state.expected_proposer(0)?;
        Ok(state)
    }

    pub const fn context(&self) -> RoundContext {
        self.context
    }

    /// Validator set bound to this round.
    pub const fn validator_set_id(&self) -> Hash384 {
        self.committee.validator_set_id()
    }

    /// Committee frozen for this exact successor height.
    pub const fn committee(&self) -> &ActiveCommittee {
        &self.committee
    }

    pub const fn view(&self) -> u64 {
        self.view
    }

    pub const fn local_signer_index(&self) -> u32 {
        self.local_signer_index
    }

    pub const fn limits(&self) -> RoundLimits {
        self.limits
    }

    /// Lowest view that remains eligible for local retention and replay.
    pub const fn retained_view_floor(&self) -> u64 {
        self.view
            .saturating_sub(self.limits.retained_views.saturating_sub(1))
    }

    /// Highest view that may be held for a later local retry.
    pub const fn retained_view_ceiling(&self) -> u64 {
        self.view
            .saturating_add(self.limits.retained_views.saturating_sub(1))
    }

    /// Whether a view is still in the bounded local recovery window.
    pub const fn retains_view(&self, view: u64) -> bool {
        view >= self.retained_view_floor() && view <= self.retained_view_ceiling()
    }

    /// Keeps the locked or valid proposal alongside the rolling view window.
    pub fn retains_artifact_view(&self, view: u64) -> bool {
        self.retains_view(view)
            || self.locked.is_some_and(|locked| locked.view == view)
            || self.valid.is_some_and(|valid| valid.view == view)
    }

    pub const fn locked_value(&self) -> Option<LockedValue> {
        self.locked
    }

    pub const fn valid_value(&self) -> Option<ValidValue> {
        self.valid
    }

    pub fn finalized(&self) -> Option<&Certificate> {
        self.finalized.as_ref()
    }

    /// Returns the certified non-nil value retained for this height.
    pub fn certified_precommit_value(&self) -> Option<Hash384> {
        self.precommit_certificates
            .values()
            .map(|certificate| certificate.body().value_digest())
            .find(|value| *value != nil_value())
    }

    /// Snapshots local-only state after the current view has advanced.
    pub fn recovery_state(&self) -> RoundRecoveryState {
        RoundRecoveryState::new(
            self.context,
            self.committee.validator_set_id(),
            self.view,
            self.schedule.current_priority.to_bytes(),
            self.schedule
                .completed_leaders
                .iter()
                .map(|(view, leader)| (*view, *leader))
                .collect(),
            self.locked,
            self.valid,
        )
    }

    /// Restores a durable local view checkpoint before replaying current votes.
    pub fn restore_recovery_state(&mut self, state: &RoundRecoveryState) -> Result<(), RoundError> {
        if state.context != self.context
            || state.validator_set_id != self.committee.validator_set_id()
            || state.view < self.view
            || state.locked.is_some_and(|locked| locked.view > state.view)
            || state.valid.is_some_and(|valid| valid.view > state.view)
            || state.locked.is_some_and(|locked| {
                state.valid.is_none_or(|valid| {
                    valid.view < locked.view
                        || (valid.view == locked.view && valid.value_digest != locked.value_digest)
                })
            })
            || !self.recovery_leaders_are_complete(state)
        {
            return Err(RoundError::InvalidRecoveryState);
        }
        let priority = ProposerPriorityState::from_bytes(state.priority(), &self.committee)?;
        self.view = state.view;
        self.schedule = ViewSchedule {
            current_view: state.view,
            current_priority: priority,
            completed_leaders: state.completed_leaders.iter().copied().collect(),
        };
        self.locked = state.locked;
        self.valid = state.valid;
        self.prune_retained_state();
        Ok(())
    }

    /// Advances the local cursor from durable intents after a restart.
    pub fn resume_from_durable_intents(&mut self) -> Result<(), RoundError> {
        let latest_precommit = self.local_precommits.keys().next_back().copied();
        let latest_prevote = self.local_prevotes.keys().next_back().copied();
        let Some(latest) = latest_precommit.into_iter().chain(latest_prevote).max() else {
            return Ok(());
        };
        // One durable precommit resumes its unfinished view.
        // Use a later cursor only when a durable checkpoint permits it.
        let target = latest;
        while self.view < target {
            self.schedule
                .advance(&self.committee)
                .map_err(|error| match error {
                    ProposerPriorityError::ViewOverflow => RoundError::ViewOverflow,
                    error => RoundError::Priority(error),
                })?;
            self.view = self.view.checked_add(1).ok_or(RoundError::ViewOverflow)?;
        }
        self.prune_retained_state();
        Ok(())
    }

    pub fn expected_proposer(&self, view: u64) -> Result<Hash384, RoundError> {
        self.ensure_retained_view(view)?;
        self.schedule
            .expected_proposer(&self.committee, view)
            .map_err(|error| match error {
                ProposerPriorityError::ViewOverflow => RoundError::ViewOverflow,
                error => RoundError::Priority(error),
            })
    }

    /// Whether this node owns the proposer slot for the current view.
    pub fn local_is_proposer(&self) -> Result<bool, RoundError> {
        let local = self
            .committee
            .validator(self.local_signer_index)
            .ok_or(RoundError::UnknownLocalSigner)?;
        Ok(self.expected_proposer(self.view)? == local.validator_id)
    }

    /// Checks a proposal without retaining it in the round.
    pub fn validate_proposal(
        &self,
        proposal: &Proposal,
        polc: Option<&Certificate>,
    ) -> Result<(), RoundError> {
        self.validate_proposal_context(proposal, polc)?;
        self.ensure_incoming_view(proposal.body().view())
    }

    /// Checks a future proposal before retaining it outside the active window.
    pub fn validate_future_proposal(
        &self,
        proposal: &Proposal,
        polc: Option<&Certificate>,
    ) -> Result<(), RoundError> {
        self.validate_proposal_context(proposal, polc)
    }

    /// Checks the context of a proposal retained only until its matching QC arrives.
    pub fn validate_stale_proposal_context(
        &self,
        proposal: &Proposal,
        polc: Option<&Certificate>,
    ) -> Result<(), RoundError> {
        self.ensure_open()?;
        self.ensure_proposal_context(proposal.body())?;
        proposal.verify_member_signature(&self.committee)?;
        proposal.verify_polc(&self.committee, polc)?;
        Ok(())
    }

    /// Checks a delayed proposal after a verified precommit certificate arrived.
    pub fn validate_certified_stale_proposal(
        &self,
        proposal: &Proposal,
        polc: Option<&Certificate>,
        certificate: &Certificate,
    ) -> Result<(), RoundError> {
        self.validate_stale_proposal_context(proposal, polc)?;
        self.validate_stale_certificate(certificate)?;
        let certificate_body = certificate.body();
        if certificate_body.phase() != VotePhase::Precommit
            || certificate_body.value_digest() != proposal.body().candidate_id()
        {
            return Err(RoundError::ConflictingQuorum);
        }

        // The QC authorizes the value once its leader slot leaves the window.
        if self.retains_view(proposal.body().view()) {
            proposal.verify(
                &self.committee,
                self.expected_proposer(proposal.body().view())?,
            )?;
        }
        Ok(())
    }

    fn validate_proposal_context(
        &self,
        proposal: &Proposal,
        polc: Option<&Certificate>,
    ) -> Result<(), RoundError> {
        self.ensure_open()?;
        let body = proposal.body();
        self.ensure_proposal_context(body)?;
        self.ensure_retained_view(body.view())?;
        proposal.verify(&self.committee, self.expected_proposer(body.view())?)?;
        proposal.verify_polc(&self.committee, polc)?;
        Ok(())
    }

    /// Checks a vote without retaining it in the round.
    pub fn validate_vote(&self, vote: &Vote) -> Result<(), RoundError> {
        self.validate_vote_context(vote)?;
        self.ensure_incoming_view(vote.body().view())
    }

    /// Checks a future vote before retaining it outside the active window.
    pub fn validate_future_vote(&self, vote: &Vote) -> Result<(), RoundError> {
        self.validate_vote_context(vote)
    }

    fn validate_vote_context(&self, vote: &Vote) -> Result<(), RoundError> {
        self.ensure_open()?;
        self.ensure_vote_context(vote.body())?;
        self.ensure_retained_view(vote.body().view())?;
        self.validate_view_progress_vote(vote)
    }

    /// Verifies a current-height view-progress signal without retaining its vote payload.
    /// A returning validator may lag farther than its bounded payload window. Callers
    /// may retain only bounded per-member view metadata after this exact identity check.
    pub fn validate_view_progress_vote(&self, vote: &Vote) -> Result<(), RoundError> {
        self.ensure_open()?;
        self.ensure_vote_context(vote.body())?;
        vote.verify(&self.committee)?;
        self.ensure_local_vote_matches(vote)?;
        Ok(())
    }

    /// Checks a certificate without retaining it in the round.
    pub fn validate_certificate(&self, certificate: &Certificate) -> Result<(), RoundError> {
        self.ensure_retained_view(certificate.body().view())?;
        self.validate_certificate_context(certificate)?;
        self.ensure_incoming_view(certificate.body().view())
    }

    /// Checks a future certificate before retaining it outside the active window.
    pub fn validate_future_certificate(&self, certificate: &Certificate) -> Result<(), RoundError> {
        self.ensure_retained_view(certificate.body().view())?;
        self.validate_certificate_context(certificate)
    }

    /// Verifies a certified value that arrived after local view retention moved on.
    pub fn validate_stale_certificate(&self, certificate: &Certificate) -> Result<(), RoundError> {
        self.validate_certificate_context(certificate)
    }

    pub(super) fn validate_certificate_context(
        &self,
        certificate: &Certificate,
    ) -> Result<(), RoundError> {
        self.ensure_open()?;
        let body = certificate.body();
        self.ensure_vote_context(body)?;
        certificate.verify(&self.committee)?;
        self.ensure_certificate_matches_votes(certificate)?;
        Ok(())
    }

    /// Returns a pending precommit certificate without emitting finality.
    pub fn pending_finality_certificate(&self) -> Result<Option<Certificate>, RoundError> {
        if let Some(certificate) = self.finalized.as_ref() {
            return Ok(Some(certificate.clone()));
        }
        self.precommit_quorum()
    }

    /// Returns the proof needed to repropose the locally valid value.
    pub fn valid_polc(&self) -> Result<Option<Certificate>, RoundError> {
        let Some(valid) = self.valid else {
            return Ok(None);
        };
        if self.quorum_value_for_view(VotePhase::Prevote, valid.view) != Some(valid.value_digest) {
            return Ok(None);
        }
        self.quorum_evidence(VotePhase::Prevote, valid.view)
    }

    /// Whether a locally validated proposal already occupies `view`.
    pub fn has_proposal_at(&self, view: u64) -> bool {
        self.proposals.contains_key(&view)
    }

    /// Prevotes and precommits held for the current view, for logs.
    pub fn votes_at_view(&self) -> (usize, usize) {
        let held =
            |sets: &BTreeMap<u64, VoteSet>| sets.get(&self.view).map_or(0, |set| set.votes.len());
        (held(&self.prevotes), held(&self.precommits))
    }

    /// Checks whether a proposal conflicts with the retained proposal for its view.
    pub fn validate_proposal_slot(&self, proposal: &Proposal) -> Result<(), RoundError> {
        let body = proposal.body();
        let Some(existing) = self.proposals.get(&body.view()) else {
            return Ok(());
        };
        if existing.body() == body && existing.proposer_index() == proposal.proposer_index() {
            return Err(RoundError::DuplicateProposal);
        }
        Err(RoundError::ProposalEquivocation)
    }

    /// Whether a precommit quorum is already known for `view`.
    pub fn has_precommit_evidence_at(&self, view: u64) -> Result<bool, RoundError> {
        Ok(self
            .quorum_value_for_view(VotePhase::Precommit, view)
            .is_some())
    }

    /// Returns a precommit quorum without treating it as finality.
    pub fn precommit_evidence_at(&self, view: u64) -> Result<Option<Certificate>, RoundError> {
        self.quorum_evidence(VotePhase::Precommit, view)
    }

    /// Admits a proposal only after its candidate data has been checked locally.
    pub fn admit_validated_proposal(
        &mut self,
        proposal: Proposal,
        polc: Option<&Certificate>,
    ) -> Result<(), RoundError> {
        let body = proposal.body();
        self.validate_proposal(&proposal, polc)?;

        self.validate_proposal_slot(&proposal)?;
        self.proposals.insert(body.view(), proposal);
        self.refresh_valid_value(body.view());
        Ok(())
    }

    pub fn admit_vote(&mut self, vote: Vote) -> Result<(), RoundError> {
        let body = vote.body();
        let signer_index = vote.signer_index();
        self.validate_vote(&vote)?;

        self.record_verified_vote(vote, false)?;
        self.record_local_vote(signer_index, body);
        self.refresh_valid_value(body.view());
        Ok(())
    }

    /// Admits a quorum certificate after checking its full vote proof.
    pub fn admit_certificate(&mut self, certificate: Certificate) -> Result<(), RoundError> {
        let body = certificate.body();
        self.validate_certificate(&certificate)?;
        self.ensure_precommit_certificate_consistency(&certificate)?;

        let certificates = self.certificates_mut(body.phase())?;
        match certificates.get(&body.view()) {
            Some(existing) if existing.body().value_digest() == body.value_digest() => {
                if certificate.encode() < existing.encode() {
                    certificates.insert(body.view(), certificate);
                }
            }
            Some(_) => return Err(RoundError::ConflictingQuorum),
            None => {
                certificates.insert(body.view(), certificate);
            }
        }
        self.refresh_valid_value(body.view());
        Ok(())
    }

    /// The earlier vote of the same signer in the same slot that `vote` contradicts, held
    /// on its own or inside a certificate.
    pub fn contradicted_vote(&self, vote: &Vote) -> Option<Vote> {
        let body = vote.body();
        let held = self
            .vote_set(body.phase(), body.view())
            .and_then(|set| set.votes.get(&vote.signer_index()))
            .filter(|held| held.body() != body);
        if let Some(held) = held {
            return Some(held.clone());
        }
        self.certificate_for(body.phase(), body.view())
            .filter(|certificate| certificate.body() != body)
            .and_then(|certificate| certificate.vote_of(vote.signer_index()))
    }

    /// Held votes that the signers of `certificate` contradict, each with the certificate's vote.
    pub fn contradicted_by(&self, certificate: &Certificate) -> Vec<(Vote, Vote)> {
        let body = certificate.body();
        let Some(set) = self.vote_set(body.phase(), body.view()) else {
            return Vec::new();
        };
        certificate
            .signatures()
            .iter()
            .filter_map(|signed| {
                let held = set
                    .votes
                    .get(&signed.signer_index)
                    .filter(|held| held.body() != body)?;
                Some((held.clone(), certificate.vote_of(signed.signer_index)?))
            })
            .collect()
    }

    /// Restores only a saved lock/valid pair after its full candidate has been re-executed
    /// locally. The caller must restore its durable checkpoint first. A matching prevote QC
    /// authorizes the value even when its old leader slot left the rolling payload window.
    pub fn restore_protected_value(
        &mut self,
        proposal: Proposal,
        polc: Option<&Certificate>,
        prevote: Certificate,
    ) -> Result<(), RoundError> {
        self.validate_stale_proposal_context(&proposal, polc)?;
        self.validate_stale_certificate(&prevote)?;
        let body = proposal.body();
        let proof = prevote.body();
        let protected = self.locked.is_some_and(|value| {
            value.view == body.view() && value.value_digest == body.candidate_id()
        }) || self.valid.is_some_and(|value| {
            value.view == body.view() && value.value_digest == body.candidate_id()
        });
        if !protected
            || proof.phase() != VotePhase::Prevote
            || proof.view() != body.view()
            || proof.value_digest() != body.candidate_id()
        {
            return Err(RoundError::InvalidRecoveryState);
        }
        if self.retains_view(body.view()) {
            proposal.verify(&self.committee, self.expected_proposer(body.view())?)?;
        }
        match self.validate_proposal_slot(&proposal) {
            Ok(()) => {
                self.proposals.insert(body.view(), proposal);
            }
            Err(RoundError::DuplicateProposal) => {}
            Err(error) => return Err(error),
        }
        self.prevote_certificates.insert(proof.view(), prevote);
        Ok(())
    }

    /// Records a local intent after its reservation and signed vote are durable.
    pub fn confirm_local_vote(&mut self, body: VoteBody) -> Result<(), RoundError> {
        self.ensure_open()?;
        self.ensure_vote_context(body)?;
        if body.view() != self.view {
            return Err(RoundError::UnexpectedLocalVote);
        }
        if let Some(value) = self.local_vote_value(body.phase(), body.view()) {
            return if value == body.value_digest() {
                Ok(())
            } else {
                Err(RoundError::LocalVoteConflict)
            };
        }

        let Some((phase, value_digest)) = self.pending_vote() else {
            return Err(RoundError::UnexpectedLocalVote);
        };
        if body.phase() != phase || body.value_digest() != value_digest {
            return Err(RoundError::UnexpectedLocalVote);
        }
        self.record_local_vote(self.local_signer_index, body);
        if phase == VotePhase::Precommit && value_digest != nil_value() {
            self.update_lock(value_digest, body.view());
        }
        Ok(())
    }

    /// Restores a durable local voting intent after restart.
    pub fn restore_local_vote_intent(&mut self, body: VoteBody) -> Result<(), RoundError> {
        self.ensure_open()?;
        self.ensure_vote_context(body)?;
        self.ensure_retained_view(body.view())?;

        if let Some(value) = self.local_vote_value(body.phase(), body.view()) {
            return if value == body.value_digest() {
                Ok(())
            } else {
                Err(RoundError::LocalVoteConflict)
            };
        }

        self.record_local_vote(self.local_signer_index, body);
        if body.phase() == VotePhase::Precommit && body.value_digest() != nil_value() {
            self.update_lock(body.value_digest(), body.view());
        }
        Ok(())
    }

    /// Restores an already verified local vote and its durable intent.
    pub fn restore_local_vote(&mut self, vote: Vote) -> Result<(), RoundError> {
        if vote.signer_index() != self.local_signer_index {
            return Err(RoundError::RecoveredVoteNotLocal);
        }
        self.validate_vote_context(&vote)?;
        let body = vote.body();
        self.restore_local_vote_intent(body)?;

        self.record_verified_vote(vote, true)?;
        // Local outbox replay can complete a QC whose remote votes arrived during recovery.
        self.refresh_valid_value(body.view());
        Ok(())
    }
}
