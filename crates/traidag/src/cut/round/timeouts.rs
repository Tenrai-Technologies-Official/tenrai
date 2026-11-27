use super::*;

impl RoundState {
    /// The host drives this after its monotonic proposal timer expires.
    pub fn on_proposal_timeout(&mut self) -> Result<(), RoundError> {
        self.ensure_open()?;
        self.proposal_timeouts.insert(self.view);
        Ok(())
    }

    /// The host drives this after its monotonic prevote timer expires.
    pub fn on_prevote_timeout(&mut self) -> Result<(), RoundError> {
        self.ensure_open()?;
        if !self.local_prevotes.contains_key(&self.view) {
            return Err(RoundError::PrevotePending);
        }
        if !self.has_quorum_any(VotePhase::Prevote)? {
            return Err(RoundError::PrevoteQuorumPending);
        }
        self.prevote_timeouts.insert(self.view);
        Ok(())
    }

    /// The host drives this after its monotonic precommit timer expires.
    pub fn on_precommit_timeout(&mut self) -> Result<(), RoundError> {
        self.ensure_open()?;
        if !self.local_precommits.contains_key(&self.view) {
            return Err(RoundError::PrecommitPending);
        }
        if !self.has_quorum_any(VotePhase::Precommit)? {
            return Err(RoundError::PrecommitQuorumPending);
        }
        self.schedule
            .advance(&self.committee)
            .map_err(|error| match error {
                ProposerPriorityError::ViewOverflow => RoundError::ViewOverflow,
                error => RoundError::Priority(error),
            })?;
        self.view = self.view.checked_add(1).ok_or(RoundError::ViewOverflow)?;
        self.refresh_valid_value(self.view);
        self.prune_retained_state();
        Ok(())
    }

    /// Returns at most one signing or finalization action at a time.
    pub fn next_action(&mut self) -> Result<Option<RoundAction>, RoundError> {
        if self.finalized.is_none()
            && let Some(certificate) = self.precommit_quorum()?
        {
            self.finalized = Some(certificate);
        }
        if let Some(certificate) = self.finalized.as_ref() {
            if !self.finality_emitted {
                self.finality_emitted = true;
                return Ok(Some(RoundAction::Finalize(certificate.clone())));
            }
            return Ok(None);
        }

        let Some((phase, value_digest)) = self.pending_vote() else {
            return Ok(None);
        };
        Ok(Some(RoundAction::SignVote {
            signer_index: self.local_signer_index,
            body: self.vote_body(phase, value_digest),
        }))
    }

    /// Whether distinct, verified current-view votes across all values reach a quorum.
    /// A retained verified certificate is sufficient even when individual votes were not sent.
    pub fn has_quorum_any(&self, phase: VotePhase) -> Result<bool, RoundError> {
        if !matches!(phase, VotePhase::Prevote | VotePhase::Precommit) {
            return Err(RoundError::WrongVotePhase);
        }
        if self.certificate_for(phase, self.view).is_some() {
            return Ok(true);
        }
        Ok(self
            .vote_set(phase, self.view)
            .is_some_and(|set| set.total_weight >= self.committee.quorum_weight()))
    }

    /// Local durable intent controls the active timer phase, never the power of a quorum.
    pub fn has_local_vote(&self, phase: VotePhase) -> bool {
        self.local_vote_value(phase, self.view).is_some()
    }

    /// The prevote proof for a locally retained possible decision or lock.
    pub fn prevote_evidence_at(&self, view: u64) -> Result<Option<Certificate>, RoundError> {
        self.quorum_evidence(VotePhase::Prevote, view)
    }

    pub(super) fn refresh_valid_value(&mut self, view: u64) {
        if view > self.view {
            return;
        }
        if let Some(value_digest) = self.quorum_value_for_view(VotePhase::Prevote, view)
            && value_digest != nil_value()
            && self.has_validated_proposal_for_view(view, value_digest)
            && self.valid.is_none_or(|valid| view > valid.view)
        {
            self.valid = Some(ValidValue { value_digest, view });
        }
    }

    pub(super) fn ensure_open(&self) -> Result<(), RoundError> {
        if self.finalized.is_some() {
            return Err(RoundError::Finalized);
        }
        Ok(())
    }

    pub(super) fn ensure_retained_view(&self, view: u64) -> Result<(), RoundError> {
        if view < self.retained_view_floor() {
            return Err(RoundError::StaleView);
        }
        if view > self.retained_view_ceiling() {
            return Err(RoundError::FutureView);
        }
        Ok(())
    }

    pub(super) fn prune_retained_state(&mut self) {
        let minimum_view = self.retained_view_floor();
        let protected = [
            self.locked.map(LockedValue::view),
            self.valid.map(ValidValue::view),
        ];
        let retain = |view: &u64| {
            *view >= minimum_view || protected.into_iter().flatten().any(|keep| keep == *view)
        };

        self.proposals.retain(|view, _| retain(view));
        self.prevotes.retain(|view, _| retain(view));
        self.precommits.retain(|view, _| retain(view));
        self.prevote_certificates.retain(|view, _| retain(view));
        self.precommit_certificates.retain(|view, _| retain(view));
        self.local_prevotes.retain(|view, _| retain(view));
        self.local_precommits.retain(|view, _| retain(view));
        self.proposal_timeouts.retain(|view| retain(view));
        self.prevote_timeouts.retain(|view| retain(view));
        self.schedule.retain_from(minimum_view);
    }

    pub(super) fn recovery_leaders_are_complete(&self, state: &RoundRecoveryState) -> bool {
        let mut expected = state
            .view
            .saturating_sub(self.limits.retained_views.saturating_sub(1));
        for (view, leader) in &state.completed_leaders {
            if *view != expected
                || !self
                    .committee
                    .active()
                    .iter()
                    .any(|validator| validator.validator_id == *leader)
            {
                return false;
            }
            let Some(next) = expected.checked_add(1) else {
                return false;
            };
            expected = next;
        }
        expected == state.view
    }

    pub(super) fn ensure_incoming_view(&self, view: u64) -> Result<(), RoundError> {
        self.ensure_retained_view(view)?;
        let upper = self.view.saturating_add(self.limits.max_future_view_delta);
        if view > upper {
            return Err(RoundError::FutureView);
        }
        Ok(())
    }

    pub(super) fn ensure_vote_context(&self, body: VoteBody) -> Result<(), RoundError> {
        if body.chain_id() != self.context.chain_id
            || body.protocol_version() != self.context.protocol_version
            || body.validator_set_id() != self.committee.validator_set_id()
            || body.height() != self.context.height
        {
            return Err(RoundError::WrongVoteContext);
        }
        if !matches!(body.phase(), VotePhase::Prevote | VotePhase::Precommit) {
            return Err(RoundError::WrongVotePhase);
        }
        Ok(())
    }

    pub(super) fn ensure_proposal_context(
        &self,
        body: super::super::ProposalBody,
    ) -> Result<(), RoundError> {
        if body.chain_id() != self.context.chain_id
            || body.protocol_version() != self.context.protocol_version
            || body.validator_set_id() != self.committee.validator_set_id()
            || body.height() != self.context.height
        {
            return Err(RoundError::WrongProposalContext);
        }
        Ok(())
    }

    pub(super) fn ensure_local_vote_matches(&self, vote: &Vote) -> Result<(), RoundError> {
        if vote.signer_index() != self.local_signer_index {
            return Ok(());
        }
        let body = vote.body();
        if self
            .local_vote_value(body.phase(), body.view())
            .is_some_and(|value| value != body.value_digest())
        {
            return Err(RoundError::LocalVoteConflict);
        }
        Ok(())
    }

    pub(super) fn local_vote_value(&self, phase: VotePhase, view: u64) -> Option<Hash384> {
        match phase {
            VotePhase::Prevote => self.local_prevotes.get(&view).copied(),
            VotePhase::Precommit => self.local_precommits.get(&view).copied(),
            VotePhase::Handoff => None,
        }
    }

    pub(super) fn record_local_vote(&mut self, signer_index: u32, body: VoteBody) {
        if signer_index != self.local_signer_index {
            return;
        }
        match body.phase() {
            VotePhase::Prevote => {
                self.local_prevotes
                    .entry(body.view())
                    .or_insert(body.value_digest());
            }
            VotePhase::Precommit => {
                self.local_precommits
                    .entry(body.view())
                    .or_insert(body.value_digest());
            }
            VotePhase::Handoff => {}
        }
    }

    fn prevote_value(&self, proposal: &Proposal) -> Hash384 {
        let candidate = proposal.body().candidate_id();
        let Some(locked) = self.locked else {
            return candidate;
        };
        if locked.value_digest == candidate
            || proposal
                .body()
                .valid_round()
                .is_some_and(|round| round >= locked.view)
        {
            candidate
        } else {
            nil_value()
        }
    }

    pub(super) fn pending_vote(&self) -> Option<(VotePhase, Hash384)> {
        let view = self.view;
        if self.local_precommits.contains_key(&view) {
            return None;
        }
        if let Some(value_digest) = self.quorum_value_for_view(VotePhase::Prevote, view) {
            if value_digest != nil_value()
                && self.has_validated_proposal_for_view(view, value_digest)
            {
                return Some((VotePhase::Precommit, value_digest));
            }
            if value_digest == nil_value() {
                return Some((VotePhase::Precommit, nil_value()));
            }
            // A non-nil QC can precede its proposal. Wait for validation or the quorum prevote timeout.
        }

        if !self.local_prevotes.contains_key(&view) {
            if let Some(proposal) = self.proposals.get(&view) {
                return Some((VotePhase::Prevote, self.prevote_value(proposal)));
            }
            if self.proposal_timeouts.contains(&view) {
                return Some((VotePhase::Prevote, nil_value()));
            }
            return None;
        }

        if self.prevote_timeouts.contains(&view) {
            return Some((VotePhase::Precommit, nil_value()));
        }
        None
    }

    pub(super) fn vote_body(&self, phase: VotePhase, value_digest: Hash384) -> VoteBody {
        VoteBody::new(
            self.context.chain_id,
            self.context.protocol_version,
            self.committee.validator_set_id(),
            self.context.height,
            self.view,
            phase,
            value_digest,
        )
    }

    pub(super) fn update_lock(&mut self, value_digest: Hash384, view: u64) {
        if self.valid.is_none_or(|valid| view >= valid.view) {
            self.valid = Some(ValidValue { value_digest, view });
        }
        if self.locked.is_none_or(|locked| view >= locked.view) {
            self.locked = Some(LockedValue { value_digest, view });
        }
    }

    pub(super) fn precommit_quorum(&self) -> Result<Option<Certificate>, RoundError> {
        let mut found = None;
        for (&view, proposal) in &self.proposals {
            let Some(value) = self.quorum_value_for_view(VotePhase::Precommit, view) else {
                continue;
            };
            if value == nil_value() || proposal.body().candidate_id() != value {
                continue;
            }
            if let Some((_, existing)) = found {
                if existing != value {
                    return Err(RoundError::ConflictingQuorum);
                }
                continue;
            }
            found = Some((view, value));
        }
        match found {
            Some((view, _)) => self.quorum_evidence(VotePhase::Precommit, view),
            None => Ok(None),
        }
    }

    fn has_validated_proposal_for_view(&self, view: u64, value_digest: Hash384) -> bool {
        self.proposals
            .get(&view)
            .is_some_and(|proposal| proposal.body().candidate_id() == value_digest)
    }

    pub(super) fn vote_set(&self, phase: VotePhase, view: u64) -> Option<&VoteSet> {
        match phase {
            VotePhase::Prevote => self.prevotes.get(&view),
            VotePhase::Precommit => self.precommits.get(&view),
            VotePhase::Handoff => None,
        }
    }

    pub(super) fn record_verified_vote(
        &mut self,
        vote: Vote,
        recovered: bool,
    ) -> Result<(), RoundError> {
        let body = vote.body();
        let certified = self
            .certificate_for(body.phase(), body.view())
            .map(|certificate| certificate.body().value_digest());
        let weight = self
            .committee
            .validator(vote.signer_index())
            .ok_or(RoundError::WeightArithmetic)?
            .weight;
        let threshold = self.committee.quorum_weight();
        let sets = match body.phase() {
            VotePhase::Prevote => &mut self.prevotes,
            VotePhase::Precommit => &mut self.precommits,
            VotePhase::Handoff => return Err(RoundError::WrongVotePhase),
        };
        sets.entry(body.view())
            .or_default()
            .insert_verified(vote, weight, threshold, certified, recovered)
    }

    pub(super) fn certificate_for(&self, phase: VotePhase, view: u64) -> Option<&Certificate> {
        match phase {
            VotePhase::Prevote => self.prevote_certificates.get(&view),
            VotePhase::Precommit => self.precommit_certificates.get(&view),
            VotePhase::Handoff => None,
        }
    }

    pub(super) fn certificates_mut(
        &mut self,
        phase: VotePhase,
    ) -> Result<&mut BTreeMap<u64, Certificate>, RoundError> {
        match phase {
            VotePhase::Prevote => Ok(&mut self.prevote_certificates),
            VotePhase::Precommit => Ok(&mut self.precommit_certificates),
            VotePhase::Handoff => Err(RoundError::WrongVotePhase),
        }
    }

    pub(super) fn ensure_certificate_matches_votes(
        &self,
        certificate: &Certificate,
    ) -> Result<(), RoundError> {
        let body = certificate.body();
        if self
            .vote_set(body.phase(), body.view())
            .and_then(|set| set.quorum)
            .is_some_and(|value| value != body.value_digest())
        {
            return Err(RoundError::ConflictingQuorum);
        }
        Ok(())
    }

    pub(super) fn ensure_precommit_certificate_consistency(
        &self,
        certificate: &Certificate,
    ) -> Result<(), RoundError> {
        let body = certificate.body();
        if body.phase() != VotePhase::Precommit || body.value_digest() == nil_value() {
            return Ok(());
        }
        if self.precommit_certificates.values().any(|existing| {
            let existing = existing.body();
            existing.value_digest() != nil_value() && existing.value_digest() != body.value_digest()
        }) {
            return Err(RoundError::ConflictingQuorum);
        }
        Ok(())
    }

    pub(super) fn quorum_value_for_view(&self, phase: VotePhase, view: u64) -> Option<Hash384> {
        self.certificate_for(phase, view)
            .map(|certificate| certificate.body().value_digest())
            .or_else(|| self.vote_set(phase, view).and_then(|set| set.quorum))
    }

    pub(super) fn quorum_evidence(
        &self,
        phase: VotePhase,
        view: u64,
    ) -> Result<Option<Certificate>, RoundError> {
        if let Some(certificate) = self.certificate_for(phase, view) {
            return Ok(Some(certificate.clone()));
        }
        let Some(set) = self.vote_set(phase, view) else {
            return Ok(None);
        };
        let Some(value) = set.quorum else {
            return Ok(None);
        };
        // The round checked each vote's context and signature before adding its weight.
        let votes = set
            .votes
            .values()
            .filter(|vote| vote.body().value_digest() == value)
            .cloned()
            .collect();
        Ok(Some(Certificate::from_votes(votes)?))
    }
}

impl VoteSet {
    fn insert_verified(
        &mut self,
        vote: Vote,
        weight: u128,
        threshold: u128,
        certified: Option<Hash384>,
        recovered: bool,
    ) -> Result<(), RoundError> {
        use std::collections::btree_map::Entry;

        let body = vote.body();
        let entry = match self.votes.entry(vote.signer_index()) {
            Entry::Occupied(existing) if existing.get().body() != body => {
                return Err(RoundError::Equivocation);
            }
            Entry::Occupied(_) if recovered => return Ok(()),
            Entry::Occupied(_) => return Err(RoundError::DuplicateVote),
            Entry::Vacant(entry) => entry,
        };
        let value = body.value_digest();
        let total_weight = self
            .total_weight
            .checked_add(weight)
            .ok_or(RoundError::WeightArithmetic)?;
        let value_weight = self
            .weights_by_value
            .get(&value)
            .copied()
            .unwrap_or_default()
            .checked_add(weight)
            .ok_or(RoundError::WeightArithmetic)?;
        if value_weight >= threshold {
            if [self.quorum, certified]
                .into_iter()
                .flatten()
                .any(|existing| existing != value)
            {
                return Err(RoundError::ConflictingQuorum);
            }
            self.quorum = Some(value);
        }
        entry.insert(vote);
        self.total_weight = total_weight;
        self.weights_by_value.insert(value, value_weight);
        Ok(())
    }
}
