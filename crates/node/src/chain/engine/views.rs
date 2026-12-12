use super::*;

/// Bound the eviction notices held between host polls.
const MAX_DISPLACED_TRANSACTIONS: usize = 4_096;

impl CutEngine {
    pub const fn pool(&self) -> &WorkPool {
        &self.pool
    }

    pub fn pool_mut(&mut self) -> &mut WorkPool {
        &mut self.pool
    }

    pub const fn queue(&self) -> &RegistrationQueue {
        &self.queue
    }

    pub const fn mempool(&self) -> &Mempool {
        &self.mempool
    }

    pub(crate) fn mempool_mut(&mut self) -> &mut Mempool {
        &mut self.mempool
    }

    /// Returns the process-local advisory state without reading storage.
    pub(crate) fn local_transaction_status(
        &self,
        transaction_id: Hash384,
    ) -> Option<TransactionStatus> {
        self.transaction_status.status(transaction_id)
    }

    /// Starts a bounded transaction-status watch from local or durable state.
    pub(crate) fn subscribe_transaction_status(
        &mut self,
        transaction_id: Hash384,
        durable: Option<TransactionStatus>,
    ) -> Result<TransactionStatusSubscription, TransactionStatusSubscriptionError> {
        if let Some(status) = durable {
            let _ = self.transaction_status.reconcile_terminal(status);
        }
        let snapshot = self
            .local_transaction_status(transaction_id)
            .ok_or(TransactionStatusSubscriptionError::NotFound)?;
        self.transaction_status_subscriptions.subscribe(snapshot)
    }

    /// Publishes a durable status read after a watcher joined.
    pub(crate) fn reconcile_durable_transaction_status(
        &mut self,
        durable: Option<TransactionStatus>,
    ) {
        let Some(status) = durable else {
            return;
        };
        if let Some(status) = self.transaction_status.reconcile_terminal(status) {
            self.publish_transaction_statuses([status]);
        }
    }

    pub(crate) fn accept_admitted_transaction(
        &mut self,
        transaction: WireTransaction,
        wire_bytes: usize,
        mass: u64,
        fee: MempoolFee,
        submitted_here: bool,
    ) -> Result<Hash384, CutEngineError> {
        let admission = self.mempool.accept_admitted_at_anchor_with_eviction(
            transaction,
            wire_bytes,
            mass,
            fee,
            self.work_anchor().map(|anchor| anchor.work_ref()),
            Arrival::now(submitted_here),
        )?;
        let transaction_id = admission.transaction_id();
        let room = MAX_DISPLACED_TRANSACTIONS.saturating_sub(self.displaced_transactions.len());
        self.displaced_transactions
            .extend(admission.evicted().take(room));
        let statuses = self.transaction_status.mempool_evicted(admission.evicted());
        for status in &statuses {
            tracing::debug!(transaction = ?status.transaction_id, "transaction displaced during mempool admission");
        }
        self.publish_transaction_statuses(statuses);
        if let Some(status) = self.transaction_status.processing(transaction_id) {
            self.publish_transaction_statuses([status]);
        }
        Ok(transaction_id)
    }

    /// Loads, ahead of the cut that runs them, the paths of `outputs` under `state`.
    pub(crate) fn warm_ahead_of_cut(
        &self,
        state: tenrai_traidag::StateCommitment,
        outputs: Vec<tenrai_traidag::OutPoint>,
    ) {
        self.warm_ahead.request(&self.chain, state, outputs);
    }

    /// The transactions displaced since the last call; each is reported once.
    pub(crate) fn take_displaced_transactions(&mut self) -> Vec<Hash384> {
        std::mem::take(&mut self.displaced_transactions)
    }

    /// The anchor miners build the next work against.
    pub const fn work_anchor(&self) -> Option<FinalizedAnchorDescriptor> {
        match self.work_anchor {
            Some(anchor) => Some(anchor.descriptor),
            None => None,
        }
    }

    pub(in crate::chain) fn mining_anchor(&self) -> Option<(FinalizedAnchorDescriptor, Hash384)> {
        self.work_anchor
            .map(|anchor| (anchor.descriptor, anchor.epoch_state_root))
    }

    pub(in crate::chain) const fn admission_contexts(
        &self,
    ) -> &super::super::transaction_admission::AdmissionContexts {
        &self.admission_contexts
    }

    /// Payments that passed their check, for the pool and block admission alike.
    pub(in crate::chain) const fn payment_checks(
        &self,
    ) -> &super::super::payment_checks::PaymentChecks {
        &self.payment_checks
    }

    pub(crate) fn anchor_locator(&self, work_ref: Hash384) -> Option<FinalizedStateLocator> {
        self.anchor_states.get(&work_ref).copied()
    }

    pub fn advance(&mut self) -> Result<FinalizedHead, CutEngineError> {
        Ok(self.advance_detailed()?.head)
    }

    /// Builds the next cut, certifies it with the configured local test seats and writes it.
    pub fn advance_detailed(&mut self) -> Result<CutOutcome, CutEngineError> {
        if self.seats.is_empty() {
            return Err(CutEngineError::NoSeat);
        }
        let started = std::time::Instant::now();
        let receipt = self.development_availability_receipt()?;
        self.install_with_receipt(started, receipt)
    }

    /// As `advance_detailed` on any network, for tests that load a chain with a committee they
    /// hold.
    #[cfg(test)]
    pub(crate) fn advance_seated_for_test(&mut self) -> Result<CutOutcome, CutEngineError> {
        if self.seats.is_empty() {
            return Err(CutEngineError::NoSeat);
        }
        let started = std::time::Instant::now();
        let receipt = self.seated_availability_receipt()?;
        self.install_with_receipt(started, receipt)
    }

    fn install_with_receipt(
        &mut self,
        started: std::time::Instant,
        receipt: AvailabilityReceipt,
    ) -> Result<CutOutcome, CutEngineError> {
        let build = self.build_receipt_candidate(self.development_transition_proof()?, receipt)?;
        let built = started.elapsed();
        let certificate = certify(self.chain.store(), &self.seats, &build.produced)?;
        let candidate = self.prepare_certified_candidate(build, certificate)?;
        let certified = started.elapsed();
        let mut outcome = self.install_candidate(candidate)?;
        outcome.timing = CutTiming {
            build: built,
            certify: certified - built,
            install: started.elapsed() - certified,
        };
        Ok(outcome)
    }

    /// Mutates nothing, so the caller can hold a shared lock across it.
    pub fn build_candidate(&self) -> Result<PreparedCut, CutEngineError> {
        if self.seats.is_empty() {
            return Err(CutEngineError::NoSeat);
        }
        let receipt = self.development_availability_receipt()?;
        let build = self.build_receipt_candidate(self.development_transition_proof()?, receipt)?;
        let certificate = self.certify_build(&build)?;
        self.prepare_certified_candidate(build, certificate)
    }

    /// Copies what building a cut reads, so the build can run without the engine lock.
    /// The copy holds no seat and signs nothing; `certify_build` signs on the engine itself.
    pub(crate) fn builder(&self) -> Result<CutBuilder, CutEngineError> {
        Ok(CutBuilder {
            head: self.chain.finalized_head()?,
            engine: Self {
                chain: self.chain.clone(),
                pool: self.pool.clone(),
                queue: self.queue.clone(),
                availability_queue: self.availability_queue.clone(),
                mempool: Mempool::new(0, 0, 0, TransactionFit::default()),
                transaction_status: TransactionStatusTracker::default(),
                displaced_transactions: Vec::new(),
                transaction_status_subscriptions: TransactionStatusSubscriptions::default(),
                seats: Vec::new(),
                events: broadcast::channel(1).0,
                anchor_states: self.anchor_states.clone(),
                served_cut_ids: BTreeMap::new(),
                served_cut_heights: HashMap::new(),
                work_anchor: self.work_anchor,
                staged_cut: self.staged_cut.clone(),
                tips: super::super::tips::WorkTips::default(),
                settles_work: self.settles_work,
                cut_pace: self.cut_pace,
                prefixes: self.prefixes.clone(),
                admission_contexts: self.admission_contexts.clone(),
                payment_checks: self.payment_checks.clone(),
                warm_ahead: Arc::clone(&self.warm_ahead),
                stake_payout_cache: self.stake_payout_cache.clone(),
                served: Arc::clone(&self.served),
                private: self.private.clone(),
                #[cfg(test)]
                state_history_cuts: self.state_history_cuts,
                #[cfg(test)]
                fail_after_durable_install: false,
                #[cfg(test)]
                fail_install_sync: false,
            },
        })
    }

    /// Signs a build, possibly made on a `builder` copy, but only while it still extends the head:
    /// a vote for a stale candidate would hold the slot for a cut that never installs.
    pub(crate) fn certify_build(
        &self,
        build: &CutCandidateBuild,
    ) -> Result<Certificate, CutEngineError> {
        if self.seats.is_empty() {
            return Err(CutEngineError::NoSeat);
        }
        if self.chain.finalized_head()? != build.predecessor {
            return Err(CutEngineError::HeadMoved);
        }
        certify(self.chain.store(), &self.seats, &build.produced)
    }

    /// Builds a candidate against the current head without creating votes.
    #[cfg(test)]
    pub(crate) fn build_uncertified_candidate(
        &self,
        transition_proof: CutTransitionProof,
    ) -> Result<CutCandidateBuild, CutEngineError> {
        let _ = transition_proof;
        Err(CutEngineError::AvailabilityReceiptUnavailable)
    }

    pub(crate) fn development_availability_receipt(
        &self,
    ) -> Result<AvailabilityReceipt, CutEngineError> {
        let rules = self.chain.rules();
        if rules.network() != Network::Development {
            return Err(CutEngineError::DevelopmentAvailabilityOnly);
        }
        self.seated_availability_receipt()
    }

    /// The receipt the engine's own seats sign.
    pub(super) fn seated_availability_receipt(
        &self,
    ) -> Result<AvailabilityReceipt, CutEngineError> {
        let rules = self.chain.rules();
        let (predecessor, context, committee) = self.availability_receipt_context()?;
        let mut seats = self
            .seats
            .iter()
            .map(|seat| {
                committee
                    .active()
                    .iter()
                    .position(|member| {
                        member.consensus_public_key == *seat.seed.public_key().as_bytes()
                    })
                    .and_then(|index| u32::try_from(index).ok())
                    .map(|index| (index, seat))
                    .ok_or(CutEngineError::InactiveSeat)
            })
            .collect::<Result<Vec<_>, _>>()?;
        seats.sort_unstable_by_key(|(index, _)| *index);
        let (_, probe_seat) = seats.first().ok_or(CutEngineError::NoSeat)?;
        let mut probe = CommitteeSeat {
            signer_index: probe_seat.signer_index,
            seed: MlDsa65KeygenSeed::from_bytes(*probe_seat.seed.as_bytes()),
        };
        let round = self.finality_round(
            &mut probe,
            RoundLimits::new(DEVELOPMENT_VIEWS, DEVELOPMENT_VIEWS - 1)?,
        )?;
        let (view, leader_index, body) = self.development_proposal(&round, &committee, context)?;
        let leader = seats
            .iter()
            .find(|(index, _)| *index == leader_index)
            .map(|(_, seat)| *seat)
            .ok_or(CutEngineError::InactiveSeat)?;
        let proposal = AvailabilityProposal::sign_body(
            body,
            leader_index,
            &leader.seed,
            signing_randomness()?,
        )?;
        let outcome = proposal.outcome();
        let mut votes = Vec::with_capacity(seats.len());
        for (signer_index, seat) in seats {
            let Some(member) = committee.validator(signer_index) else {
                return Err(CutEngineError::InactiveSeat);
            };
            if member.consensus_public_key != *seat.seed.public_key().as_bytes() {
                return Err(CutEngineError::InactiveSeat);
            }
            let body = AvailabilityVoteBody::new(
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
            );
            self.chain.store().reserve_availability_vote(
                rules.id_at(context.target_height()),
                signer_index,
                outcome,
                body,
            )?;
            votes.push(AvailabilityVote::sign(
                body,
                signer_index,
                &seat.seed,
                signing_randomness()?,
            )?);
        }
        let receipt = AvailabilityReceipt::new(
            proposal,
            AvailabilityCertificate::from_votes(votes)?,
            rules
                .at(context.target_height())
                .availability_batch_limits(),
            u32::try_from(committee.active().len())
                .expect("validated committees fit their configured member count"),
        )?;
        receipt.verify(&committee)?;
        if self.chain.finalized_head()? != predecessor {
            return Err(CutEngineError::HeadMoved);
        }
        Ok(receipt)
    }

    /// Builds a candidate from a receipt certified for the current head.
    pub(crate) fn build_receipt_candidate(
        &self,
        transition_proof: CutTransitionProof,
        receipt: AvailabilityReceipt,
    ) -> Result<CutCandidateBuild, CutEngineError> {
        self.build_receipt_candidate_choosing(
            transition_proof,
            receipt,
            super::super::private_stage::PrivateChoice::Select,
        )
    }

    /// The same, with `private_choice` saying which private items the proposer may name.
    pub(crate) fn build_receipt_candidate_choosing(
        &self,
        transition_proof: CutTransitionProof,
        receipt: AvailabilityReceipt,
        private_choice: super::super::private_stage::PrivateChoice<'_>,
    ) -> Result<CutCandidateBuild, CutEngineError> {
        let _purpose = tenrai_traidag::read_purpose::enter_read_purpose(
            tenrai_traidag::read_purpose::ReadPurpose::Proposal,
        );
        let _reading = self.chain.store().reading_for_a_cut();
        let head = self.chain.finalized_head()?;
        let registration_height = head
            .height()
            .checked_add(1)
            .ok_or(super::super::follow::FollowError::Height)?;
        let started = std::time::Instant::now();
        let availability = self.rebuild_receipt_availability_plan(&receipt)?;
        let planned = started.elapsed();
        let registrations =
            self.registrations_from_availability(&availability.transition, registration_height)?;
        let registered = started.elapsed();
        let produced = self.build_cut(
            &registrations,
            &availability,
            transition_proof,
            self.parent_precommits()?,
            private_choice,
        )?;
        let total = started.elapsed();
        if total >= SLOW_CUT_BUILD {
            tracing::debug!(
                plan = planned.as_millis(),
                registrations = (registered - planned).as_millis(),
                transition = (total - registered).as_millis(),
                "uncertified cut build was slow"
            );
        }
        Ok(CutCandidateBuild {
            predecessor: head,
            produced,
            registrations,
            availability,
        })
    }

    /// The head's precommits the next cut carries: those in the local certificate from members
    /// the head's attendance slot has not credited yet. Each node's certificate may hold other
    /// signers, but the cut carries the chosen ones, so every node credits the same members.
    fn parent_precommits(&self) -> Result<ParentPrecommitReceipt, CutEngineError> {
        let rules = self.chain.rules();
        let genesis = self.chain.genesis();
        let store = self.chain.store();
        let view = store.finalized_state(genesis, rules)?;
        let head = view.head();
        if head.height() == 0 {
            return Ok(ParentPrecommitReceipt::not_sampled());
        }
        let Some(record) = store.raw_certified_cut_at(genesis, rules, head.height())? else {
            return Ok(ParentPrecommitReceipt::not_sampled());
        };
        if record.candidate().id() != head.cut_id() {
            return Err(CutEngineError::PredecessorCertificateMismatch);
        }
        let certificate = record.certificate();
        let successor = head
            .height()
            .checked_add(1)
            .ok_or(super::super::follow::FollowError::Height)?;
        let nodes = view.state_nodes();
        let uncredited = tenrai_traidag::pos::AttendanceTransition::uncredited(
            view.resolved(),
            rules.at(successor).epoch_rules(),
            &nodes,
            certificate
                .signatures()
                .iter()
                .map(|signed| signed.signer_index),
        )
        .map_err(ProducedCutError::from)?;
        let votes: Vec<Vote> = uncredited
            .into_iter()
            .filter_map(|signer| certificate.vote_of(signer))
            .collect();
        if votes.is_empty() {
            return Ok(ParentPrecommitReceipt::not_sampled());
        }
        Ok(ParentPrecommitReceipt::sampled(
            Certificate::from_votes(votes)?,
            rules.widest_committee_limits().max_active_validators,
        )
        .map_err(ProducedCutError::from)?)
    }

    pub(super) fn daa_state(&self) -> Result<tenrai_traidag::DaaControllerState, CutEngineError> {
        Ok(self
            .chain
            .store()
            .finalized_state(self.chain.genesis(), self.chain.rules())?
            .successor_daa()?)
    }

    pub(super) fn availability_anchors(&self) -> Result<AvailabilityAnchors, CutEngineError> {
        Ok(AvailabilityAnchors::new(
            self.pool
                .anchors()
                .descriptors()
                .map(|anchor| {
                    AvailabilityAnchor::new(
                        anchor.work_ref(),
                        anchor.finalized_height(),
                        anchor.registration_profile_id(),
                        anchor.registration_window_heights(),
                    )
                })
                .collect::<Result<Vec<_>, _>>()?,
        )?)
    }

    pub(super) fn availability_context<'a>(
        &self,
        height: u64,
        previous_cut_id: Hash384,
        retained_queue: &'a [QueueEntry],
        daa: &'a tenrai_traidag::DaaControllerState,
        anchors: &'a AvailabilityAnchors,
    ) -> AvailabilitySelectionContext<'a> {
        let profile = self.chain.rules().at(height);
        AvailabilitySelectionContext {
            height,
            previous_cut_id,
            anchors,
            daa,
            retained_queue,
            registration_limits: profile.admission().registration_limits(),
            queue_limits: profile.queue_limits(),
        }
    }
}

#[cfg(test)]
impl CutEngine {
    /// Installs the next cut from a certified availability, which may come from another node.
    pub(crate) fn advance_with_receipt_for_test(
        &mut self,
        started: std::time::Instant,
        receipt: AvailabilityReceipt,
    ) -> Result<CutOutcome, CutEngineError> {
        self.install_with_receipt(started, receipt)
    }

    /// The blocks a local proposal of this node would name now; it reserves nothing.
    pub(crate) fn local_proposal_for_test(&self) -> Result<Vec<Hash384>, CutEngineError> {
        let outcome = self.build_local_availability_outcome(0, &|_, _| None)?;
        Ok(outcome
            .descriptors()
            .iter()
            .map(|descriptor| descriptor.block_id())
            .collect())
    }

    /// Whether the last cut came late, which narrows the next local proposal.
    pub(crate) const fn cut_pace_late_for_test(&self) -> bool {
        self.cut_pace.late
    }

    pub(crate) fn set_cut_pace_late_for_test(&mut self, late: bool) {
        self.cut_pace.late = late;
    }
}
