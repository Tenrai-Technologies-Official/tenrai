use super::*;

impl CutEngine {
    pub fn new(chain: ChainStore, seats: Vec<CommitteeSeat>) -> Result<Self, CutEngineError> {
        let rules = chain.rules();
        let served = Arc::new(super::super::served::ServedIndex::default());
        // Attach the index before restoring the pool so replay repopulates it.
        let mut pool = WorkPool::new(rules)?;
        pool.serve_into(Arc::clone(&served));
        let queue = restore_queue(&chain)?;
        let availability_queue = restore_availability_queue(&chain)?;
        let widest = rules.widest();
        let largest_body = widest.execution_rules().work_body();
        let template_window = template_window_capacity(
            widest.operating_work(),
            largest_body.max_transactions,
            largest_body.max_body_bytes,
            widest.execution_rules().work_mass().max_payload_mass,
        )?;
        let pooled = pool_capacity(widest.operating_work(), template_window)?;
        let initial_head = chain.finalized_head()?;
        let next = rules
            .at(initial_head.height().saturating_add(1))
            .execution_rules();
        let mut engine = Self {
            chain,
            pool,
            queue,
            availability_queue,
            mempool: Mempool::new(
                pooled.entries,
                pooled.wire_bytes,
                pooled.mass,
                transaction_fit(next.work_body(), next.work_mass())?,
            ),
            transaction_status: TransactionStatusTracker::default(),
            displaced_transactions: Vec::new(),
            transaction_status_subscriptions: TransactionStatusSubscriptions::default(),
            seats,
            events: broadcast::channel(EVENT_CHANNEL_CAPACITY).0,
            anchor_states: BTreeMap::new(),
            served_cut_ids: BTreeMap::new(),
            served_cut_heights: HashMap::new(),
            work_anchor: None,
            staged_cut: None,
            tips: super::super::tips::WorkTips::default(),
            settles_work: false,
            cut_pace: CutPace::default(),
            prefixes: Arc::default(),
            admission_contexts: super::super::transaction_admission::AdmissionContexts::default(),
            payment_checks: super::super::payment_checks::PaymentChecks::default(),
            warm_ahead: Arc::new(super::warm_ahead::WarmAhead::start()),
            stake_payout_cache: StakePayoutCache::default(),
            served,
            private: super::super::private_stage::PrivateStage::new(initial_head)?,
            #[cfg(test)]
            state_history_cuts: None,
            #[cfg(test)]
            fail_after_durable_install: false,
            #[cfg(test)]
            fail_install_sync: false,
        };
        engine.mempool.serve_into(Arc::clone(&engine.served));
        engine.pool.carry_into(engine.mempool.template_book());
        engine.restore_anchors()?;
        engine.restore_queued_work()?;
        engine.restore_available_work()?;
        engine.restore_voted_work()?;
        engine.publish_template_base();
        Ok(engine)
    }

    /// The pool's blocks and the mempool's transactions, readable without this engine's lock.
    pub(crate) fn served(&self) -> Arc<super::super::served::ServedIndex> {
        Arc::clone(&self.served)
    }

    /// Recheck locally stored work this validator voted available for at the open height.
    /// Missing blocks can be fetched from peers when a proposal needs them.
    fn restore_voted_work(&mut self) -> Result<(), CutEngineError> {
        let head = self.chain.finalized_head()?;
        let height = head
            .height()
            .checked_add(1)
            .ok_or(super::super::follow::FollowError::Height)?;
        self.chain.store().keep_only_voted_work(height)?;
        let limits = self.chain.rules().at(height).execution_rules().work_body();
        let works = match self.chain.store().voted_work(height, limits) {
            Ok(works) => works,
            Err(error) => {
                tracing::error!(
                    height,
                    %error,
                    "work kept for availability votes cannot be read; the open height needs it from peers"
                );
                return Ok(());
            }
        };
        let mut restored = 0_usize;
        for (header, body) in works {
            let block_id = header.block_id();
            if self.pool.get(block_id).is_some() {
                continue;
            }
            match self.readmit_voted_work(head, height, header, body) {
                Ok(()) => restored += 1,
                Err(error) => tracing::error!(
                    height,
                    block = %block_id.to_hex(),
                    %error,
                    "work kept for an availability vote fails its checks again; the open height needs it from peers"
                ),
            }
        }
        if restored > 0 {
            tracing::info!(
                height,
                blocks = restored,
                "work kept for availability votes is back in the pool"
            );
        }
        self.restore_voted_private_items(height);
        Ok(())
    }

    /// Brings back the private items this validator's finality votes kept at the open height,
    /// with every check of an item a peer sends: a cut a quorum voted for finishes only with them.
    fn restore_voted_private_items(&self, height: u64) {
        let items = match self.chain.store().voted_private_items(height) {
            Ok(items) => items,
            Err(error) => {
                tracing::error!(
                    height,
                    %error,
                    "private items kept for votes cannot be read; the open height needs them from peers"
                );
                return;
            }
        };
        let mut restored = 0_usize;
        for (id, bytes) in items {
            match self.admit_private_item(id, &bytes) {
                super::super::private_stage::PrivateItemAdmission::Admitted => restored += 1,
                admission => tracing::error!(
                    height,
                    item = ?id,
                    ?admission,
                    "a private item kept for a vote is not taken again; the open height needs it from peers"
                ),
            }
        }
        if restored > 0 {
            tracing::info!(
                height,
                items = restored,
                "private items kept for votes are back in the pool"
            );
        }
    }

    fn readmit_voted_work(
        &mut self,
        head: FinalizedHead,
        height: u64,
        header: tenrai_traidag::WorkHeader,
        body: tenrai_traidag::WorkBody,
    ) -> Result<(), CutEngineError> {
        let prepared = self.prepare_live_raw_work(head, height, header, body)?;
        let authorized = prepared.authorize()?;
        self.commit_live_raw_work(authorized)
    }

    /// The work an availability vote vouches for, to keep with the vote.
    pub(crate) fn voted_work(
        &self,
        block_ids: &[Hash384],
    ) -> Result<Vec<(tenrai_traidag::WorkHeader, tenrai_traidag::WorkBody)>, CutEngineError> {
        block_ids
            .iter()
            .map(|block_id| {
                let work = self
                    .pool
                    .get(*block_id)
                    .ok_or(WorkPoolError::MissingArtifact)?;
                Ok((work.header.clone(), work.body.clone()))
            })
            .collect()
    }

    fn restore_queued_work(&mut self) -> Result<(), CutEngineError> {
        let rules = self.chain.rules();
        let queued = self.queue.entries().to_vec();
        let mut tracked = Vec::with_capacity(queued.len());

        for entry in &queued {
            let expected = entry.registered();
            let descriptor = self.restore_anchor_at(expected.anchor_height())?.descriptor;
            if descriptor.work_ref() != expected.work_ref() {
                return Err(CutEngineError::RetainedRegistrationMismatch);
            }
        }

        let mut registrations = Vec::with_capacity(queued.len());
        for entry in queued {
            let expected = entry.registered();
            let block_id = expected.block_id();
            let registration_height = entry.registration_height();
            let Some((header, body, retained_height)) =
                self.chain.store().retained_work(rules, block_id)?
            else {
                return Err(CutEngineError::Pool(WorkPoolError::MissingArtifact));
            };
            if retained_height != registration_height {
                return Err(CutEngineError::RetainedRegistrationHeightMismatch);
            }
            let block_id = header.block_id();
            self.pool
                .preflight_live_header(registration_height, &header)?;
            let verified = self.verify_and_authorize_raw(registration_height, header, body)?;
            self.pool
                .can_hold_verified_batch(std::slice::from_ref(&verified))?;
            let transaction_ids = verified
                .body
                .transactions()
                .iter()
                .map(WireTransaction::transaction_id)
                .collect::<Vec<_>>();
            self.pool.hold_verified_batch_prechecked(vec![verified]);
            let registration = self.pool.registration_for(block_id, registration_height)?;
            if registration.registered != expected {
                return Err(CutEngineError::RetainedRegistrationMismatch);
            }
            tracked.push((
                self.registered_cut_at(registration_height)?,
                block_id,
                transaction_ids,
            ));
            registrations.push(registration);
        }
        self.pool.mark_registered(&registrations);
        for (cut, block_id, transaction_ids) in tracked {
            let _ = self
                .transaction_status
                .registered(cut, [(block_id, transaction_ids)]);
        }
        Ok(())
    }

    /// Restores raw bodies that remain referenced by the certified availability queue.
    fn restore_available_work(&mut self) -> Result<(), CutEngineError> {
        let rules = self.chain.rules();
        let entries = self.availability_queue.entries().to_vec();
        let mut restored = Vec::with_capacity(entries.len());
        let mut tracked = Vec::with_capacity(entries.len());

        for entry in entries {
            let block_id = entry.descriptor().block_id();
            if self.pool.get(block_id).is_some() {
                return Err(WorkPoolError::Duplicate.into());
            }
            self.restore_anchor_at(entry.descriptor().anchor_height())?;
            let Some(record) = self.chain.store().available_work_record(rules, block_id)? else {
                return Err(WorkPoolError::MissingArtifact.into());
            };
            if record.entry() != entry {
                return Err(CutEngineError::AvailabilityArtifactMismatch { block_id });
            }
            let anchor = self
                .pool
                .anchors()
                .resolve(record.header().work_ref(), entry.available_at_height())?;
            if anchor.work_ref() != entry.descriptor().work_ref()
                || anchor.finalized_height() != entry.descriptor().anchor_height()
                || anchor.registration_profile_id() != entry.descriptor().registration_profile_id()
            {
                return Err(CutEngineError::AvailabilityArtifactMismatch { block_id });
            }
            let verified = self.verify_and_authorize_available_raw(
                entry.available_at_height(),
                record.header().clone(),
                record.body().clone(),
            )?;
            tracked.push((
                block_id,
                verified
                    .body
                    .transactions()
                    .iter()
                    .map(WireTransaction::transaction_id)
                    .collect(),
            ));
            restored.push(verified);
        }

        self.pool.can_hold_verified_batch(&restored)?;
        self.pool.hold_verified_batch_prechecked(restored);
        self.pool.mark_available(
            self.availability_queue
                .entries()
                .iter()
                .map(|entry| entry.descriptor().block_id()),
        )?;
        let _ = self.transaction_status.receiving_work(tracked);
        Ok(())
    }

    fn registered_cut_at(&self, height: u64) -> Result<FinalizedCut, CutEngineError> {
        let rules = self.chain.rules();
        let genesis = self.chain.genesis();
        let Some(cut) = self.chain.store().historical_cut(genesis, rules, height)? else {
            return Err(CutEngineError::QueuedRegistrationCutMissing);
        };
        Ok(finalized_cut(FinalizedHead::from_candidate(cut.candidate)))
    }

    /// Restores the current anchor from storage.
    fn restore_anchors(&mut self) -> Result<(), CutEngineError> {
        let head = self.chain.finalized_head()?;
        if head.height() == 0 {
            return Ok(());
        }

        self.work_anchor = Some(self.restore_anchor_at(head.height())?);
        Ok(())
    }

    /// Restores one anchor required by active work or a durable queue entry.
    fn restore_anchor_at(&mut self, height: u64) -> Result<MiningAnchor, CutEngineError> {
        let rules = self.chain.rules();
        let genesis = self.chain.genesis();
        let store = self.chain.store();
        let (historical, descriptor) = store.finalized_anchor_at(genesis, rules, height)?;
        let locator = FinalizedStateLocator::new(
            historical.head().height(),
            historical.head().cut_id(),
            historical.head().state_root(),
        );
        self.pool
            .anchors_mut()
            .restore(historical.head(), descriptor)?;
        self.anchor_states.insert(descriptor.work_ref(), locator);
        Ok(MiningAnchor {
            descriptor,
            epoch_state_root: historical.state().epoch_state_root(),
        })
    }

    fn restore_anchor_by_work_ref(
        &mut self,
        work_ref: Hash384,
        registration_height: u64,
        nonblocking: bool,
    ) -> Result<bool, CutEngineError> {
        if self.anchor_states.contains_key(&work_ref) {
            return Ok(true);
        }

        let rules = self.chain.rules();
        let genesis = self.chain.genesis();
        let store = self.chain.store();
        let anchor = if nonblocking {
            store.try_finalized_anchor_by_work_ref(genesis, rules, work_ref)?
        } else {
            store.finalized_anchor_by_work_ref(genesis, rules, work_ref)?
        };
        let Some((historical, descriptor)) = anchor else {
            return Ok(false);
        };
        self.pool
            .anchors()
            .resolve_descriptor(descriptor, registration_height)?;
        let locator = FinalizedStateLocator::new(
            historical.head().height(),
            historical.head().cut_id(),
            historical.head().state_root(),
        );
        self.pool
            .anchors_mut()
            .restore(historical.head(), descriptor)?;
        self.anchor_states.insert(descriptor.work_ref(), locator);
        Ok(true)
    }

    pub(super) fn ensure_anchor_for_raw_work(
        &mut self,
        registration_height: u64,
        header: &tenrai_traidag::WorkHeader,
    ) -> Result<(), CutEngineError> {
        self.restore_anchor_by_work_ref(header.work_ref(), registration_height, false)?;
        Ok(())
    }

    pub(super) fn try_ensure_anchor_for_raw_work(
        &mut self,
        registration_height: u64,
        header: &tenrai_traidag::WorkHeader,
    ) -> Result<(), CutEngineError> {
        self.restore_anchor_by_work_ref(header.work_ref(), registration_height, true)?;
        Ok(())
    }

    pub const fn chain(&self) -> &ChainStore {
        &self.chain
    }

    /// Returns the exact committee that certifies the next cut.
    pub(crate) fn successor_committee(&self) -> Result<ActiveCommittee, CutEngineError> {
        let rules = self.chain.rules();
        let view = self
            .chain
            .store()
            .finalized_state(self.chain.genesis(), rules)?;
        Ok(view.successor_committee()?)
    }

    /// Builds the local round from the finalized predecessor.
    pub(crate) fn finality_round(
        &self,
        seat: &mut CommitteeSeat,
        limits: RoundLimits,
    ) -> Result<RoundState, CutEngineError> {
        let rules = self.chain.rules();
        let view = self
            .chain
            .store()
            .finalized_state(self.chain.genesis(), rules)?;
        let head = view.head();
        let height = head
            .height()
            .checked_add(1)
            .ok_or(super::super::follow::FollowError::Height)?;
        let committee = view.successor_committee()?;
        seat.rebind(&committee)?;

        let priority = if rules
            .at(height)
            .epoch_rules()
            .is_epoch_activation_boundary(height)
        {
            ProposerPriorityState::for_activated_committee(&committee)?
        } else {
            let priority = view.proposer_priority_state()?;
            priority.validate_against(&committee)?;
            priority
        };

        Ok(RoundState::new(
            RoundContext::new(
                head.chain_id(),
                self.chain().rules().id_at(height).protocol_version,
                height,
            ),
            committee,
            priority,
            seat.signer_index,
            limits,
        )?)
    }

    /// Verifies a certified cut that targets finalized history.
    pub(crate) fn verify_historical_cut(
        &self,
        candidate: &tenrai_traidag::CutCandidate,
        certificate: &Certificate,
        availability_receipt: &AvailabilityReceipt,
        transition_proof: &CutTransitionProof,
        parent_precommit_receipt: &ParentPrecommitReceipt,
    ) -> Result<Option<RawCertifiedCutRecord>, CutEngineError> {
        let height = candidate.commitment().height();
        if height == 0 {
            return Err(super::super::follow::FollowError::Height.into());
        }

        let chain = self.chain();
        let rules = chain.rules();
        let genesis = chain.genesis();
        let head = chain.finalized_head()?;
        if height > head.height() {
            return Err(super::super::follow::FollowError::Height.into());
        }

        let store = chain.store();
        let stored_id = store
            .cut_id_at_height(height)?
            .ok_or(CutEngineError::UnknownAnchorState)?;
        let commitment = candidate.commitment();
        if commitment.parent_precommit_receipt_id() != parent_precommit_receipt.id() {
            return Err(super::super::follow::FollowError::ParentPrecommitReceiptMismatch.into());
        }
        if commitment.availability_certificate_id() == Hash384::ZERO
            || commitment.availability_certificate_id() != availability_receipt.certificate_id()
        {
            return Err(CutEngineError::AvailabilityReceiptCertificateMismatch);
        }
        if stored_id == candidate.id() {
            return Ok(None);
        }

        let predecessor_height = height
            .checked_sub(1)
            .ok_or(super::super::follow::FollowError::Height)?;
        let predecessor_locator = store
            .finalized_locator_at(genesis, rules, predecessor_height)?
            .ok_or(CutEngineError::UnknownAnchorState)?;
        let predecessor_view = store.finalized_state_at(genesis, rules, predecessor_locator)?;
        let predecessor = predecessor_view.resolved();
        let committee = predecessor_view.successor_committee()?;
        let target_rules = rules.id_at(height);
        let expected_receipt_context = AvailabilityOutcomeContext::new(
            predecessor.head().chain_id(),
            target_rules.protocol_version,
            target_rules.params_hash,
            predecessor.head().height(),
            predecessor.head().cut_id(),
            predecessor.head().state_root(),
            predecessor.state().availability_queue_root(),
            committee.validator_set_id(),
            height,
        );
        if availability_receipt.outcome().context() != expected_receipt_context {
            return Err(CutEngineError::AvailabilityReceiptContextMismatch);
        }
        let outcome = AvailabilityOutcome::new(
            expected_receipt_context,
            availability_receipt.outcome().descriptors().to_vec(),
            rules.at(height).availability_batch_limits(),
        )?;
        if &outcome != availability_receipt.outcome() {
            return Err(CutEngineError::AvailabilityReceiptOutcomeMismatch);
        }
        availability_receipt.verify(&committee)?;
        let resolver =
            RocksEpochSnapshotResolver::new(store, rules, genesis, chain.genesis_state())?;
        ConsensusCutVerifier::new(rules, genesis)?.verify(
            *candidate,
            certificate.clone(),
            transition_proof,
            predecessor,
            &resolver,
        )?;
        Ok(Some(RawCertifiedCutRecord::new(
            *candidate,
            certificate.clone(),
            availability_receipt.clone(),
            transition_proof.clone(),
            parent_precommit_receipt.clone(),
        )?))
    }

    /// Records a verified historical finality conflict.
    pub(crate) fn record_verified_finality_conflict(
        &self,
        record: &RawCertifiedCutRecord,
    ) -> Result<u64, CutEngineError> {
        let chain = self.chain();
        let rules = chain.rules();
        match chain.store().record_verified_finality_conflict(
            chain.genesis(),
            rules,
            record,
            CertifiedCutInstallLimits::for_rules(rules)?,
        ) {
            Err(CertifiedCutInstallError::FinalityConflict { height }) => Ok(height),
            Err(error) => Err(error.into()),
            Ok(()) => Err(CutEngineError::FinalityConflictNotHalted),
        }
    }
}
