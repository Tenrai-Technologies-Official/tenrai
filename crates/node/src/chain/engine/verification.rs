use super::*;

pub(crate) struct LiveWorkEvidence {
    block_id: Hash384,
    state: tenrai_traidag::ResolvedFinalizedState,
}

impl LiveWorkEvidence {
    pub(crate) fn read(
        chain: &ChainStore,
        header: &tenrai_traidag::WorkHeader,
    ) -> Result<Self, CutEngineError> {
        let current = chain
            .store()
            .try_finalized_state(chain.genesis(), chain.rules())?;
        let block_id = header.block_id();
        let state = CutEngine::checked_evidence_state(
            current,
            RawWorkAdmissionPhase::Availability,
            block_id,
        )?;
        Ok(Self { block_id, state })
    }
}

impl CutEngine {
    /// Runs the anchored authorization gate after structural work verification.
    pub(in crate::chain) fn verify_and_authorize_raw(
        &mut self,
        registration_height: u64,
        header: tenrai_traidag::WorkHeader,
        body: tenrai_traidag::WorkBody,
    ) -> Result<VerifiedRawWork, CutEngineError> {
        self.verify_and_authorize_raw_at(
            RawWorkAdmissionPhase::Registration,
            registration_height,
            header,
            body,
        )
    }

    pub(in crate::chain) fn verify_and_authorize_available_raw(
        &mut self,
        availability_height: u64,
        header: tenrai_traidag::WorkHeader,
        body: tenrai_traidag::WorkBody,
    ) -> Result<VerifiedRawWork, CutEngineError> {
        self.verify_and_authorize_raw_at(
            RawWorkAdmissionPhase::Availability,
            availability_height,
            header,
            body,
        )
    }

    fn verify_and_authorize_raw_at(
        &mut self,
        phase: RawWorkAdmissionPhase,
        height: u64,
        header: tenrai_traidag::WorkHeader,
        body: tenrai_traidag::WorkBody,
    ) -> Result<VerifiedRawWork, CutEngineError> {
        self.ensure_anchor_for_raw_work(height, &header)?;
        let block_id = header.block_id();
        let evidence_state = self.unfinalized_evidence_state(phase, block_id)?;
        let verified = match phase {
            RawWorkAdmissionPhase::Availability => self
                .pool_mut()
                .verify_available_raw_at(height, header, body)?,
            RawWorkAdmissionPhase::Registration => {
                self.pool_mut().verify_raw_at(height, header, body)?
            }
        };
        let snapshot =
            self.raw_work_authorization_snapshot(height, &verified.header, evidence_state)?;
        if let Err(error) = authorize_raw_work(&snapshot, &verified.header, &verified.body) {
            if error.is_invalid() {
                self.reject_raw_work(height, block_id);
            }
            return Err(error.into());
        }
        Ok(verified)
    }

    /// A finalized block leaves the pool once it ran; it must not come back as new work.
    fn unfinalized_evidence_state(
        &self,
        phase: RawWorkAdmissionPhase,
        block_id: Hash384,
    ) -> Result<tenrai_traidag::ResolvedFinalizedState, CutEngineError> {
        let current = self
            .chain
            .store()
            .finalized_state(self.chain.genesis(), self.chain.rules())?;
        Self::checked_evidence_state(current, phase, block_id)
    }

    fn checked_evidence_state(
        current: tenrai_traidag_storage::FinalizedStateView<'_>,
        phase: RawWorkAdmissionPhase,
        block_id: Hash384,
    ) -> Result<tenrai_traidag::ResolvedFinalizedState, CutEngineError> {
        if matches!(phase, RawWorkAdmissionPhase::Availability)
            && BlockStatus::from_root(current.state().block_status_root())
                .record(&current.state_nodes(), block_id)?
                .is_some()
        {
            return Err(WorkPoolError::Duplicate.into());
        }
        Ok(current.resolved())
    }

    fn raw_work_authorization_snapshot(
        &self,
        evaluation_height: u64,
        header: &tenrai_traidag::WorkHeader,
        evidence_state: tenrai_traidag::ResolvedFinalizedState,
    ) -> Result<RawWorkAuthorizationSnapshot, CutEngineError> {
        let anchor = self
            .pool
            .anchors()
            .resolve(header.work_ref(), evaluation_height)?;
        let locator = *self
            .anchor_states
            .get(&anchor.work_ref())
            .ok_or(CutEngineError::UnknownAnchorState)?;
        Ok(RawWorkAuthorizationSnapshot {
            chain: self.chain.clone(),
            anchor,
            locator,
            evidence_state,
            evaluation_height,
            payments: self.payment_checks.clone(),
            warm_ahead: self.warm_ahead.requests(),
        })
    }

    pub(in crate::chain) fn prepare_live_raw_work(
        &mut self,
        head: FinalizedHead,
        availability_height: u64,
        header: tenrai_traidag::WorkHeader,
        body: tenrai_traidag::WorkBody,
    ) -> Result<PreparedRawWorkAdmission, CutEngineError> {
        self.pool()
            .preflight_live_header(availability_height, &header)?;
        self.prepare_raw_work_authorization_at(
            head,
            RawWorkAdmissionPhase::Availability,
            availability_height,
            header,
            body,
        )
    }

    pub(crate) fn try_prepare_live_work(
        &mut self,
        header: &tenrai_traidag::WorkHeader,
        body: &tenrai_traidag::WorkBody,
        evidence: LiveWorkEvidence,
    ) -> Result<PreparedRawWorkAdmission, CutEngineError> {
        let head = self.chain.try_finalized_head()?;
        if head != evidence.state.head() || header.block_id() != evidence.block_id {
            return Err(CutEngineError::LiveWorkAdmissionStale);
        }
        let height = head
            .height()
            .checked_add(1)
            .ok_or(crate::chain::follow::FollowError::Height)?;
        self.pool().preflight_live_header(height, header)?;

        self.try_ensure_anchor_for_raw_work(height, header)?;
        self.prepare_checked_raw_work(
            head,
            RawWorkAdmissionPhase::Availability,
            height,
            header.clone(),
            body.clone(),
            evidence.state,
        )
    }

    /// Read the header's verification context and height.
    pub(crate) fn live_check(
        &self,
        header: &tenrai_traidag::WorkHeader,
    ) -> Result<Option<(u64, LiveCheck)>, CutEngineError> {
        let height = self
            .chain
            .try_finalized_head()?
            .height()
            .checked_add(1)
            .ok_or(crate::chain::follow::FollowError::Height)?;
        Ok(self
            .pool
            .live_check(height, header)?
            .map(|check| (height, check)))
    }

    /// Prepare checked work if its anchor and rules still apply.
    pub(crate) fn prepare_checked_live_work(
        &mut self,
        work: &CheckedLiveWork,
        evidence: LiveWorkEvidence,
    ) -> Result<Option<PreparedRawWorkAdmission>, CutEngineError> {
        let head = self.chain.try_finalized_head()?;
        if head != evidence.state.head() || work.block_id() != evidence.block_id {
            return Err(CutEngineError::LiveWorkAdmissionStale);
        }
        let height = head
            .height()
            .checked_add(1)
            .ok_or(crate::chain::follow::FollowError::Height)?;
        let Some(verified) = self.pool_mut().accept_checked_live(height, work)? else {
            return Ok(None);
        };
        let snapshot =
            self.raw_work_authorization_snapshot(height, &verified.header, evidence.state)?;
        let cache_lease = self.pool().reserve_cache_lease(&verified)?;
        Ok(Some(PreparedRawWorkAdmission {
            snapshot,
            head,
            availability_height: height,
            verified,
            cache_lease,
        }))
    }

    pub(in crate::chain) fn prepare_live_header_at(
        &mut self,
        height: u64,
        header: &tenrai_traidag::WorkHeader,
    ) -> Result<(tenrai_traidag::TenQCache, tenrai_traidag::TenQAnchor), CutEngineError> {
        self.pool().preflight_live_header(height, header)?;
        self.ensure_anchor_for_raw_work(height, header)?;
        Ok(self.pool.prepared_pow_check(header, height)?)
    }

    /// Holds work back from local proposals until the other validators have it; validators
    /// turn it on at start.
    pub(crate) fn settle_work_before_proposals(&mut self) {
        self.settles_work = true;
    }

    /// Notes the work a waiting availability proposal names; returns what the pool lacks.
    pub(crate) fn want_work(
        &mut self,
        height: u64,
        ids: impl IntoIterator<Item = Hash384>,
    ) -> Vec<Hash384> {
        self.pool.want(height, ids)
    }

    fn prepare_raw_work_authorization_at(
        &mut self,
        head: FinalizedHead,
        phase: RawWorkAdmissionPhase,
        height: u64,
        header: tenrai_traidag::WorkHeader,
        body: tenrai_traidag::WorkBody,
    ) -> Result<PreparedRawWorkAdmission, CutEngineError> {
        self.ensure_anchor_for_raw_work(height, &header)?;
        let evidence_state = self.unfinalized_evidence_state(phase, header.block_id())?;
        self.prepare_checked_raw_work(head, phase, height, header, body, evidence_state)
    }

    fn prepare_checked_raw_work(
        &mut self,
        head: FinalizedHead,
        phase: RawWorkAdmissionPhase,
        height: u64,
        header: tenrai_traidag::WorkHeader,
        body: tenrai_traidag::WorkBody,
        evidence_state: tenrai_traidag::ResolvedFinalizedState,
    ) -> Result<PreparedRawWorkAdmission, CutEngineError> {
        let verified = match phase {
            RawWorkAdmissionPhase::Availability => self
                .pool_mut()
                .verify_available_raw_at(height, header, body)?,
            RawWorkAdmissionPhase::Registration => {
                self.pool_mut().verify_raw_at(height, header, body)?
            }
        };
        let snapshot =
            self.raw_work_authorization_snapshot(height, &verified.header, evidence_state)?;
        let cache_lease = self.pool().reserve_cache_lease(&verified)?;
        Ok(PreparedRawWorkAdmission {
            snapshot,
            head,
            availability_height: height,
            verified,
            cache_lease,
        })
    }

    /// The same checks as live work; the transactions are authorized after the lock. Work the
    /// cut registers is checked against the head state its stage was planned on, which is the
    /// state live admission would read; work only admitted still checks its block status.
    pub(in crate::chain) fn prepare_sync_raw_work(
        &mut self,
        head: FinalizedHead,
        state: tenrai_traidag::ResolvedFinalizedState,
        role: CutWorkRole,
        height: u64,
        header: tenrai_traidag::WorkHeader,
        body: tenrai_traidag::WorkBody,
    ) -> Result<PreparedRawWorkAdmission, CutEngineError> {
        match role {
            CutWorkRole::Registration => {
                self.ensure_anchor_for_raw_work(height, &header)?;
                self.prepare_checked_raw_work(
                    head,
                    RawWorkAdmissionPhase::Registration,
                    height,
                    header,
                    body,
                    state,
                )
            }
            CutWorkRole::Availability => self.prepare_raw_work_authorization_at(
                head,
                RawWorkAdmissionPhase::Availability,
                height,
                header,
                body,
            ),
        }
    }

    pub(in crate::chain) fn take_current_authorized_work(
        &mut self,
        admission: AuthorizedRawWorkAdmission,
    ) -> Result<(VerifiedRawWork, CacheLease), CutEngineError> {
        let current = self.chain.finalized_head()?;
        self.take_authorized_work_at(admission, current)
    }

    /// `current` is the head the caller knows to be durable: read from the store, or the head of
    /// a sync stage that still stands, since every install clears the stage first.
    pub(in crate::chain) fn take_authorized_work_at(
        &mut self,
        admission: AuthorizedRawWorkAdmission,
        current: FinalizedHead,
    ) -> Result<(VerifiedRawWork, CacheLease), CutEngineError> {
        let PreparedRawWorkAdmission {
            snapshot,
            head,
            availability_height,
            verified,
            cache_lease,
        } = admission.0;
        if current != head || current.height().checked_add(1) != Some(availability_height) {
            return Err(CutEngineError::LiveWorkAdmissionStale);
        }
        let anchor = self
            .pool
            .anchors()
            .resolve(verified.header.work_ref(), availability_height)
            .map_err(|_| CutEngineError::LiveWorkAdmissionStale)?;
        if anchor != snapshot.anchor
            || self.anchor_states.get(&anchor.work_ref()).copied() != Some(snapshot.locator)
        {
            return Err(CutEngineError::LiveWorkAdmissionStale);
        }
        Ok((verified, cache_lease))
    }

    pub(in crate::chain) fn commit_live_raw_work(
        &mut self,
        admission: AuthorizedRawWorkAdmission,
    ) -> Result<(), CutEngineError> {
        let (verified, _cache_lease) = self.take_current_authorized_work(admission)?;
        self.pool()
            .preflight_live_header(verified.admitted_at_height(), &verified.header)?;
        let evicted = self.pool().plan_live_admission(&verified)?;
        self.pool.give_way(&evicted);
        if !evicted.is_empty() {
            let statuses = self.transaction_status.expire(&evicted, |transaction_id| {
                self.mempool.get(transaction_id).is_some()
            });
            self.publish_transaction_statuses(statuses);
        }
        let block_id = verified.header.block_id();
        let transaction_ids = verified
            .body
            .transactions()
            .iter()
            .map(tenrai_traidag::WireTransaction::transaction_id)
            .collect::<Vec<_>>();
        let parents = verified.body.parents().ids().to_vec();
        let availability_height = verified.admitted_at_height();
        self.pool_mut()
            .hold_verified_batch_prechecked(vec![verified]);
        self.tips.accept(block_id, availability_height, &parents);
        self.mempool.park_template_leases(&transaction_ids);
        self.publish_template_base();
        self.track_received_work(block_id, transaction_ids);
        Ok(())
    }

    pub(crate) fn reject_raw_work(&mut self, height: u64, block_id: Hash384) {
        self.pool_mut().remember_rejection(height, block_id);
    }

    /// The checkpoint a new subscriber starts from, with its live stream.
    pub fn subscribe_events(
        &self,
    ) -> Result<(EventCheckpoint, broadcast::Receiver<NodeEvent>), CutEngineError> {
        Ok((
            checkpoint(self.chain.finalized_head()?),
            self.events.subscribe(),
        ))
    }

    pub(super) fn publish(
        &self,
        head: FinalizedHead,
        registered: u32,
        executed: u32,
        paid: &[PaidWork],
        stake_income: u128,
        paid_stake: &[PaidStake],
    ) {
        let event = NodeEvent::CutFinalized(CutFinalizedEvent {
            api_version: tenrai_client_api::ApiVersion::V1,
            cut: finalized_cut(head),
            registered_work: registered,
            executed_work: executed,
            rewards: paid.iter().map(reward_reference).collect(),
            stake_rewards: Some(tenrai_client_api::AtomAmount::new(stake_income)),
            stake_payouts: paid_stake.iter().map(stake_payout_reference).collect(),
        });
        let _ = self.events.send(event);
    }

    /// The replayable form of a cut this node just certified.
    pub(super) fn payload(
        &self,
        certified: &CertifiedCut,
        produced: &ProducedCut,
        registrations: &[WorkRegistration],
        availability: &AvailabilityPlan,
    ) -> Result<super::super::follow::CutPayload, CutEngineError> {
        let candidate_id = produced.candidate.id();
        let registrations = registrations
            .iter()
            .map(|entry| self.raw_work_for(candidate_id, entry.registered.block_id()))
            .collect::<Result<Vec<_>, CutEngineError>>()?;
        Ok(super::super::follow::CutPayload {
            candidate: certified.candidate(),
            certificate: certified.certificate().clone(),
            parent_precommit_receipt: produced.parent_precommit_receipt.clone(),
            transition_proof: produced.transition_proof.clone(),
            registrations,
            availability_receipt: availability.receipt().clone(),
            availability_admissions: availability
                .admitted
                .iter()
                .map(|work| super::super::follow::RawWorkPayload {
                    header: work.header.clone(),
                    body: work.body.clone(),
                })
                .collect(),
            private: produced.private_items.clone(),
        })
    }

    /// Collects IDs for post-commit mempool removal.
    pub(super) fn executed_transaction_ids(
        &self,
        work_ids: &[Hash384],
    ) -> Result<Vec<Hash384>, CutEngineError> {
        let mut transaction_ids = BTreeSet::new();
        for block_id in work_ids {
            let work = self
                .pool
                .get(*block_id)
                .ok_or(WorkPoolError::MissingArtifact)?;
            transaction_ids.extend(
                work.body
                    .transactions()
                    .iter()
                    .map(tenrai_traidag::WireTransaction::transaction_id),
            );
        }
        Ok(transaction_ids.into_iter().collect())
    }

    /// Finds local mempool inputs displaced by state-changing execution.
    /// The inputs the applied transactions of a cut spend, each with the transaction that spent it.
    pub(super) fn applied_transaction_inputs(
        &self,
        candidate_id: Hash384,
        receipts: &[TransparentWorkReceipt],
    ) -> Result<tenrai_traidag_storage::CutSpenders, CutEngineError> {
        let mut inputs = tenrai_traidag_storage::CutSpenders::new();
        for work in receipts {
            let (_, body) = self.work_parts_for(candidate_id, work.block_id())?;
            if body.transactions().len() != work.receipts().len() {
                return Err(CutEngineError::ExecutionReceiptMismatch);
            }
            for (transaction, receipt) in body.transactions().iter().zip(work.receipts()) {
                if transaction.transaction_id() != receipt.transaction_id() {
                    return Err(CutEngineError::ExecutionReceiptMismatch);
                }
                if receipt.effective_fee().is_some() {
                    let spender = transaction.transaction_id();
                    inputs.extend(
                        transaction
                            .body()
                            .inputs()
                            .iter()
                            .map(|input| (*input, spender)),
                    );
                }
            }
        }
        Ok(inputs)
    }

    pub(in crate::chain) fn track_received_work(
        &mut self,
        block_id: Hash384,
        transaction_ids: Vec<Hash384>,
    ) {
        let statuses = self.transaction_status.receiving(block_id, transaction_ids);
        self.publish_transaction_statuses(statuses);
    }

    pub(super) fn publish_transaction_statuses(
        &mut self,
        statuses: impl IntoIterator<Item = TransactionStatus>,
    ) {
        self.transaction_status_subscriptions.publish(statuses);
        let watched = self
            .transaction_status_subscriptions
            .watched_transaction_ids();
        self.transaction_status
            .discard_unwatched_terminals(&watched);
    }

    /// Retains recent cut IDs for inventory checks.
    pub(super) fn remember(&mut self, height: u64, cut_id: Hash384) {
        if let Some(replaced_id) = self.served_cut_ids.insert(height, cut_id)
            && self.served_cut_heights.get(&replaced_id) == Some(&height)
        {
            self.served_cut_heights.remove(&replaced_id);
        }
        self.served_cut_heights.insert(cut_id, height);
        while self.served_cut_ids.len() > MAX_SERVED_CUTS {
            let Some(oldest) = self.served_cut_ids.keys().next().copied() else {
                break;
            };
            let Some(expired_id) = self.served_cut_ids.remove(&oldest) else {
                continue;
            };
            if self.served_cut_heights.get(&expired_id) == Some(&oldest) {
                self.served_cut_heights.remove(&expired_id);
            }
        }
    }

    /// Whether these cut identifiers are ones this node can still serve.
    pub fn holds_cuts(&self, ids: &[Hash384]) -> Vec<bool> {
        ids.iter()
            .map(|id| self.served_cut_heights.contains_key(id))
            .collect()
    }

    /// Whether these transaction identifiers remain in the local pool.
    pub fn holds_transactions(&self, ids: &[Hash384]) -> Vec<bool> {
        ids.iter()
            .map(|id| self.mempool.get(*id).is_some())
            .collect()
    }

    /// Pooled or already final. A peer a few cuts behind still announces a transaction this
    /// node has confirmed; fetching it again would only fail on its spent inputs.
    pub fn knows_transactions(&self, ids: &[Hash384]) -> Vec<bool> {
        let store = self.chain.store();
        ids.iter()
            .map(|id| {
                self.mempool.get(*id).is_some()
                    || matches!(store.finalized_transaction_location(*id), Ok(Some(_)))
            })
            .collect()
    }

    /// Returns retained work by block ID.
    pub fn retained_work(
        &self,
        block_id: Hash384,
    ) -> Result<Option<super::super::follow::RawWorkPayload>, CutEngineError> {
        if let Some(held) = self.pool.get(block_id) {
            return Ok(Some(super::super::follow::RawWorkPayload {
                header: held.header.clone(),
                body: held.body.clone(),
            }));
        }
        let rules = self.chain.rules();
        if let Some((header, body, _)) = self.chain.store().retained_work(rules, block_id)? {
            return Ok(Some(super::super::follow::RawWorkPayload { header, body }));
        }
        if let Some(record) = self.chain.store().available_work_record(rules, block_id)? {
            return Ok(Some(super::super::follow::RawWorkPayload {
                header: record.header().clone(),
                body: record.body().clone(),
            }));
        }
        Ok(self
            .chain
            .store()
            .historical_available_work(rules, block_id)?
            .map(|(header, body)| super::super::follow::RawWorkPayload { header, body }))
    }

    /// Returns installed cuts from a height.
    pub fn cuts_from(
        &self,
        from_height: u64,
        maximum: usize,
    ) -> Result<Vec<super::super::follow::CutAnnouncement>, CutEngineError> {
        if from_height <= self.chain.sync_history_anchor_floor()? {
            return Ok(Vec::new());
        }
        let rules = self.chain.rules();
        let genesis = self.chain.genesis();
        let mut run = Vec::new();
        let mut height = from_height;
        while run.len() < maximum {
            let Some(retained) = self
                .chain
                .store()
                .servable_historical_cut(genesis, rules, height)?
            else {
                self.chain.note_unservable_history(height)?;
                break;
            };
            run.push(super::super::follow::CutAnnouncement {
                candidate: retained.candidate,
                certificate: retained.certificate,
                parent_precommit_receipt: retained.parent_precommit_receipt,
                transition_proof: retained.transition_proof,
                registrations: retained.registrations,
                availability_receipt: retained.availability_receipt,
                private: retained.private,
            });
            height = height.saturating_add(1);
        }
        Ok(run)
    }

    /// Derives work metadata from the checked incoming state and DAA before durability.
    pub(super) fn prepare_work_anchor(
        &self,
        certified: &CertifiedCut,
        daa: tenrai_traidag::DaaControllerStateRecord,
    ) -> Result<PreparedWorkAnchor, CutEngineError> {
        let rules = self.chain.rules();
        let head = certified.head();
        let state =
            tenrai_traidag::ResolvedFinalizedState::new(rules, head, certified.candidate().state())
                .map_err(FinalizedStateStoreError::from)?;
        let descriptor = derive_finalized_anchor(rules, state, daa)?;
        let successor_daa = tenrai_traidag::entering_daa(rules, state, daa)?;
        let locator = FinalizedStateLocator::new(head.height(), head.cut_id(), head.state_root());
        let upgrade = rules
            .upgrade_at(descriptor.finalized_height().saturating_add(1))
            .map(|upgrade| {
                let profile = upgrade.profile();
                let execution = profile.execution_rules();
                let fit = transaction_fit(execution.work_body(), execution.work_mass())?;
                Ok::<_, CutEngineError>((profile, fit))
            })
            .transpose()?;
        Ok(PreparedWorkAnchor {
            anchor: MiningAnchor {
                descriptor,
                epoch_state_root: state.state().epoch_state_root(),
            },
            locator,
            successor_daa,
            upgrade,
        })
    }

    /// Publishes only in-memory metadata, without a post-commit read or fallible derivation.
    pub(super) fn publish_work_anchor(
        &mut self,
        prepared: PreparedWorkAnchor,
        anchors: tenrai_traidag::FinalizedAnchorIndex,
    ) {
        *self.pool.anchors_mut() = anchors;
        self.anchor_states
            .insert(prepared.anchor.descriptor.work_ref(), prepared.locator);
        self.work_anchor = Some(prepared.anchor);
        if let Some((profile, fit)) = prepared.upgrade {
            self.enter_rules(profile, fit);
        }
    }

    /// Reprices local entries with the upgrade limits checked before the durable write.
    pub(super) fn enter_rules(&mut self, profile: ConsensusProfile, fit: TransactionFit) {
        let execution = profile.execution_rules();
        let payments = PaymentRules::from_execution_rules(execution);
        let ledger = execution.ledger();
        let dropped = self.mempool.enter_rules(fit, |transaction, fee_atoms| {
            let body = transaction.body();
            if payments.signed_ledger_hash(body.protocol_version()) != Some(body.rules_hash()) {
                return None;
            }
            transaction.validate(ledger.transaction_limits()).ok()?;
            let mass = ledger.mass_rules().mass(transaction).ok()?;
            let floor = u128::from(mass).checked_mul(ledger.fee_rules().minimum_fee_per_mass)?;
            (fee_atoms >= floor).then_some(mass)
        });
        let statuses = self
            .transaction_status
            .mempool_evicted(dropped.iter().copied());
        self.publish_transaction_statuses(statuses);
        tracing::info!(
            protocol_version = execution.protocol_version(),
            dropped = dropped.len(),
            "the next cut follows new rules"
        );
    }

    /// Prunes expired, unreferenced anchors.
    pub(super) fn prune_closed_anchors(&mut self, prospective_registration_height: u64) {
        let mut protected = self.pool.retained_work_refs();
        protected.extend(
            self.availability_queue
                .entries()
                .iter()
                .map(|entry| entry.descriptor().work_ref()),
        );
        self.pool
            .anchors_mut()
            .prune_closed_windows_except(prospective_registration_height, &protected);
        let retained = self.pool.anchors().work_refs();
        self.anchor_states
            .retain(|work_ref, _| retained.contains(work_ref));
    }

    /// Fail the next install after the durable write, before updating memory.
    #[cfg(test)]
    pub(crate) fn fail_next_install_after_durable_write_for_test(&mut self) {
        self.fail_after_durable_install = true;
    }

    /// Simulate a sync error after the cut has reached disk.
    #[cfg(test)]
    pub(crate) fn fail_next_install_sync_after_visible_write_for_test(&mut self) {
        self.fail_install_sync = true;
    }

    #[cfg(test)]
    pub(crate) fn keep_state_history_cuts(&mut self, cuts: u64) {
        self.state_history_cuts = Some(cuts);
    }

    /// The keys a test node signs with, for the committee after a change.
    #[cfg(test)]
    pub(crate) fn replace_seats_for_test(&mut self, seats: Vec<CommitteeSeat>) {
        self.seats = seats;
    }

    /// Lets the store drop old state that no kept anchor, no anchor new work may still name and
    /// no reader within the history window needs.
    pub(super) fn retain_state_history(&self, head: FinalizedHead) {
        let next = head.height().saturating_add(1);
        let interval = self
            .chain
            .rules()
            .at(next)
            .operating_work()
            .rate()
            .target_cut_interval_millis();
        // The windows are durations, so faster networks keep more cuts.
        let cuts = |span: Duration| {
            span.as_millis()
                .checked_div(u128::from(interval))
                .map_or(u64::MAX, |cuts| u64::try_from(cuts).unwrap_or(u64::MAX))
        };
        let window = cuts(STATE_HISTORY_WINDOW);
        #[cfg(test)]
        let window = self.state_history_cuts.unwrap_or(window);
        let anchors = self
            .anchor_states
            .values()
            .map(|locator| locator.height())
            .min()
            .unwrap_or(head.height());
        let floor = head
            .height()
            .saturating_sub(window)
            .min(next.saturating_sub(REGISTRATION_WINDOW_HEIGHTS))
            .min(anchors);
        // The latest epoch-end package needs the older cuts eligible as work anchors.
        // Keep them until the package reads them or the epoch end is released.
        let anchors_read = self.chain.store().package_anchors_read();
        let floor =
            crate::chain::snapshot_bridges::newest_bridge_target(self.chain.rules(), head.height())
                .filter(|end| *end >= floor && anchors_read < *end)
                .map_or(floor, |end| {
                    floor.min(
                        end.saturating_add(1)
                            .saturating_sub(REGISTRATION_WINDOW_HEIGHTS)
                            .max(1),
                    )
                });
        let holds_from = head
            .height()
            .saturating_sub(window.saturating_add(cuts(ADDRESS_INDEX_STATE_HOLD)));
        self.chain
            .store()
            .retain_state_history_from(floor, holds_from);
    }
}
