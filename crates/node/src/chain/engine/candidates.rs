use super::*;

impl CutEngine {
    /// Binds a quorum certificate to the candidate it certified.
    pub(crate) fn prepare_certified_candidate(
        &self,
        build: CutCandidateBuild,
        certificate: Certificate,
    ) -> Result<PreparedCut, CutEngineError> {
        if self.chain.finalized_head()? != build.predecessor {
            return Err(CutEngineError::HeadMoved);
        }
        self.prepare_install(
            build.produced,
            certificate,
            build.registrations,
            build.availability,
            None,
        )
    }

    /// Rebuilds a proposal candidate from locally held work without entering finality.
    pub(crate) fn prepare_proposal_candidate(
        &self,
        envelope: ProposalEnvelope,
    ) -> Result<PreparedProposalCandidate, CutEngineError> {
        let _purpose = tenrai_traidag::read_purpose::enter_read_purpose(
            tenrai_traidag::read_purpose::ReadPurpose::ProposalCheck,
        );
        let _reading = self.chain.store().reading_for_a_cut();
        #[cfg(test)]
        PROPOSAL_RUNS.with(|runs| runs.set(runs.get() + 1));
        #[cfg(test)]
        super::wait_while_replays_held(envelope.candidate().id());
        let mut timing =
            tracing::enabled!(target: "tenrai_node::cut_profile", tracing::Level::DEBUG)
                .then(|| StepClock::new(std::time::Instant::now()));
        let registration_height = self.validate_follow_context(&envelope.candidate())?;
        let predecessor = self.chain.finalized_head()?;
        if let Some(timing) = &mut timing {
            timing.done("predecessor");
        }
        let availability =
            self.build_proposal_availability_plan(envelope.availability_receipt())?;
        if let Some(timing) = &mut timing {
            timing.done("availability");
        }
        self.verify_proposal_transition(&envelope)?;
        if let Some(timing) = &mut timing {
            timing.done("transition_proof");
        }
        let mut announced = envelope.registration_ids().to_vec();
        announced.sort_unstable();
        let mut selected = availability
            .transition
            .selected()
            .iter()
            .map(|entry| entry.descriptor().block_id())
            .collect::<Vec<_>>();
        selected.sort_unstable();
        if announced != selected {
            return Err(CutEngineError::AvailabilityRegistrationMismatch);
        }
        let registrations =
            self.registrations_from_availability(&availability.transition, registration_height)?;
        let registrations = self.validate_candidate_registrations(
            &envelope.candidate(),
            registration_height,
            registrations,
        )?;
        if let Some(timing) = &mut timing {
            timing.done("registrations");
        }
        let produced = self.build_cut(
            &registrations,
            &availability,
            envelope.transition().clone(),
            envelope.parent_precommit_receipt().clone(),
            super::super::private_stage::PrivateChoice::Named(envelope.private()),
        )?;
        if produced.candidate != envelope.candidate() {
            return Err(super::super::follow::FollowError::CommitmentMismatch.into());
        }
        if self.chain.finalized_head()? != predecessor {
            return Err(CutEngineError::HeadMoved);
        }
        if let Some(mut timing) = timing {
            timing.done("replay");
            tracing::debug!(target: "tenrai_node::cut_profile",
                height = registration_height, phases_ms = %timing.report(),
                "cut proposal replay phases");
        }
        Ok(PreparedProposalCandidate {
            predecessor,
            envelope,
            produced,
            registrations,
            availability,
        })
    }

    fn verify_proposal_transition(
        &self,
        envelope: &ProposalEnvelope,
    ) -> Result<(), CutEngineError> {
        let chain = self.chain();
        let rules = chain.rules();
        let genesis = chain.genesis();
        let store = chain.store();
        let predecessor = store.finalized_state(genesis, rules)?.resolved();
        let resolver =
            RocksEpochSnapshotResolver::new(store, rules, genesis, chain.genesis_state())?;
        ConsensusCutVerifier::new(rules, genesis)?.verify_proposal_candidate(
            envelope.candidate(),
            envelope.transition(),
            predecessor,
            &resolver,
        )?;
        Ok(())
    }

    /// Rechecks a certified proposal before it can change finalized state. Availability records
    /// the store checked ahead serve only this candidate.
    pub(crate) fn prepare_certified_proposal_candidate(
        &self,
        prepared: PreparedProposalCandidate,
        certificate: Certificate,
        prechecked: Option<PrecheckedAvailability>,
    ) -> Result<PreparedCut, CutEngineError> {
        if self.chain.finalized_head()? != prepared.predecessor {
            return Err(CutEngineError::HeadMoved);
        }
        self.prepare_install(
            prepared.produced,
            certificate,
            prepared.registrations,
            prepared.availability,
            prechecked,
        )
    }

    /// Checks that a retained proposal can still resolve its work before its state is installed.
    pub(crate) fn ensure_prepared_proposal_artifacts(
        &self,
        prepared: &PreparedProposalCandidate,
    ) -> Result<(), CutEngineError> {
        let candidate_id = prepared.candidate().id();
        let mut block_ids = BTreeSet::new();
        block_ids.extend(prepared.produced.work_ids.iter().copied());
        block_ids.extend(
            prepared
                .registrations
                .iter()
                .map(|registration| registration.registered.block_id()),
        );
        block_ids.extend(prepared.availability.admission_ids());
        for block_id in block_ids {
            self.work_parts_for(candidate_id, block_id)?;
        }
        Ok(())
    }

    /// Installs a candidate, unless the head moved while it was being built.
    pub fn install_candidate(
        &mut self,
        candidate: PreparedCut,
    ) -> Result<CutOutcome, CutEngineError> {
        self.commit_install(candidate)
    }

    pub(crate) fn install_candidate_before_voted_work_retirement(
        &mut self,
        candidate: PreparedCut,
        retire_through: &mut Option<u64>,
    ) -> Result<CutOutcome, CutEngineError> {
        self.commit_install_with(candidate, |_, height| *retire_through = Some(height))
    }

    pub(crate) fn retire_voted_work(store: &TraiDagStore, height: u64) {
        if let Err(error) = store.prune_voted_work(height) {
            tracing::warn!(height, %error, "work kept for earlier availability votes stays until the next start");
        }
    }

    /// Computes the next finalized cut.
    pub(in crate::chain) fn build_cut(
        &self,
        registrations: &[WorkRegistration],
        availability: &AvailabilityPlan,
        transition_proof: CutTransitionProof,
        parent_precommit_receipt: ParentPrecommitReceipt,
        private_choice: super::super::private_stage::PrivateChoice<'_>,
    ) -> Result<ProducedCut, CutEngineError> {
        let mut timing =
            tracing::enabled!(target: "tenrai_node::cut_profile", tracing::Level::DEBUG)
                .then(|| StepClock::new(std::time::Instant::now()));
        let rules = self.chain.rules();
        let genesis = self.chain.genesis();
        let store = self.chain.store();

        let view = store.finalized_state(genesis, rules)?;
        let predecessor = view.resolved();
        let outgoing_committee = view.active_committee()?;
        let incoming_committee = view.successor_committee()?;
        let epoch_state = EpochState::from_root(view.state().epoch_state_root());
        let stake = PosState::from_roots(
            view.state().validator_registry_root(),
            view.state().stake_state_root(),
            view.state().pending_exit_root(),
        )?;
        let evaluation_height = view
            .head()
            .height()
            .checked_add(1)
            .ok_or(super::super::follow::FollowError::Height)?;
        if let Some(timing) = &mut timing {
            timing.done("predecessor");
        }
        let stake_payouts = self.stake_payouts(evaluation_height)?;
        if let Some(timing) = &mut timing {
            timing.done("stake_payouts");
        }
        let executed = self.executed_prefix(predecessor, &epoch_state, &stake)?;
        if let Some(timing) = &mut timing {
            timing.done("execution_prefix");
        }
        super::warm_paths::warm_registered_blocks(
            &view.state_nodes(),
            view.state(),
            registrations
                .iter()
                .map(|entry| entry.registered.block_id())
                .collect(),
        );

        if let Some(timing) = &mut timing {
            timing.done("warm_registrations");
        }
        let started = std::time::Instant::now();
        let nodes = view.state_nodes();
        let reader = timed_reader::TimedReader::new(&nodes);
        // Select the oldest pooled statements under active private rules.
        // Keep the pool locked while the cut borrows its entries.
        let private_rules = rules
            .at(evaluation_height)
            .tsp2_parameters()
            .private_profile();
        let private_state = match private_rules {
            Some(_) => view.tsp2_state()?,
            None => None,
        };
        let private_pool = self.private.lock();
        if let Some(timing) = &mut timing {
            timing.done("private_state_and_lock");
        }
        let private = match private_rules {
            Some(_) => Some(super::super::private_stage::private_cut_inputs(
                &private_pool,
                private_state.as_ref(),
                evaluation_height,
                rules.id_at(evaluation_height),
                tenrai_traidag::PaymentRules::from_execution_rules(
                    rules.at(evaluation_height).execution_rules(),
                ),
                &executed,
                &reader,
                private_choice,
            )?),
            None if private_choice.names_items() => return Err(CutEngineError::PrivateInactive),
            None => None,
        };
        if let Some(timing) = &mut timing {
            timing.done("private_inputs");
        }
        let inputs = CutInputs {
            rules,
            predecessor,
            predecessor_daa: view.daa_record()?,
            predecessor_emission: view.emission_record()?,
            predecessor_accounting: view.emission_accounting_record()?,
            predecessor_settlement: view.settlement_record()?,
            stake_payouts: stake_payouts.clone(),
            predecessor_epoch_state: epoch_state,
            predecessor_stake: stake,
            predecessor_priority: view.proposer_priority_state()?,
            outgoing_committee: &outgoing_committee,
            incoming_committee: &incoming_committee,
            transition_proof,
            parent_precommit_receipt,
            queue: &self.queue,
            predecessor_availability_queue: &self.availability_queue,
            availability_admitted: availability.transition.admitted(),
            availability_queue: availability.transition.post_queue(),
            availability_outcome_id: availability.outcome_id(),
            availability_certificate_id: availability.certificate_id(),
            anchors: self.pool.anchors(),
            execution: PrefixExecution::Executed(&executed),
            registrations: registrations.to_vec(),
            private,
            reader: &reader,
        };
        let mut observe = timing.as_mut().map(|timing| {
            timing.done("producer_inputs");
            |phase| timing.done(phase)
        });
        let produced = produce_cut_observed(
            inputs,
            observe
                .as_mut()
                .map(|trace| trace as &mut dyn FnMut(&'static str)),
        )?;
        drop(private_pool);
        let took = started.elapsed();
        if let Some(mut timing) = timing {
            timing.done("produce_finish");
            tracing::debug!(target: "tenrai_node::cut_profile",
                height = evaluation_height, phases_ms = %timing.report(),
                reads = reader.reads(), read_millis = reader.waited().as_millis(),
                storage_reads = reader.storage_reads(),
                storage_millis = reader.storage_waited().as_millis(),
                slow_reads = reader.slow_reads(),
                "cut transition phases");
        }
        if took >= SLOW_CUT_BUILD {
            tracing::debug!(
                height = evaluation_height,
                reads = reader.reads(),
                read_millis = reader.waited().as_millis(),
                storage_reads = reader.storage_reads(),
                storage_millis = reader.storage_waited().as_millis(),
                slow_reads = reader.slow_reads(),
                millis = took.as_millis(),
                "cut transition was slow"
            );
        }
        Ok(produced)
    }

    pub(crate) fn handoff_descriptor(&self) -> Result<Option<HandoffDescriptor>, CutEngineError> {
        let rules = self.chain.rules();
        let view = self
            .chain
            .store()
            .finalized_state(self.chain.genesis(), rules)?;
        let predecessor = view.head();
        let height = predecessor
            .height()
            .checked_add(1)
            .ok_or(super::super::follow::FollowError::Height)?;
        let epochs = rules.at(height).epoch_rules();
        if !epochs.is_epoch_activation_boundary(height) {
            return Ok(None);
        }
        // Bind the descriptor to the incoming cut's rules.
        let incoming_rules = rules.id_at(height);

        let outgoing = view.active_committee()?;
        let incoming = view.successor_committee()?;
        let descriptor = HandoffDescriptor::new(
            predecessor.chain_id(),
            incoming_rules.protocol_version,
            epochs.epoch_at_finalized_height(predecessor.height()),
            epochs.epoch_at_finalized_height(height),
            predecessor.height(),
            predecessor.cut_id(),
            view.state().queue_root(),
            view.state().availability_queue_root(),
            outgoing.validator_set_id(),
            incoming.validator_set_id(),
            incoming_rules.params_hash,
        )?;
        Ok(Some(descriptor))
    }

    /// The ordinary transition; tests build on copies that hold no seat to sign a handoff.
    #[cfg(test)]
    pub(crate) fn next_transition_proof(&self) -> Result<CutTransitionProof, CutEngineError> {
        if self.handoff_descriptor()?.is_some() {
            return Err(CutEngineError::HandoffRequired);
        }
        Ok(CutTransitionProof::ordinary())
    }

    /// Validates a cut before installation.
    pub(in crate::chain) fn prepare_install(
        &self,
        produced: ProducedCut,
        certificate: Certificate,
        registrations: Vec<WorkRegistration>,
        availability: AvailabilityPlan,
        prechecked: Option<PrecheckedAvailability>,
    ) -> Result<PreparedCut, CutEngineError> {
        let mut steps = StepClock::new(std::time::Instant::now());
        let predecessor_head = self.chain.finalized_head()?;
        let rules = self.chain.rules();
        let genesis = self.chain.genesis();
        let store = self.chain.store();
        let predecessor = store.finalized_state(genesis, rules)?.resolved();
        let resolver =
            RocksEpochSnapshotResolver::new(store, rules, genesis, self.chain.genesis_state())?;
        steps.done("predecessor");
        let transition_proof = produced.transition_proof.clone();
        let certified = ConsensusCutVerifier::new(rules, genesis)?.verify(
            produced.candidate,
            certificate,
            &transition_proof,
            predecessor,
            &resolver,
        )?;
        steps.done("certificate");

        let head = certified.head();
        let parent_precommit_receipt = produced.parent_precommit_receipt.clone();
        let paid = produced.paid.clone();
        let stake_income = produced.stake_income;
        let paid_stake = produced.paid_stake.clone();
        let fees = produced.fees.clone();
        let execution_receipts = produced.execution_receipts.clone();
        let certified_for_anchor = certified.clone();
        let transaction_ids = self.executed_transaction_ids(&produced.work_ids)?;
        let candidate_id = produced.candidate.id();
        let spenders = self.applied_transaction_inputs(candidate_id, &execution_receipts)?;
        let mut applied_inputs = spenders.keys().copied().collect::<BTreeSet<_>>();
        if let Some(private) = &produced.private {
            applied_inputs.extend(
                private
                    .registration_funding()
                    .iter()
                    .flat_map(|funding| funding.inputs().iter().copied()),
            );
            applied_inputs.extend(
                private
                    .enters()
                    .iter()
                    .flat_map(|enter| enter.inputs.iter().copied()),
            );
        }
        let payload = self.payload(&certified, &produced, &registrations, &availability)?;
        steps.done("payload");
        let execution = CutExecutionRecord::from_finalized_private_cut(
            FinalizedHead::decode_record(&head.encode())?,
            certified.candidate().commitment(),
            produced.work_ids.clone(),
            produced
                .private
                .as_ref()
                .map(|outcome| outcome.executed().to_vec())
                .unwrap_or_default(),
            MAX_CUT_EXECUTION_WORK_IDS,
        )?;
        let registered = registrations
            .iter()
            .map(|entry| {
                let held = self.raw_work_for(candidate_id, entry.registered.block_id())?;
                Ok((entry.clone(), held))
            })
            .collect::<Result<Vec<_>, CutEngineError>>()?;
        let registered_transactions = registered
            .iter()
            .map(|(entry, held)| {
                let transaction_ids = held
                    .body
                    .transactions()
                    .iter()
                    .map(tenrai_traidag::WireTransaction::transaction_id)
                    .collect();
                (entry.registered.block_id(), transaction_ids)
            })
            .collect::<Vec<_>>();
        let availability_transactions = availability
            .admitted
            .iter()
            .map(|work| {
                (
                    work.header.block_id(),
                    work.body
                        .transactions()
                        .iter()
                        .map(WireTransaction::transaction_id)
                        .collect(),
                )
            })
            .collect();
        steps.done("records");
        let availability_admitted = availability.admission_ids();
        let availability_retired = availability.transition.retired_block_ids().to_vec();
        let availability_receipt = availability.receipt().clone();
        let candidate = certified.candidate();
        let queue_bytes = produced.queue.encode();
        let mut state_values = produced
            .state_values
            .into_iter()
            .map(|(id, bytes)| StateWrite::new(id, bytes))
            .chain(
                (!queue_bytes.is_empty())
                    .then(|| StateWrite::new(produced.queue.root(), queue_bytes)),
            )
            .collect::<Vec<_>>();
        state_values.sort_unstable_by_key(StateWrite::key);
        state_values.dedup_by_key(|write| write.key());
        let committee_members = produced
            .finalization
            .epoch_state_update()
            .committee_members()
            .cloned();
        let mut private_records = produced
            .private
            .as_ref()
            .map(|outcome| {
                tenrai_traidag_storage::tsp2_application_records(
                    outcome,
                    head.height(),
                    &produced.private_items,
                    &produced.private_item_bytes,
                )
            })
            .unwrap_or_default();
        if let Some(outcome) = produced.private.as_ref() {
            private_records.extend(
                tenrai_traidag_storage::private_funding_application_records(
                    outcome,
                    head.height(),
                    &produced.private_item_bytes,
                    rules,
                )
                .map_err(|error| CutEngineError::PrivateStatement(error.to_string()))?,
            );
        }
        private_records.sort_by(|a, b| (a.column(), a.key()).cmp(&(b.column(), b.key())));
        let install = ValidatedCutInstall::new(
            certified,
            availability_receipt,
            transition_proof,
            parent_precommit_receipt,
            produced.emission_transition,
            produced.accounting,
            execution,
            produced.daa_state,
            produced.availability_queue.clone(),
            produced
                .state_nodes
                .into_iter()
                .map(|(id, bytes)| StateWrite::new(id, bytes))
                .collect(),
            state_values,
            private_records,
        )?
        .with_finalized_transaction_receipts(&execution_receipts)
        .with_cut_summary(super::super::events::cut_summary(
            &paid,
            stake_income,
            &paid_stake,
        ));
        let mut install = match prechecked.filter(|checked| checked.candidate() == candidate) {
            Some(checked) => install.with_prechecked_availability(checked),
            None => {
                let requires_artifacts = availability.requires_artifacts();
                let admitted = availability
                    .admitted
                    .into_iter()
                    .map(|raw| super::super::follow::RawWorkPayload {
                        header: raw.header,
                        body: raw.body,
                    })
                    .collect::<Vec<_>>();
                install.with_availability_parts(availability_parts::availability_parts(
                    rules,
                    candidate,
                    &registered,
                    availability.transition,
                    &admitted,
                    requires_artifacts,
                )?)
            }
        };
        steps.done("availability");
        if let Some(members) = committee_members {
            install = install.with_committee_members(members);
        }
        steps.done("assemble");
        let install = store.check_validated_cut(
            genesis,
            rules,
            install,
            CertifiedCutInstallLimits::for_rules(rules)?,
        )?;
        steps.done("store_check");
        let work_anchor = self.prepare_work_anchor(&certified_for_anchor, produced.daa_state)?;
        tracing::debug!(height = head.height(), steps = %steps.report(), "cut install checked");
        Ok(PreparedCut {
            predecessor: predecessor_head,
            head,
            install,
            work_anchor,
            certified: certified_for_anchor,
            payload,
            queue: produced.queue,
            availability_queue: produced.availability_queue,
            work_ids: produced.work_ids,
            transaction_ids,
            applied_inputs,
            spenders,
            availability_transactions,
            registered_transactions,
            execution_receipts,
            registrations,
            staged_work: self.staged_work_for(candidate_id),
            availability_admitted,
            availability_retired,
            paid,
            stake_income,
            paid_stake,
            fees,
            private: produced.private,
        })
    }

    /// Writes a validated cut to storage.
    pub(in crate::chain) fn commit_install(
        &mut self,
        prepared: PreparedCut,
    ) -> Result<CutOutcome, CutEngineError> {
        self.commit_install_with(prepared, Self::retire_voted_work)
    }

    fn commit_install_with(
        &mut self,
        prepared: PreparedCut,
        retire_voted_work: impl FnOnce(&TraiDagStore, u64),
    ) -> Result<CutOutcome, CutEngineError> {
        let started = std::time::Instant::now();
        let cpu_started = tenrai_platform::thread_cpu_time();
        let mut steps = StepClock::new(started);
        if self.chain.finalized_head()? != prepared.predecessor {
            return Err(CutEngineError::HeadMoved);
        }
        self.chain.require_trusted_checkpoint_head(prepared.head)?;
        let released = prepared
            .work_ids
            .iter()
            .copied()
            .chain(prepared.availability_retired.iter().copied())
            .collect::<Vec<_>>();
        let gave_way = self.pool.room_for_cut(
            &released,
            &prepared.staged_work,
            prepared.availability_admitted.iter().copied().chain(
                prepared
                    .registrations
                    .iter()
                    .map(|entry| entry.registered.block_id()),
            ),
        )?;
        self.pool.can_replace_verified_batch(
            released
                .iter()
                .copied()
                .chain(gave_way.iter().map(|work| work.block_id)),
            &prepared.staged_work,
        )?;
        let staged_ids = prepared
            .staged_work
            .iter()
            .map(|work| work.header.block_id())
            .collect::<BTreeSet<_>>();
        for block_id in &prepared.availability_admitted {
            if released.contains(block_id) {
                return Err(WorkPoolError::Duplicate.into());
            }
            if self.pool.get(*block_id).is_none() && !staged_ids.contains(block_id) {
                return Err(WorkPoolError::MissingArtifact.into());
            }
        }
        // Copy only retained anchor metadata, including historical entries restored since prepare.
        // Detect a local publication conflict before the durable head can advance.
        let mut anchors = self.pool.anchors().clone();
        anchors.install(&prepared.certified, prepared.work_anchor.anchor.descriptor)?;
        steps.done("checks");
        let written = self
            .chain
            .store()
            .install_checked_cut_cached_later(prepared.install);
        #[cfg(test)]
        let written = match written {
            Ok(_) if std::mem::take(&mut self.fail_install_sync) => {
                Err(tenrai_traidag_storage::StoreError::DurabilityLockPoisoned.into())
            }
            written => written,
        };
        let (installed, installed_nodes) = match written {
            Ok(written) => written,
            Err(error) => {
                // A failed durable write can already be visible to readers.
                self.mempool.template_book().stall();
                return Err(error.into());
            }
        };
        let moving = self.mempool.template_book().move_to_new_cut();
        #[cfg(test)]
        if std::mem::take(&mut self.fail_after_durable_install) {
            return Err(WorkPoolError::MissingArtifact.into());
        }
        self.chain
            .store()
            .hold_cut_spenders(prepared.head.height(), prepared.spenders);
        // Clear the stage atomically with the durable head.
        self.staged_cut = None;
        let interval = self
            .chain
            .rules()
            .at(prepared.head.height())
            .operating_work()
            .rate()
            .target_cut_interval_millis();
        self.cut_pace.installed(
            std::time::Instant::now(),
            Duration::from_millis(u64::from(interval)),
        );
        self.chain
            .mark_trusted_checkpoint_installed(prepared.head)?;
        let stored = started.elapsed();
        steps.done("store");
        retire_voted_work(self.chain.store(), prepared.head.height());
        steps.done("voted_work");

        let registered_count = u32::try_from(prepared.registrations.len()).unwrap_or(u32::MAX);
        let executed_count = u32::try_from(prepared.work_ids.len()).unwrap_or(u32::MAX);
        let transaction_count = prepared.transaction_ids.len();
        let entries = super::super::cut_entries::CutEntries::of(&prepared.execution_receipts);
        let empty_blocks = prepared
            .work_ids
            .iter()
            .filter(|id| {
                self.pool
                    .get(**id)
                    .is_some_and(|work| work.body.transactions().is_empty())
            })
            .count();
        self.queue = prepared.queue;
        self.availability_queue = prepared.availability_queue;
        self.pool.give_way(&gave_way);
        self.pool
            .replace_verified_batch_prechecked(released, prepared.staged_work);
        self.pool.mark_available(prepared.availability_admitted)?;
        self.pool.mark_registered(&prepared.registrations);
        steps.done("pool");
        self.mempool.release(prepared.transaction_ids);
        self.private.after_install(
            prepared.private.as_ref(),
            &prepared.applied_inputs,
            prepared.head.height().saturating_add(1),
            self.chain
                .rules()
                .id_at(prepared.head.height().saturating_add(1)),
            prepared.head,
        );
        let conflicted_transactions = self
            .mempool
            .remove_conflicting_inputs(&prepared.applied_inputs);
        let expired_transactions = self
            .mempool
            .expire_at(prepared.head.height().saturating_add(1));
        steps.done("mempool");
        let prospective = prepared.head.height().saturating_add(1);
        let mut expired = self.pool.expire_unregistered_at(prospective);
        let past_window = expired.len();
        expired.extend(
            self.pool
                .expire_saturated(prospective, &prepared.work_anchor.successor_daa),
        );
        let full_anchor = expired.len() - past_window;
        let full_pool = gave_way.len();
        if crate::block_trace::on() {
            trace_install(
                prepared.head.height(),
                &prepared.registrations,
                &prepared.work_ids,
                (&expired, past_window),
                &gave_way,
            );
        }
        expired.extend(gave_way);
        if !expired.is_empty() {
            tracing::debug!(
                height = prepared.head.height(),
                past_window,
                full_anchor,
                full_pool,
                "unregistered work dropped"
            );
        }
        steps.done("expire");
        self.pool.prune_unused_caches();
        self.remember(prepared.head.height(), prepared.head.cut_id());
        steps.done("caches");
        self.publish_work_anchor(prepared.work_anchor, anchors);
        steps.done("anchor");
        let stale_stateful_transactions = self.revalidate_stateful_mempool();
        steps.done("revalidate");
        self.prune_closed_anchors(prepared.head.height().saturating_add(1));
        self.retain_state_history(prepared.head);
        steps.done("anchors");
        moving.complete(self.template_base());
        let finalized = finalized_cut(prepared.head);
        let statuses = self
            .transaction_status
            .receiving_work(prepared.availability_transactions);
        self.publish_transaction_statuses(statuses);
        let statuses = self
            .transaction_status
            .registered(finalized, prepared.registered_transactions);
        self.publish_transaction_statuses(statuses);
        let statuses = self
            .transaction_status
            .executed(finalized, &prepared.execution_receipts);
        self.publish_transaction_statuses(statuses);
        let statuses = self
            .transaction_status
            .mempool_conflicted(finalized, conflicted_transactions);
        self.publish_transaction_statuses(statuses);
        let statuses = self
            .transaction_status
            .mempool_expired(expired_transactions);
        self.publish_transaction_statuses(statuses);
        let (expired_stateful_transactions, dropped_stateful_transactions) =
            stale_stateful_transactions.into_parts();
        let statuses = self
            .transaction_status
            .mempool_expired(expired_stateful_transactions);
        self.publish_transaction_statuses(statuses);
        let statuses = self
            .transaction_status
            .mempool_evicted(dropped_stateful_transactions);
        self.publish_transaction_statuses(statuses);
        let statuses = self.transaction_status.expire(&expired, |transaction_id| {
            self.mempool.get(transaction_id).is_some()
        });
        self.publish_transaction_statuses(statuses);
        steps.done("statuses");
        self.publish(
            prepared.head,
            registered_count,
            executed_count,
            &prepared.paid,
            prepared.stake_income,
            &prepared.paid_stake,
        );
        steps.done("publish");
        let (carried, copies) = self.mempool.carried_by(self.pool.held_transaction_ids());
        steps.done("carried");
        if let Some(steps) = steps.slow(SLOW_CUT_INSTALL) {
            tracing::debug!(
                target: "tenrai_node::chain::engine::candidates::slow_install",
                height = prepared.head.height(),
                %steps,
                "cut install was slow"
            );
        }
        tracing::debug!(
            height = prepared.head.height(),
            registered = registered_count,
            executed = executed_count,
            empty_blocks,
            transactions = transaction_count,
            entries = entries.entries,
            applied = entries.applied,
            duplicates = entries.duplicates,
            spent = entries.spent,
            no_effect = entries.other,
            mempool = self.mempool.len(),
            carried,
            copies,
            millis = started.elapsed().as_millis(),
            cpu = cpu_millis_since(cpu_started),
            store = stored.as_millis(),
            "cut installed"
        );
        Ok(CutOutcome {
            batch: installed.usage().total(),
            timing: CutTiming::default(),
            head: prepared.head,
            paid: prepared.paid,
            fees: prepared.fees,
            payload: prepared.payload,
            installed_nodes,
        })
    }
}

/// What one installed cut did to each block, for a client that traces blocks.
/// The first `past_window` expired blocks ran out of their window, the rest found their anchor full.
fn trace_install(
    height: u64,
    registrations: &[WorkRegistration],
    executed: &[Hash384],
    (expired, past_window): (&[crate::chain::work_pool::ExpiredWork], usize),
    gave_way: &[crate::chain::work_pool::ExpiredWork],
) {
    use crate::block_trace::{Stage, note};
    for entry in registrations {
        note(
            &entry.registered.block_id(),
            Stage::Registered,
            format_args!("height={height}"),
        );
    }
    for id in executed {
        note(id, Stage::Executed, format_args!("height={height}"));
    }
    for (index, work) in expired.iter().enumerate() {
        let why = if index < past_window {
            "past_window"
        } else {
            "full_anchor"
        };
        note(
            &work.block_id,
            Stage::Dropped,
            format_args!("height={height} {why}"),
        );
    }
    for work in gave_way {
        note(
            &work.block_id,
            Stage::Dropped,
            format_args!("height={height} full_pool"),
        );
    }
}
