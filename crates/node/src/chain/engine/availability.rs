use super::*;
use crate::block_trace::{self, Stage};

/// Why a local availability proposal left a block out, or that it named it.
fn trace_choice(work: &VerifiedRawWork, stage: Stage, height: u64, view: u64, why: &str) {
    if block_trace::on() {
        block_trace::note(
            &work.header.block_id(),
            stage,
            format_args!("height={height} view={view} {why}"),
        );
    }
}

impl CutEngine {
    fn build_local_availability_transition(
        &self,
        height: u64,
        previous_cut_id: Hash384,
        retained_queue: &[QueueEntry],
        daa: &tenrai_traidag::DaaControllerState,
        view: u64,
        held_by_quorum: &dyn Fn(&[Hash384]) -> Option<BTreeSet<Hash384>>,
    ) -> Result<AvailabilityTransition, CutEngineError> {
        let profile = self.chain.rules().at(height);
        let anchors = self.availability_anchors()?;
        let context =
            self.availability_context(height, previous_cut_id, retained_queue, daa, &anchors);
        let selection = self
            .availability_queue
            .select_registration_candidates(context)
            .map_err(AvailabilityTransitionError::from)?;
        let mut reserved = BTreeMap::<u64, u32>::new();
        for entry in selection.candidates() {
            let anchor_height = entry.descriptor().anchor_height();
            let count = reserved.entry(anchor_height).or_default();
            *count = count.checked_add(1).ok_or(WorkPoolError::QueueAccounting)?;
        }

        let limits = profile.availability_batch_limits();
        let max_entries = proposal_block_cap(limits.max_entries, view)
            .min(self.cut_pace.block_cap(limits.max_entries));
        let mut entries = 0_u32;
        let mut encoded_bytes = 0_u64;
        let mut logical_mass = 0_u64;
        let mut authorizations = 0_u32;
        let mut admitted = Vec::new();

        let settle_time = if self.settles_work {
            work_settle_time(profile)
        } else {
            Duration::ZERO
        };
        let settled = self.pool.settled_availability_work(settle_time);
        let candidates = settled
            .iter()
            .map(|work| work.header.block_id())
            .collect::<Vec<_>>();
        let held = held_by_quorum(&candidates);
        tracing::debug!(
            candidates = candidates.len(),
            quorum_held = held.as_ref().map(BTreeSet::len),
            "local availability candidates"
        );
        let skip = |work: &VerifiedRawWork, why: &str| {
            trace_choice(work, Stage::Skipped, height, view, why);
        };
        for work in settled.into_iter().filter(|work| {
            let quorum = held
                .as_ref()
                .is_none_or(|held| held.contains(&work.header.block_id()));
            if !quorum {
                skip(work, "not_held_by_quorum");
            }
            quorum
        }) {
            let anchor = match self.pool.anchors().resolve(work.header.work_ref(), height) {
                Ok(anchor) => anchor,
                Err(tenrai_traidag::AnchorIndexError::RegistrationOutsideWindow) => {
                    skip(&work, "outside_window");
                    continue;
                }
                Err(error) => return Err(WorkPoolError::from(error).into()),
            };
            let anchor_height = anchor.finalized_height();
            let window_end = anchor
                .finalized_height()
                .checked_add(anchor.registration_window_heights())
                .ok_or(WorkPoolError::QueueAccounting)?;
            if height >= window_end {
                skip(&work, "window_ended");
                continue;
            }
            let remaining = daa
                .remaining_anchor_registration_capacity_for_cut(height, anchor_height)
                .map_err(WorkPoolError::from)?;
            let reserved_for_anchor = reserved.get(&anchor_height).copied().unwrap_or(0);
            if reserved_for_anchor >= remaining {
                skip(&work, "anchor_full");
                continue;
            }

            let valid_from = work
                .body
                .transactions()
                .iter()
                .map(|transaction| transaction.body().valid_from_height())
                .max()
                .unwrap_or(0);
            if valid_from > window_end {
                skip(&work, "not_valid_in_window");
                continue;
            }
            let work_authorizations =
                work.body
                    .transactions()
                    .iter()
                    .try_fold(0_u32, |total, transaction| {
                        total
                            .checked_add(transaction.signature_check_count())
                            .ok_or(WorkPoolError::QueueAccounting)
                    })?;
            let Some(next_entries) = entries.checked_add(1) else {
                return Err(WorkPoolError::QueueAccounting.into());
            };
            let Some(next_encoded_bytes) = encoded_bytes.checked_add(work.verified.encoded_bytes())
            else {
                return Err(WorkPoolError::QueueAccounting.into());
            };
            let Some(next_logical_mass) = logical_mass.checked_add(work.header.payload_mass())
            else {
                return Err(WorkPoolError::QueueAccounting.into());
            };
            let Some(next_authorizations) = authorizations.checked_add(work_authorizations) else {
                return Err(WorkPoolError::QueueAccounting.into());
            };
            let over = if next_entries > max_entries {
                Some("cap_blocks")
            } else if next_encoded_bytes > limits.max_encoded_bytes {
                Some("cap_bytes")
            } else if next_logical_mass > limits.max_logical_mass {
                Some("cap_mass")
            } else if next_authorizations > limits.max_authorizations {
                Some("cap_authorizations")
            } else {
                None
            };
            if let Some(over) = over {
                skip(&work, over);
                continue;
            }

            entries = next_entries;
            encoded_bytes = next_encoded_bytes;
            logical_mass = next_logical_mass;
            authorizations = next_authorizations;
            reserved.insert(
                anchor_height,
                reserved_for_anchor
                    .checked_add(1)
                    .ok_or(WorkPoolError::QueueAccounting)?,
            );
            admitted.push(work);
        }

        let (transition, kept) = AvailabilityTransition::build_fitting(
            &self.availability_queue,
            context,
            &admitted
                .iter()
                .map(|work| work.verified)
                .collect::<Vec<_>>(),
            profile.availability_queue_limits(),
            limits,
        )?;
        for work in admitted.iter().skip(kept) {
            skip(work, "queue_limit");
        }
        admitted.truncate(kept);
        let finalized = self.finalized_admissions(previous_cut_id, &transition)?;
        if finalized.is_empty() {
            for work in &admitted {
                trace_choice(work, Stage::Named, height, view, "local");
            }
            return Ok(transition);
        }
        tracing::warn!(
            blocks = finalized.len(),
            "the work pool held finalized blocks; the proposal leaves them out"
        );
        admitted.retain(|work| {
            let fresh = !finalized.contains(&work.header.block_id());
            if !fresh {
                skip(work, "already_finalized");
            }
            fresh
        });
        let (transition, kept) = AvailabilityTransition::build_fitting(
            &self.availability_queue,
            context,
            &admitted
                .iter()
                .map(|work| work.verified)
                .collect::<Vec<_>>(),
            profile.availability_queue_limits(),
            limits,
        )?;
        self.ensure_availability_admissions_unregistered(previous_cut_id, &transition)?;
        for (index, work) in admitted.iter().enumerate() {
            if index < kept {
                trace_choice(work, Stage::Named, height, view, "local");
            } else {
                skip(work, "queue_limit");
            }
        }
        Ok(transition)
    }

    /// The first view whose proposal this node can still complete; a crash strands earlier ones.
    pub(super) fn development_proposal(
        &self,
        round: &RoundState,
        committee: &ActiveCommittee,
        context: AvailabilityOutcomeContext,
    ) -> Result<(u64, u32, AvailabilityProposalBody), CutEngineError> {
        let rules = self.chain.rules().id_at(context.target_height());
        let limits = self
            .chain
            .rules()
            .at(context.target_height())
            .availability_batch_limits();
        for view in 0..DEVELOPMENT_VIEWS {
            let leader_id = round.expected_proposer(view)?;
            let leader_index = committee
                .active()
                .iter()
                .position(|member| member.validator_id == leader_id)
                .and_then(|index| u32::try_from(index).ok())
                .ok_or(CutEngineError::InactiveSeat)?;
            let slot = AvailabilityProposalIntentSlot::from_context(context, view);
            let reserved =
                self.chain
                    .store()
                    .availability_proposal_intent(rules, leader_index, slot)?;
            let body = match &reserved {
                Some(intent) => AvailabilityProposalBody::from_bytes(intent.payload(), limits)?,
                None => {
                    let outcome = self.build_local_availability_outcome(view, &|_, _| None)?;
                    let body = AvailabilityProposalBody::new(outcome, view)?;
                    self.chain.store().reserve_availability_proposal(
                        rules,
                        leader_index,
                        slot,
                        &body.encode(),
                    )?;
                    if view > 0 {
                        tracing::warn!(
                            "the availability proposals of height {} name work this node no longer holds; proposing anew in view {view}",
                            context.target_height()
                        );
                    }
                    body
                }
            };
            if body.view() != view || body.outcome().context() != context {
                return Err(CutEngineError::AvailabilityReceiptContextMismatch);
            }
            match self.validate_availability_outcome(body.outcome()) {
                Ok(()) => return Ok((view, leader_index, body)),
                Err(
                    CutEngineError::Pool(WorkPoolError::MissingArtifact)
                    | CutEngineError::AvailabilityReceiptDescriptorMismatch,
                ) if reserved.is_some() => {}
                Err(error) => return Err(error),
            }
        }
        Err(CutEngineError::DevelopmentViewsExhausted)
    }

    pub(in crate::chain) fn build_local_availability_outcome(
        &self,
        view: u64,
        quorum: &QuorumFilter<'_>,
    ) -> Result<AvailabilityOutcome, CutEngineError> {
        let (predecessor, context, committee) = self.availability_receipt_context()?;
        let profile = self.chain.rules().at(context.target_height());
        let prefix = select_execution_prefix(self.queue.entries(), profile.execution_limits())?;
        let daa = self.daa_state()?;
        let transition = self.build_local_availability_transition(
            context.target_height(),
            predecessor.cut_id(),
            &self.queue.entries()[prefix.entries.len()..],
            &daa,
            view,
            &|candidates| quorum(&committee, candidates),
        )?;
        if self.chain.finalized_head()? != predecessor {
            return Err(CutEngineError::HeadMoved);
        }
        Ok(AvailabilityOutcome::new(
            context,
            transition
                .admitted()
                .iter()
                .map(|entry| entry.descriptor())
                .collect(),
            profile.availability_batch_limits(),
        )?)
    }

    #[cfg(test)]
    pub(in crate::chain) fn local_availability_outcome_for_test(
        &self,
    ) -> Result<AvailabilityOutcome, CutEngineError> {
        self.build_local_availability_outcome(0, &|_, _| None)
    }

    pub(super) fn build_proposal_availability_plan(
        &self,
        receipt: &AvailabilityReceipt,
    ) -> Result<AvailabilityPlan, CutEngineError> {
        self.rebuild_receipt_availability_plan(receipt)
    }

    pub(in crate::chain) fn availability_receipt_context(
        &self,
    ) -> Result<(FinalizedHead, AvailabilityOutcomeContext, ActiveCommittee), CutEngineError> {
        let rules = self.chain.rules();
        let view = self
            .chain
            .store()
            .finalized_state(self.chain.genesis(), rules)?;
        let predecessor = view.head();
        let target_height = predecessor
            .height()
            .checked_add(1)
            .ok_or(super::super::follow::FollowError::Height)?;
        let committee = view.successor_committee()?;
        let target_rules = rules.id_at(target_height);
        let expected_context = AvailabilityOutcomeContext::new(
            predecessor.chain_id(),
            target_rules.protocol_version,
            target_rules.params_hash,
            predecessor.height(),
            predecessor.cut_id(),
            predecessor.state_root(),
            view.state().availability_queue_root(),
            committee.validator_set_id(),
            target_height,
        );
        Ok((predecessor, expected_context, committee))
    }

    /// Rebuilds the next availability update from a certified receipt.
    pub(in crate::chain) fn rebuild_receipt_availability_plan(
        &self,
        receipt: &AvailabilityReceipt,
    ) -> Result<AvailabilityPlan, CutEngineError> {
        let (predecessor, expected_context) =
            self.validate_availability_receipt_context(receipt)?;
        let admitted = receipt
            .outcome()
            .descriptors()
            .iter()
            .map(|descriptor| {
                self.pool
                    .pending_availability_work_by_id(descriptor.block_id())
                    .ok_or(WorkPoolError::MissingArtifact)
                    .map_err(CutEngineError::from)
            })
            .collect::<Result<Vec<_>, _>>()?;
        self.rebuild_validated_receipt_availability_plan(
            receipt,
            admitted,
            predecessor,
            expected_context,
        )
    }

    /// Verifies an availability outcome before a validator signs it.
    pub(in crate::chain) fn validate_availability_outcome(
        &self,
        outcome: &AvailabilityOutcome,
    ) -> Result<(), CutEngineError> {
        let rules = self.chain.rules();
        let (predecessor, expected_context, _) = self.availability_receipt_context()?;
        if outcome.context() != expected_context {
            return Err(CutEngineError::AvailabilityReceiptContextMismatch);
        }
        let canonical_outcome = AvailabilityOutcome::new(
            expected_context,
            outcome.descriptors().to_vec(),
            rules
                .at(expected_context.target_height())
                .availability_batch_limits(),
        )?;
        if &canonical_outcome != outcome {
            return Err(CutEngineError::AvailabilityReceiptOutcomeMismatch);
        }
        let admitted = outcome
            .descriptors()
            .iter()
            .map(|descriptor| {
                self.pool
                    .pending_availability_work_by_id(descriptor.block_id())
                    .ok_or(WorkPoolError::MissingArtifact)
                    .map_err(CutEngineError::from)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let reconstruction = self.rebuild_availability_plan(
            expected_context.target_height(),
            predecessor.cut_id(),
            admitted,
        )?;
        let descriptors = reconstruction
            .transition
            .admitted()
            .iter()
            .map(|entry| entry.descriptor())
            .collect::<Vec<_>>();
        if descriptors != outcome.descriptors() {
            return Err(CutEngineError::AvailabilityReceiptDescriptorMismatch);
        }
        if self.chain.finalized_head()? != predecessor {
            return Err(CutEngineError::HeadMoved);
        }
        Ok(())
    }

    pub(in crate::chain) fn rebuild_receipt_availability_plan_from_work(
        &self,
        receipt: &AvailabilityReceipt,
        admitted: Vec<VerifiedRawWork>,
    ) -> Result<AvailabilityPlan, CutEngineError> {
        let (predecessor, expected_context) =
            self.validate_availability_receipt_context(receipt)?;
        self.rebuild_validated_receipt_availability_plan(
            receipt,
            admitted,
            predecessor,
            expected_context,
        )
    }

    fn rebuild_validated_receipt_availability_plan(
        &self,
        receipt: &AvailabilityReceipt,
        admitted: Vec<VerifiedRawWork>,
        predecessor: FinalizedHead,
        expected_context: AvailabilityOutcomeContext,
    ) -> Result<AvailabilityPlan, CutEngineError> {
        let rules = self.chain.rules();
        let reconstruction = self.rebuild_availability_plan(
            expected_context.target_height(),
            predecessor.cut_id(),
            admitted,
        )?;
        let descriptors = reconstruction
            .transition
            .admitted()
            .iter()
            .map(|entry| entry.descriptor())
            .collect::<Vec<_>>();
        if descriptors != receipt.outcome().descriptors() {
            return Err(CutEngineError::AvailabilityReceiptDescriptorMismatch);
        }
        let canonical_outcome = AvailabilityOutcome::new(
            expected_context,
            descriptors,
            rules
                .at(expected_context.target_height())
                .availability_batch_limits(),
        )?;
        if &canonical_outcome != receipt.outcome() {
            return Err(CutEngineError::AvailabilityReceiptOutcomeMismatch);
        }
        if self.chain.finalized_head()? != predecessor {
            return Err(CutEngineError::HeadMoved);
        }
        Ok(AvailabilityPlan::from_receipt(
            receipt.clone(),
            reconstruction,
        ))
    }

    pub(in crate::chain) fn validate_availability_receipt_context(
        &self,
        receipt: &AvailabilityReceipt,
    ) -> Result<(FinalizedHead, AvailabilityOutcomeContext), CutEngineError> {
        let rules = self.chain.rules();
        let (predecessor, expected_context, committee) = self.availability_receipt_context()?;
        if receipt.outcome().context() != expected_context {
            return Err(CutEngineError::AvailabilityReceiptContextMismatch);
        }
        let canonical_outcome = AvailabilityOutcome::new(
            expected_context,
            receipt.outcome().descriptors().to_vec(),
            rules
                .at(expected_context.target_height())
                .availability_batch_limits(),
        )?;
        if &canonical_outcome != receipt.outcome() {
            return Err(CutEngineError::AvailabilityReceiptOutcomeMismatch);
        }
        receipt.verify(&committee)?;
        if self.chain.finalized_head()? != predecessor {
            return Err(CutEngineError::HeadMoved);
        }
        Ok((predecessor, expected_context))
    }

    /// Reconstructs the certified availability transition from verified raw work.
    pub(in crate::chain) fn rebuild_availability_plan(
        &self,
        height: u64,
        previous_cut_id: Hash384,
        admitted: Vec<VerifiedRawWork>,
    ) -> Result<AvailabilityReconstruction, CutEngineError> {
        let profile = self.chain.rules().at(height);
        let prefix = select_execution_prefix(self.queue.entries(), profile.execution_limits())?;
        let retained_queue = &self.queue.entries()[prefix.entries.len()..];
        let daa = self.daa_state()?;
        let anchors = self.availability_anchors()?;
        let context =
            self.availability_context(height, previous_cut_id, retained_queue, &daa, &anchors);
        let transition = AvailabilityTransition::build(
            &self.availability_queue,
            context,
            admitted.iter().map(|work| work.verified).collect(),
            profile.availability_queue_limits(),
            profile.availability_batch_limits(),
        )?;
        self.ensure_availability_admissions_unregistered(previous_cut_id, &transition)?;
        Ok(AvailabilityReconstruction {
            transition,
            admitted,
        })
    }

    fn ensure_availability_admissions_unregistered(
        &self,
        previous_cut_id: Hash384,
        transition: &AvailabilityTransition,
    ) -> Result<(), CutEngineError> {
        match self
            .finalized_admissions(previous_cut_id, transition)?
            .first()
        {
            Some(block_id) => Err(CutEngineError::AvailabilityWorkReplay {
                block_id: *block_id,
            }),
            None => Ok(()),
        }
    }

    fn finalized_admissions(
        &self,
        previous_cut_id: Hash384,
        transition: &AvailabilityTransition,
    ) -> Result<Vec<Hash384>, CutEngineError> {
        if transition.admitted().is_empty() {
            return Ok(Vec::new());
        }
        let rules = self.chain.rules();
        let view = self
            .chain
            .store()
            .finalized_state(self.chain.genesis(), rules)?;
        if view.head().cut_id() != previous_cut_id {
            return Err(CutEngineError::HeadMoved);
        }
        let status = BlockStatus::from_root(view.state().block_status_root());
        let nodes = view.state_nodes();
        let mut finalized = Vec::new();
        for entry in transition.admitted() {
            let block_id = entry.descriptor().block_id();
            if status.record(&nodes, block_id)?.is_some() {
                finalized.push(block_id);
            }
        }
        Ok(finalized)
    }

    pub(in crate::chain) fn registrations_from_availability(
        &self,
        transition: &AvailabilityTransition,
        registration_height: u64,
    ) -> Result<Vec<WorkRegistration>, CutEngineError> {
        transition
            .selected()
            .iter()
            .map(|entry| {
                self.pool
                    .registration_for(entry.descriptor().block_id(), registration_height)
                    .map_err(CutEngineError::from)
            })
            .collect()
    }
}
