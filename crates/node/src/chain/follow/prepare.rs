use super::*;

impl CutEngine {
    pub(crate) fn prepare_certified_cut(
        &self,
        incoming: CutPayload,
    ) -> Result<PreparedCut, CutEngineError> {
        let mut steps = StepClock::new(std::time::Instant::now());
        let (registration_height, registrations) = self.validate_payload(&incoming)?;
        if !self.has_staged_payload(&incoming, registration_height) {
            self.verify_follow_certificate(
                &incoming.candidate,
                &incoming.certificate,
                &incoming.transition_proof,
            )?;
        }
        self.prepare_validated_cut(incoming, registration_height, registrations, &mut steps)
    }

    /// Rechecks a planned sync payload before replay without accepting another owner's stage.
    pub(crate) fn prepare_owned_sync_cut(
        &self,
        incoming: CutPayload,
        sync_owner: u64,
    ) -> Result<PreparedCut, CutEngineError> {
        let mut steps = StepClock::new(std::time::Instant::now());
        let (registration_height, registrations) = self.validate_payload(&incoming)?;
        if !self.has_owned_staged_payload(&incoming, registration_height, sync_owner) {
            return Err(FollowError::StagingContext.into());
        }
        steps.done("validate");
        self.verify_follow_certificate(
            &incoming.candidate,
            &incoming.certificate,
            &incoming.transition_proof,
        )?;
        steps.done("certificate");
        let prepared =
            self.prepare_validated_cut(incoming, registration_height, registrations, &mut steps)?;
        tracing::debug!(
            height = registration_height,
            steps = %steps.report(),
            "sync cut replay steps"
        );
        Ok(prepared)
    }

    pub(super) fn prepare_validated_cut(
        &self,
        incoming: CutPayload,
        registration_height: u64,
        work_ids: CutWorkIds,
        steps: &mut StepClock,
    ) -> Result<PreparedCut, CutEngineError> {
        let _purpose = tenrai_traidag::read_purpose::enter_read_purpose(
            tenrai_traidag::read_purpose::ReadPurpose::Install,
        );
        let _reading = self.chain().store().reading_for_a_cut();
        let candidate_id = incoming.candidate.id();
        let admitted = self.incoming_availability_work(
            candidate_id,
            registration_height,
            &work_ids.availability,
        )?;
        let availability = self.rebuild_receipt_availability_plan_from_work(
            &incoming.availability_receipt,
            admitted,
        )?;
        let announced = work_ids.registrations.into_iter().collect::<BTreeSet<_>>();
        let selected = availability
            .transition
            .selected()
            .iter()
            .map(|entry| entry.descriptor().block_id())
            .collect::<BTreeSet<_>>();
        if announced != selected {
            return Err(CutEngineError::AvailabilityRegistrationMismatch);
        }
        steps.done("availability");
        let registrations = self.resolve_selected_registrations(
            candidate_id,
            registration_height,
            &availability.transition,
        )?;
        let registrations = self.validate_candidate_registrations(
            &incoming.candidate,
            registration_height,
            registrations,
        )?;
        steps.done("registrations");
        let produced = self.build_cut(
            &registrations,
            &availability,
            incoming.transition_proof.clone(),
            incoming.parent_precommit_receipt.clone(),
            super::super::private_stage::PrivateChoice::Named(&incoming.private),
        )?;
        if produced.candidate != incoming.candidate {
            return Err(FollowError::CommitmentMismatch.into());
        }
        steps.done("build");
        let prepared = self.prepare_install(
            produced,
            incoming.certificate,
            registrations,
            availability,
            None,
        )?;
        steps.done("check");
        Ok(prepared)
    }

    pub fn install_prepared_cut(
        &mut self,
        prepared: PreparedCut,
    ) -> Result<CutOutcome, CutEngineError> {
        self.commit_install(prepared)
    }

    /// Installs only while the sync stage still belongs to its original worker.
    pub(crate) fn install_owned_prepared_cut(
        &mut self,
        prepared: PreparedCut,
        candidate_id: Hash384,
        registration_height: u64,
        sync_owner: u64,
        retire_through: &mut Option<u64>,
    ) -> Result<CutOutcome, CutEngineError> {
        if !self.owns_staged_sync_cut(candidate_id, registration_height, sync_owner) {
            return Err(FollowError::StagingContext.into());
        }
        self.install_candidate_before_voted_work_retirement(prepared, retire_through)
    }

    pub(crate) fn owns_staged_sync_cut(
        &self,
        candidate_id: Hash384,
        registration_height: u64,
        sync_owner: u64,
    ) -> bool {
        self.staged_cut.as_ref().is_some_and(|stage| {
            stage.matches_sync_owner(candidate_id, registration_height, sync_owner)
        })
    }

    /// Returns raw work admitted by the certified availability update.
    fn incoming_availability_work(
        &self,
        candidate_id: Hash384,
        registration_height: u64,
        block_ids: &[Hash384],
    ) -> Result<Vec<VerifiedRawWork>, CutEngineError> {
        let stage = self
            .staged_cut
            .as_ref()
            .filter(|stage| stage.matches(candidate_id, registration_height));
        block_ids
            .iter()
            .map(|block_id| {
                if let Some(work) = self.pool().pending_availability_work_by_id(*block_id) {
                    return Ok(work);
                }
                stage
                    .and_then(|stage| stage.availability_raw(*block_id))
                    .cloned()
                    .ok_or(WorkPoolError::MissingArtifact)
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(CutEngineError::from)
    }

    /// Resolves selected work without making the staged body live early.
    fn resolve_selected_registrations(
        &self,
        candidate_id: Hash384,
        registration_height: u64,
        transition: &AvailabilityTransition,
    ) -> Result<Vec<WorkRegistration>, CutEngineError> {
        let stage = self
            .staged_cut
            .as_ref()
            .filter(|stage| stage.matches(candidate_id, registration_height));
        transition
            .selected()
            .iter()
            .map(|entry| {
                let descriptor = entry.descriptor();
                let block_id = descriptor.block_id();
                let registration = match self.pool().get(block_id) {
                    Some(_) => self
                        .pool()
                        .registration_for(block_id, registration_height)?,
                    None => {
                        let raw = stage
                            .and_then(|stage| stage.registration_raw(block_id))
                            .ok_or(WorkPoolError::MissingArtifact)?;
                        self.pool()
                            .registration_for_verified(raw, registration_height)?
                    }
                };
                descriptor
                    .matches_registration(
                        registration.registered,
                        &registration.header,
                        registration_height,
                    )
                    .then_some(registration)
                    .ok_or_else(|| CutEngineError::from(FollowError::CommitmentMismatch))
            })
            .collect()
    }

    /// Work this node still has to fetch before it can replay the cut.
    pub fn missing_work(
        &mut self,
        announcement: &CutAnnouncement,
    ) -> Result<Vec<Hash384>, CutEngineError> {
        self.missing_work_for_owner(announcement, None)
    }

    /// Verifies a certified sync cut and binds its staging area to one owner.
    pub(crate) fn missing_owned_sync_work(
        &mut self,
        announcement: &CutAnnouncement,
        sync_owner: u64,
    ) -> Result<Vec<Hash384>, CutEngineError> {
        self.missing_work_for_owner(announcement, Some(sync_owner))
    }

    fn missing_work_for_owner(
        &mut self,
        announcement: &CutAnnouncement,
        sync_owner: Option<u64>,
    ) -> Result<Vec<Hash384>, CutEngineError> {
        let registration_height = announcement.candidate.commitment().height();
        let availability = availability_ids(&announcement.availability_receipt);
        self.validate_announced_work_ids(&announcement.registrations, &availability)?;
        if !self.has_staged_announcement_for_owner(announcement, registration_height, sync_owner) {
            self.validate_announcement(announcement)?;
            match sync_owner {
                Some(owner) => self.begin_owned_sync_stage(
                    announcement.candidate.id(),
                    registration_height,
                    owner,
                    announcement.registrations.iter().copied(),
                    availability.iter().copied(),
                )?,
                None => self.begin_stage(
                    announcement.candidate.id(),
                    registration_height,
                    None,
                    announcement.registrations.iter().copied(),
                    availability.iter().copied(),
                )?,
            }
        }
        let mut listed = BTreeSet::new();
        Ok(announcement
            .registrations
            .iter()
            .chain(availability.iter())
            .filter(|id| listed.insert(**id))
            .filter(|id| {
                self.pool().get(**id).is_none()
                    && !self
                        .staged_cut
                        .as_ref()
                        .is_some_and(|stage| stage.contains_any(**id))
            })
            .copied()
            .collect())
    }

    /// Fills an announcement from the work this node already holds.
    pub fn resolve(&self, announcement: CutAnnouncement) -> Result<CutPayload, CutEngineError> {
        self.validate_announcement(&announcement)?;
        // The relay fetches the items this node lacks, and the cut comes back with them.
        let height = announcement.candidate.commitment().height();
        if !self.holds_private_items(&announcement.private, height) {
            return Err(CutEngineError::PrivateItemsMissing);
        }
        let registrations = announcement
            .registrations
            .iter()
            .map(|block_id| self.raw_work_for(announcement.candidate.id(), *block_id))
            .collect::<Result<Vec<_>, CutEngineError>>()?;
        let availability_admissions = announcement
            .availability_receipt
            .outcome()
            .descriptors()
            .iter()
            .map(|descriptor| self.raw_work_for(announcement.candidate.id(), descriptor.block_id()))
            .collect::<Result<Vec<_>, CutEngineError>>()?;
        Ok(CutPayload {
            candidate: announcement.candidate,
            certificate: announcement.certificate,
            parent_precommit_receipt: announcement.parent_precommit_receipt,
            transition_proof: announcement.transition_proof,
            registrations,
            availability_receipt: announcement.availability_receipt,
            availability_admissions,
            private: announcement.private,
        })
    }

    pub(super) fn validate_payload(
        &self,
        incoming: &CutPayload,
    ) -> Result<(u64, CutWorkIds), CutEngineError> {
        let registration_height = self.validate_follow_context(&incoming.candidate)?;
        self.validate_parent_precommit_receipt(
            &incoming.candidate,
            &incoming.parent_precommit_receipt,
        )?;
        self.validate_candidate_receipt(&incoming.candidate, &incoming.availability_receipt)?;
        let registrations =
            self.validate_raw_work(&incoming.registrations, CutWorkRole::Registration)?;
        let availability =
            self.validate_raw_work(&incoming.availability_admissions, CutWorkRole::Availability)?;
        let receipt_availability = availability_ids(&incoming.availability_receipt);
        if availability != receipt_availability {
            return Err(CutEngineError::AvailabilityReceiptDescriptorMismatch);
        }
        Ok((
            registration_height,
            CutWorkIds {
                registrations,
                availability,
            },
        ))
    }

    fn validate_announcement(&self, announcement: &CutAnnouncement) -> Result<(), CutEngineError> {
        self.validate_follow_context(&announcement.candidate)?;
        self.validate_parent_precommit_receipt(
            &announcement.candidate,
            &announcement.parent_precommit_receipt,
        )?;
        self.validate_candidate_receipt(
            &announcement.candidate,
            &announcement.availability_receipt,
        )?;
        self.validate_announced_work_ids(
            &announcement.registrations,
            &availability_ids(&announcement.availability_receipt),
        )?;
        self.verify_follow_certificate(
            &announcement.candidate,
            &announcement.certificate,
            &announcement.transition_proof,
        )
    }

    fn validate_candidate_receipt(
        &self,
        candidate: &CutCandidate,
        receipt: &AvailabilityReceipt,
    ) -> Result<(), CutEngineError> {
        let (_, context) = self.validate_availability_receipt_context(receipt)?;
        let commitment = candidate.commitment();
        (commitment.availability_certificate_id() != Hash384::ZERO
            && commitment.availability_certificate_id() == receipt.certificate_id()
            && commitment.availability_outcome_id() == receipt.outcome().id()
            && commitment.chain_id() == context.chain_id()
            && commitment.protocol_version() == context.protocol_version()
            && commitment.params_hash() == context.params_hash()
            && commitment.validator_set_id() == context.validator_set_id()
            && commitment.height() == context.target_height()
            && commitment.previous_cut_id() == context.predecessor_cut_id())
        .then_some(())
        .ok_or_else(|| FollowError::AvailabilityReceiptMismatch.into())
    }

    fn validate_parent_precommit_receipt(
        &self,
        candidate: &CutCandidate,
        receipt: &ParentPrecommitReceipt,
    ) -> Result<(), CutEngineError> {
        (candidate.commitment().parent_precommit_receipt_id() == receipt.id())
            .then_some(())
            .ok_or_else(|| FollowError::ParentPrecommitReceiptMismatch.into())
    }

    /// Verifies the predecessor-bound committee proof before raw bodies are admitted.
    pub(crate) fn verify_follow_certificate(
        &self,
        candidate: &CutCandidate,
        certificate: &Certificate,
        transition_proof: &CutTransitionProof,
    ) -> Result<(), CutEngineError> {
        self.validate_follow_context(candidate)?;
        let chain = self.chain();
        let rules = chain.rules();
        let genesis = chain.genesis();
        let store = chain.store();
        let predecessor = store.finalized_state(genesis, rules)?.resolved();
        let resolver =
            RocksEpochSnapshotResolver::new(store, rules, genesis, chain.genesis_state())?;
        ConsensusCutVerifier::new(rules, genesis)?.verify(
            *candidate,
            certificate.clone(),
            transition_proof,
            predecessor,
            &resolver,
        )?;
        Ok(())
    }

    /// Verifies an ahead cut against the next local committee. Other committees require a bridge.
    pub(crate) fn verified_ahead_height(
        chain: &crate::chain::bootstrap::ChainStore,
        announcement: &CutAnnouncement,
    ) -> Result<Option<u64>, CutEngineError> {
        let rules = chain.rules();
        let genesis = chain.genesis();
        let store = chain.store();
        let predecessor = store.finalized_state(genesis, rules)?.resolved();
        let resolver =
            RocksEpochSnapshotResolver::new(store, rules, genesis, chain.genesis_state())?;
        match ConsensusCutVerifier::new(rules, genesis)?.verify_ahead_certificate(
            announcement.candidate,
            &announcement.certificate,
            predecessor,
            &resolver,
        ) {
            Ok(()) => Ok(Some(announcement.candidate.commitment().height())),
            Err(tenrai_traidag::ConsensusCutVerifierError::Cut(
                tenrai_traidag::CutValidationError::Committee,
            )) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    pub(super) fn stage_payload(
        &mut self,
        registration_height: u64,
        incoming: &CutPayload,
    ) -> Result<(), CutEngineError> {
        let candidate_id = incoming.candidate.id();
        self.begin_stage(
            candidate_id,
            registration_height,
            None,
            incoming
                .registrations
                .iter()
                .map(|work| work.header.block_id()),
            incoming
                .availability_admissions
                .iter()
                .map(|work| work.header.block_id()),
        )?;
        for work in &incoming.registrations {
            self.stage_raw_work(
                CutWorkRole::Registration,
                registration_height,
                work.header.clone(),
                work.body.clone(),
            )?;
        }
        let registered = incoming
            .registrations
            .iter()
            .map(|work| work.header.block_id())
            .collect::<BTreeSet<_>>();
        for work in &incoming.availability_admissions {
            if registered.contains(&work.header.block_id()) {
                continue;
            }
            self.stage_raw_work(
                CutWorkRole::Availability,
                registration_height,
                work.header.clone(),
                work.body.clone(),
            )?;
        }
        Ok(())
    }

    pub(super) fn stage_raw_work(
        &mut self,
        role: CutWorkRole,
        registration_height: u64,
        header: WorkHeader,
        body: WorkBody,
    ) -> Result<bool, CutEngineError> {
        let block_id = header.block_id();
        let stage = self
            .staged_cut
            .as_ref()
            .ok_or(FollowError::StagingContext)?;
        if stage.expected_role(block_id) != Some(role) {
            return Err(FollowError::StagingContext.into());
        }
        if self.pool().get(block_id).is_some() || stage.contains_any(block_id) {
            return Ok(false);
        }
        match role {
            CutWorkRole::Registration => {
                let verified = self.verify_and_authorize_raw(registration_height, header, body)?;
                let registration = self
                    .pool()
                    .registration_for_verified(&verified, registration_height)?;
                self.staged_cut
                    .as_mut()
                    .expect("the matching stage remains held")
                    .insert_registration(verified, registration)
                    .map_err(|error| stage_insert_failure(role, error))
            }
            CutWorkRole::Availability => {
                let verified =
                    self.verify_and_authorize_available_raw(registration_height, header, body)?;
                self.staged_cut
                    .as_mut()
                    .expect("the matching stage remains held")
                    .insert_availability(verified)
                    .map_err(|error| stage_insert_failure(role, error))
            }
        }
    }
}
