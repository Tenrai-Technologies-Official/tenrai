use super::*;

pub(super) fn require_referenced_available_work(
    store: &TraiDagStore,
    rules: RuleSchedule,
    predecessor_queue: &AvailabilityQueue,
    post_queue: &AvailabilityQueue,
    admitted: &BTreeMap<Hash384, AvailabilityQueueEntry>,
) -> Result<BTreeMap<Hash384, AvailableWorkRecord>, ValidatedCutInstallError> {
    let mut expected = BTreeMap::new();
    for entry in predecessor_queue.entries() {
        expected.insert(entry.descriptor().block_id(), *entry);
    }
    for entry in post_queue.entries() {
        let block_id = entry.descriptor().block_id();
        if admitted.contains_key(&block_id) {
            continue;
        }
        if let Some(previous) = expected.get(&block_id) {
            if previous != entry {
                return Err(ValidatedCutInstallError::AvailabilityCarryMissing);
            }
        } else {
            expected.insert(block_id, *entry);
        }
    }
    if expected.is_empty() {
        return Ok(BTreeMap::new());
    }

    let keys = expected
        .keys()
        .map(|block_id| block_id.0)
        .collect::<Vec<_>>();
    let key_refs = keys.iter().map(|key| key.as_slice()).collect::<Vec<_>>();
    let stored = store.get_values(schema::CF_WORK_AVAILABILITY, &key_refs)?;
    let mut records = BTreeMap::new();
    for ((block_id, entry), bytes) in expected.into_iter().zip(stored) {
        let Some(bytes) = bytes else {
            return Err(ValidatedCutInstallError::AvailabilityCarryMissing);
        };
        let record = AvailableWorkRecord::decode_for_block(block_id, &bytes, rules)
            .map_err(ValidatedCutInstallError::AvailabilityWork)?;
        if record.entry() != entry {
            return Err(ValidatedCutInstallError::AvailabilityCarryMissing);
        }
        records.insert(block_id, record);
    }
    Ok(records)
}

pub(super) fn validate_selected_retained_work(
    rules: RuleSchedule,
    registration: &crate::CutRegistrationRecord,
    available: &BTreeMap<Hash384, AvailableWorkRecord>,
    retained: &[RetainedWork],
) -> Result<(), ValidatedCutInstallError> {
    let registrations = registration.registrations();
    if registrations.len() != retained.len()
        || registrations
            .iter()
            .zip(retained)
            .any(|((block_id, height), work)| {
                work.block_id() != *block_id || work.registration_height() != *height
            })
    {
        return Err(ValidatedCutInstallError::AvailabilityRetainedWorkSet);
    }
    for (block_id, work) in registrations
        .iter()
        .map(|(block_id, _)| *block_id)
        .zip(retained)
    {
        let raw = available
            .get(&block_id)
            .ok_or(ValidatedCutInstallError::AvailabilityRetainedWorkSet)?;
        let (header, body, _) = RetainedWork::decode(block_id, work.header(), work.body(), rules)?;
        if &header != raw.header() || &body != raw.body() {
            return Err(ValidatedCutInstallError::AvailabilityRetainedWorkMismatch);
        }
    }
    Ok(())
}

impl TraiDagStore {
    pub fn install_validated_cut(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        request: &ValidatedCutInstall,
        limits: CertifiedCutInstallLimits,
    ) -> Result<CertifiedCutInstallOutcome, ValidatedCutInstallError> {
        let install = self.certified_install(genesis, rules, request.clone())?;
        Ok(self.install_certified_cut(&install, limits)?)
    }

    /// Validates a cut and runs every install check without writing it, so the caller can do the
    /// slow part before it takes its own locks. The cut's records move into the checked install.
    pub fn check_validated_cut(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        request: ValidatedCutInstall,
        limits: CertifiedCutInstallLimits,
    ) -> Result<CheckedCutInstall, ValidatedCutInstallError> {
        let height = request.certified.candidate().commitment().height();
        let started = std::time::Instant::now();
        let install = self.certified_install(genesis, rules, request)?;
        let certified = started.elapsed();
        let release = self.check_certified_cut(&install, limits)?;
        tracing::debug!(
            height,
            certified = certified.as_millis(),
            checked = started.elapsed().saturating_sub(certified).as_millis(),
            "store checked a cut"
        );
        Ok(CheckedCutInstall {
            install,
            limits,
            release,
        })
    }

    /// Writes a checked cut, unless the head moved since its checks ran.
    pub fn install_checked_cut(
        &self,
        checked: &CheckedCutInstall,
    ) -> Result<CertifiedCutInstallOutcome, CertifiedCutInstallError> {
        self.install_checked_certified_cut(&checked.install, checked.limits, &checked.release)
    }

    fn certified_install(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        request: ValidatedCutInstall,
    ) -> Result<CertifiedCutInstall, ValidatedCutInstallError> {
        let started = std::time::Instant::now();
        let genesis_head = genesis.finalized_head();
        let genesis_state = self
            .finalized_state_at(
                genesis,
                rules,
                FinalizedStateLocator::new(0, genesis_head.cut_id(), genesis_head.state_root()),
            )?
            .resolved();

        let predecessor = self.finalized_state(genesis, rules)?;
        let head = predecessor.head();
        let resolved = predecessor.resolved();
        let emission = predecessor.emission_record()?;
        predecessor.daa_record()?;
        let predecessor_availability_queue = predecessor.availability_queue()?;
        let views = started.elapsed();

        let resolver = RocksEpochSnapshotResolver::new(self, rules, genesis, genesis_state)?;
        let certified = ConsensusCutVerifier::new(rules, genesis)?.verify(
            request.certified.candidate(),
            request.certified.certificate().clone(),
            request.transition_proof(),
            resolved,
            &resolver,
        )?;
        let verified = started.elapsed();
        let profile = rules.at(certified.candidate().commitment().height());
        if profile.tsp2_parameters().private_profile().is_none()
            && certified.candidate().state().compute_root()
                != tenrai_traidag::disabled_compute_root()
        {
            return Err(CertifiedCutInstallError::PrivateStateOutsideRules.into());
        }
        request.emission.require_candidate(certified.candidate())?;
        if request.emission_accounting.commitment()
            != certified.candidate().state().emission_accounting_root()
        {
            return Err(ValidatedCutInstallError::EmissionAccountingRoot);
        }
        validate_availability_queue(certified.candidate(), request.availability_queue())?;
        let prechecked = request.availability_prechecked == Some((head, certified.candidate()));
        if !prechecked {
            validate_availability_artifacts(
                self,
                rules,
                certified.candidate(),
                &predecessor,
                &predecessor_availability_queue,
                request.availability_queue(),
                request.registration.as_ref(),
                &request.retained_work,
                request.availability_artifacts(),
            )?;
        }
        let availability = started.elapsed();
        let accounting = request
            .emission_accounting
            .accounting(profile.emission(), profile.execution_rules().chain_id())?;
        if accounting.last_applied_schedule_height() != certified.candidate().state().height() {
            return Err(ValidatedCutInstallError::EmissionAccountingHeight);
        }

        let prepared = PreparedEmissionTransition::prepare(
            rules,
            resolved,
            emission,
            certified.candidate(),
            request.emission.successor(),
        )?;
        if prepared != request.emission {
            return Err(ValidatedCutInstallError::TransitionContext);
        }

        let finalized = tenrai_traidag::FinalizedHead::decode_record(&certified.head().encode())?;
        super::super::super::transaction_location::validate_install_records(
            &request.finalized_transactions,
            finalized,
            request.execution.work_ids(),
            profile.execution_limits().max_authorizations,
        )?;

        let records = started.elapsed();
        let committee_members =
            self.validate_candidate_committee_members(rules, &request, &certified)?;
        let committee = started.elapsed();

        if let Some(registration) = &request.registration {
            registration.require_finalized_cut(
                tenrai_traidag::FinalizedHead::decode_record(&certified.head().encode())?,
                certified.candidate().commitment(),
            )?;
        }
        let ValidatedCutInstall {
            availability_receipt,
            transition_proof,
            parent_precommit_receipt,
            emission_accounting,
            execution,
            daa_state,
            availability_queue,
            availability_artifacts,
            state_nodes,
            state_values,
            application,
            finalized_transactions,
            registration,
            retained_work,
            summary,
            ..
        } = request;
        let install = CertifiedCutInstall::from_verified(
            &certified,
            profile.id(),
            availability_receipt,
            profile.availability_batch_limits(),
            transition_proof,
            parent_precommit_receipt,
            head,
            execution,
            daa_state,
            availability_queue,
            availability_artifacts,
            prepared.successor(),
            emission_accounting,
            state_nodes,
            state_values,
            application,
            finalized_transactions,
            profile.execution_limits().max_authorizations,
        )?
        .with_history(registration, retained_work)
        .with_summary(summary)
        .with_committee_members(committee_members);
        tracing::debug!(
            height = certified.candidate().commitment().height(),
            views = views.as_millis(),
            verify = verified.saturating_sub(views).as_millis(),
            availability = availability.saturating_sub(verified).as_millis(),
            records = records.saturating_sub(availability).as_millis(),
            committee = committee.saturating_sub(records).as_millis(),
            assemble = started.elapsed().saturating_sub(committee).as_millis(),
            prechecked,
            "store certified a cut"
        );
        Ok(install)
    }

    /// Runs the availability checks of a cut's install while the votes on the cut are
    /// collected: they need no certificate. `None` when the head is no longer `predecessor`;
    /// the install then checks the records itself.
    pub fn precheck_availability(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        predecessor: tenrai_traidag::FinalizedHead,
        candidate: CutCandidate,
        availability_queue: &AvailabilityQueue,
        parts: CutAvailabilityParts,
    ) -> Result<Option<PrecheckedAvailability>, ValidatedCutInstallError> {
        let view = self.finalized_state(genesis, rules)?;
        if view.head() != predecessor {
            return Ok(None);
        }
        let predecessor_queue = view.availability_queue()?;
        validate_availability_queue(candidate, availability_queue)?;
        validate_availability_artifacts(
            self,
            rules,
            candidate,
            &view,
            &predecessor_queue,
            availability_queue,
            Some(&parts.registration),
            &parts.retained_work,
            parts.artifacts.as_ref(),
        )?;
        Ok(Some(PrecheckedAvailability {
            head: predecessor,
            candidate,
            parts,
        }))
    }

    fn validate_candidate_committee_members(
        &self,
        rules: RuleSchedule,
        request: &ValidatedCutInstall,
        certified: &CertifiedCut,
    ) -> Result<Option<CommitteeMembers>, ValidatedCutInstallError> {
        let state = certified.candidate().state();
        let reader = StagedStateNodes::new(self, &request.state_nodes);
        let epoch_state = EpochState::from_root(state.epoch_state_root());
        epoch_state.validate_for_finalized_height(rules, &reader, state.height())?;

        let epochs = rules.at(state.height()).epoch_rules();
        let epoch = epochs.epoch_at_finalized_height(state.height());
        let successor_height = state
            .height()
            .checked_add(1)
            .ok_or(EpochStateError::HeightOverflow)?;
        let successor_epoch = epochs.epoch_at_finalized_height(successor_height);
        let current = epoch_state
            .snapshot(rules, &reader, epoch)?
            .ok_or(ValidatedCutInstallError::CandidateSnapshotMissing)?;
        let successor = epoch_state
            .snapshot(rules, &reader, successor_epoch)?
            .ok_or(ValidatedCutInstallError::CandidateSnapshotMissing)?;
        let mut roots = vec![
            current.committee_members_root(),
            successor.committee_members_root(),
        ];
        roots.sort_unstable();
        roots.dedup();

        match request.committee_members.as_ref() {
            Some(members) => {
                let members_root = members.root().map_err(CommitteeMembersStoreError::from)?;
                if !roots.contains(&members_root) {
                    return Err(ValidatedCutInstallError::CommitteeMembersRoot);
                }
                for root in roots.iter().copied().filter(|root| *root != members_root) {
                    if self.committee_members(rules, root).is_err() {
                        return Err(ValidatedCutInstallError::CommitteeMembersMissing);
                    }
                }
                Ok(Some(members.clone()))
            }
            None => {
                for root in roots {
                    if self.committee_members(rules, root).is_err() {
                        return Err(ValidatedCutInstallError::CommitteeMembersMissing);
                    }
                }
                Ok(None)
            }
        }
    }
}

pub(super) struct StagedStateNodes<'a> {
    pub(super) store: &'a TraiDagStore,
    pub(super) staged: BTreeMap<Hash384, &'a [u8]>,
}

impl<'a> StagedStateNodes<'a> {
    pub(super) fn new(store: &'a TraiDagStore, writes: &'a [StateWrite]) -> Self {
        Self {
            store,
            staged: writes
                .iter()
                .map(|write| (write.key(), write.value()))
                .collect(),
        }
    }
}

impl NodeReader for StagedStateNodes<'_> {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        if let Some(bytes) = self.staged.get(&id) {
            return Ok(Some(bytes.to_vec()));
        }
        NodeReader::read_node(&self.store.state_node_reader(), id)
    }
}
