use super::*;

impl CutEngine {
    pub(super) fn begin_stage(
        &mut self,
        candidate_id: Hash384,
        registration_height: u64,
        sync_owner: Option<u64>,
        expected_registrations: impl IntoIterator<Item = Hash384>,
        expected_availability: impl IntoIterator<Item = Hash384>,
    ) -> Result<(), CutEngineError> {
        let expected_registrations = expected_registrations.into_iter().collect::<Vec<_>>();
        let expected_availability = expected_availability.into_iter().collect::<Vec<_>>();
        if let Some(stage) = &self.staged_cut {
            let matches = match sync_owner {
                Some(owner) => stage.matches_sync_owner(candidate_id, registration_height, owner),
                None => {
                    stage.sync_owner().is_none() && stage.matches(candidate_id, registration_height)
                }
            };
            if matches
                && stage.expects(
                    expected_registrations.iter().copied(),
                    expected_availability.iter().copied(),
                )
            {
                return Ok(());
            }
            return Err(FollowError::StagingContext.into());
        }
        self.staged_cut = Some(
            CutWorkStage::new(
                candidate_id,
                registration_height,
                sync_owner,
                expected_registrations,
                expected_availability,
                self.chain()
                    .rules()
                    .at(registration_height)
                    .admission()
                    .registration_limits(),
                self.chain()
                    .rules()
                    .at(registration_height)
                    .availability_batch_limits(),
            )
            .map_err(stage_failure)?,
        );
        Ok(())
    }

    pub(super) fn has_staged_announcement_for_owner(
        &self,
        announcement: &CutAnnouncement,
        registration_height: u64,
        sync_owner: Option<u64>,
    ) -> bool {
        self.staged_cut.as_ref().is_some_and(|stage| {
            let matches = match sync_owner {
                Some(owner) => stage.matches_sync_owner(
                    announcement.candidate.id(),
                    registration_height,
                    owner,
                ),
                None => {
                    stage.matches(announcement.candidate.id(), registration_height)
                        && stage.sync_owner().is_none()
                }
            };
            matches
                && stage.expects(
                    announcement.registrations.iter().copied(),
                    availability_ids(&announcement.availability_receipt),
                )
        })
    }

    pub(super) fn begin_owned_sync_stage(
        &mut self,
        candidate_id: Hash384,
        registration_height: u64,
        sync_owner: u64,
        expected_registrations: impl IntoIterator<Item = Hash384>,
        expected_availability: impl IntoIterator<Item = Hash384>,
    ) -> Result<(), CutEngineError> {
        let expected_registrations = expected_registrations.into_iter().collect::<Vec<_>>();
        let expected_availability = expected_availability.into_iter().collect::<Vec<_>>();
        if let Some(stage) = &self.staged_cut {
            if stage.matches_sync_owner(candidate_id, registration_height, sync_owner)
                && stage.expects(
                    expected_registrations.iter().copied(),
                    expected_availability.iter().copied(),
                )
            {
                return Ok(());
            }
            // An unowned stage for this cut may be left by an interrupted snapshot tail.
            // Stage the cut again and validate its work on the sync path.
            // Leave other cuts and active stages in place.
            if stage.sync_owner().is_some() || !stage.matches(candidate_id, registration_height) {
                return Err(FollowError::StagingContext.into());
            }
            tracing::info!(
                height = registration_height,
                cut = %candidate_id.to_hex(),
                owner = sync_owner,
                "the live sync takes over a cut whose staging nobody owns"
            );
            self.staged_cut = None;
        }
        let (head, state) = {
            let chain = self.chain();
            let view = chain
                .store()
                .finalized_state(chain.genesis(), chain.rules())?;
            (view.head(), view.resolved())
        };
        let mut stage = CutWorkStage::new(
            candidate_id,
            registration_height,
            Some(sync_owner),
            expected_registrations,
            expected_availability,
            self.chain()
                .rules()
                .at(registration_height)
                .admission()
                .registration_limits(),
            self.chain()
                .rules()
                .at(registration_height)
                .availability_batch_limits(),
        )
        .map_err(stage_failure)?;
        stage.remember_predecessor(head, state);
        self.staged_cut = Some(stage);
        Ok(())
    }

    pub(super) fn has_staged_payload(
        &self,
        payload: &CutPayload,
        registration_height: u64,
    ) -> bool {
        self.staged_cut.as_ref().is_some_and(|stage| {
            stage.sync_owner().is_none()
                && stage.matches(payload.candidate.id(), registration_height)
                && stage.expects(
                    payload
                        .registrations
                        .iter()
                        .map(|work| work.header.block_id()),
                    payload
                        .availability_admissions
                        .iter()
                        .map(|work| work.header.block_id()),
                )
        })
    }

    pub(super) fn has_owned_staged_payload(
        &self,
        payload: &CutPayload,
        registration_height: u64,
        sync_owner: u64,
    ) -> bool {
        self.staged_cut.as_ref().is_some_and(|stage| {
            stage.matches_sync_owner(payload.candidate.id(), registration_height, sync_owner)
                && stage.expects(
                    payload
                        .registrations
                        .iter()
                        .map(|work| work.header.block_id()),
                    payload
                        .availability_admissions
                        .iter()
                        .map(|work| work.header.block_id()),
                )
        })
    }

    pub(crate) fn discard_staged_cut(&mut self, candidate_id: Hash384) {
        if self
            .staged_cut
            .as_ref()
            .is_some_and(|stage| stage.candidate_id() == candidate_id)
        {
            self.staged_cut = None;
        }
    }

    /// Clears a staging context created by an unowned relay path.
    pub(crate) fn discard_unowned_staged_cut(&mut self, candidate_id: Hash384) {
        if self.staged_cut.as_ref().is_some_and(|stage| {
            stage.candidate_id() == candidate_id && stage.sync_owner().is_none()
        }) {
            self.staged_cut = None;
        }
    }

    /// For tests: a stage without an owner of a cut this node was never sent, which only a fault
    /// could leave behind.
    #[cfg(test)]
    pub(crate) fn begin_unowned_stage_for_test(
        &mut self,
        candidate_id: Hash384,
        registration_height: u64,
    ) -> Result<(), CutEngineError> {
        self.begin_stage(candidate_id, registration_height, None, [], [])
    }

    /// The height whose certified cut a sync worker is collecting work for. Its certificate was
    /// verified before the stage began, so that height is final whatever this node would vote.
    pub(crate) fn sync_staged_height(&self) -> Option<u64> {
        self.staged_cut
            .as_ref()
            .filter(|stage| stage.sync_owner().is_some())
            .map(CutWorkStage::registration_height)
    }

    /// Drops a stale sync stage without disturbing a newer owner.
    pub(crate) fn discard_owned_sync_stage(&mut self, candidate_id: Hash384, sync_owner: u64) {
        if self.staged_cut.as_ref().is_some_and(|stage| {
            stage.candidate_id() == candidate_id && stage.sync_owner() == Some(sync_owner)
        }) {
            self.staged_cut = None;
        }
    }

    pub(crate) fn staged_work_for(&self, candidate_id: Hash384) -> Vec<VerifiedRawWork> {
        self.staged_cut
            .as_ref()
            .filter(|stage| stage.candidate_id() == candidate_id)
            .map(CutWorkStage::verified_work)
            .unwrap_or_default()
    }

    pub(crate) fn staged_tenq_cache_keys(&self) -> BTreeSet<tenrai_traidag::TenQCacheKey> {
        self.staged_cut
            .as_ref()
            .map(CutWorkStage::tenq_cache_keys)
            .unwrap_or_default()
    }

    pub(crate) fn raw_work_for(
        &self,
        candidate_id: Hash384,
        block_id: Hash384,
    ) -> Result<RawWorkPayload, CutEngineError> {
        let (header, body) = self.work_parts_for(candidate_id, block_id)?;
        Ok(RawWorkPayload {
            header: header.clone(),
            body: body.clone(),
        })
    }

    pub(in crate::chain) fn work_parts_for(
        &self,
        candidate_id: Hash384,
        block_id: Hash384,
    ) -> Result<(&WorkHeader, &WorkBody), CutEngineError> {
        if let Some(held) = self.pool().get(block_id) {
            return Ok((&held.header, &held.body));
        }
        let staged = self
            .staged_cut
            .as_ref()
            .filter(|stage| stage.candidate_id() == candidate_id)
            .and_then(|stage| stage.raw(block_id))
            .ok_or(WorkPoolError::MissingArtifact)?;
        Ok((&staged.header, &staged.body))
    }

    pub(super) fn validate_raw_work(
        &self,
        work: &[RawWorkPayload],
        role: CutWorkRole,
    ) -> Result<Vec<Hash384>, CutEngineError> {
        self.validate_work_count(work.len(), role)?;
        let block_ids = announced_raw_work_ids(work, role)?;
        let limits = self.raw_work_batch_limits(role);
        let mut usage = RegistrationBatchUsage {
            blocks: 0,
            encoded_bytes: 0,
            logical_mass: 0,
            authorizations: 0,
        };
        for work in work {
            usage.blocks = usage
                .blocks
                .checked_add(1)
                .ok_or_else(|| work_arithmetic_error(role))?;
            usage.encoded_bytes = usage
                .encoded_bytes
                .checked_add(u64::from(work.header.payload_length()))
                .ok_or_else(|| work_arithmetic_error(role))?;
            usage.logical_mass = usage
                .logical_mass
                .checked_add(work.header.payload_mass())
                .ok_or_else(|| work_arithmetic_error(role))?;
            let authorizations = work
                .body
                .transactions()
                .iter()
                .try_fold(0_u32, |total, tx| {
                    total
                        .checked_add(tx.signature_check_count())
                        .ok_or_else(|| work_arithmetic_error(role))
                })?;
            usage.authorizations = usage
                .authorizations
                .checked_add(authorizations)
                .ok_or_else(|| work_arithmetic_error(role))?;
            if usage.blocks > limits.blocks
                || usage.encoded_bytes > limits.encoded_bytes
                || usage.logical_mass > limits.logical_mass
                || usage.authorizations > limits.authorizations
            {
                return Err(work_resource_error(role).into());
            }
        }
        Ok(block_ids)
    }

    fn raw_work_batch_limits(&self, role: CutWorkRole) -> RawWorkBatchLimits {
        match role {
            CutWorkRole::Registration => {
                let limits = self
                    .chain()
                    .rules()
                    .widest()
                    .admission()
                    .registration_limits();
                RawWorkBatchLimits {
                    blocks: limits.blocks,
                    encoded_bytes: limits.encoded_bytes,
                    logical_mass: limits.logical_mass,
                    authorizations: limits.authorizations,
                }
            }
            CutWorkRole::Availability => {
                let limits = self.chain().rules().widest().availability_batch_limits();
                RawWorkBatchLimits {
                    blocks: limits.max_entries,
                    encoded_bytes: limits.max_encoded_bytes,
                    logical_mass: limits.max_logical_mass,
                    authorizations: limits.max_authorizations,
                }
            }
        }
    }

    pub(super) fn validate_announced_work_ids(
        &self,
        registrations: &[Hash384],
        availability: &[Hash384],
    ) -> Result<(), CutEngineError> {
        self.validate_work_count(registrations.len(), CutWorkRole::Registration)?;
        self.validate_work_count(availability.len(), CutWorkRole::Availability)?;
        announced_ids(registrations, CutWorkRole::Registration)?;
        announced_ids(availability, CutWorkRole::Availability)?;
        Ok(())
    }

    fn ensure_anchor_capacity(
        &self,
        registration_height: u64,
        counts: BTreeMap<u64, u32>,
    ) -> Result<(), CutEngineError> {
        let chain = self.chain();
        let daa = chain
            .store()
            .finalized_state(chain.genesis(), chain.rules())?
            .daa_record()?
            .state()?;
        ensure_anchor_capacity_in(&daa, registration_height, &counts)
    }

    /// Canonicalizes locally derived registrations before reproducing a cut.
    pub(crate) fn validate_candidate_registrations(
        &self,
        candidate: &CutCandidate,
        registration_height: u64,
        mut registrations: Vec<WorkRegistration>,
    ) -> Result<Vec<WorkRegistration>, CutEngineError> {
        self.validate_registration_count(registrations.len())?;
        let previous_cut_id = candidate.commitment().previous_cut_id();
        registrations.sort_unstable_by_key(|entry| {
            (
                entry.registered.anchor_height(),
                entry.registered.registration_priority(previous_cut_id),
                entry.registered.block_id(),
            )
        });
        let entries = registrations.iter().map(|entry| entry.registered).collect();
        match RegistrationBatch::validate(
            registration_height,
            previous_cut_id,
            entries,
            self.chain()
                .rules()
                .at(registration_height)
                .admission()
                .registration_limits(),
            candidate.commitment().registration_root(),
        ) {
            Ok(_) => {}
            Err(RegistrationBatchError::RootMismatch) => {
                return Err(FollowError::CommitmentMismatch.into());
            }
            Err(error) => return Err(WorkPoolError::Batch(error).into()),
        }

        let mut counts = BTreeMap::<u64, u32>::new();
        for registration in &registrations {
            increment_anchor_count(&mut counts, registration.registered.anchor_height())?;
        }
        self.ensure_anchor_capacity(registration_height, counts)?;
        Ok(registrations)
    }

    pub(in crate::chain) fn validate_registration_count(
        &self,
        count: usize,
    ) -> Result<(), CutEngineError> {
        self.validate_work_count(count, CutWorkRole::Registration)
    }

    fn validate_work_count(&self, count: usize, role: CutWorkRole) -> Result<(), CutEngineError> {
        let limit = usize::try_from(self.raw_work_batch_limits(role).blocks)
            .map_err(|_| work_limit_error(role))?;
        (count <= limit)
            .then_some(())
            .ok_or_else(|| work_limit_error(role).into())
    }

    pub(crate) fn validate_follow_context(
        &self,
        candidate: &CutCandidate,
    ) -> Result<u64, CutEngineError> {
        let head = self.chain().finalized_head()?;
        let commitment = candidate.commitment();
        if commitment.chain_id() != self.chain().genesis().chain_id() {
            return Err(FollowError::ChainId.into());
        }
        let expected_height = head.height().checked_add(1).ok_or(FollowError::Height)?;
        let expected_rules = self.chain().rules().id_at(expected_height);
        if commitment.protocol_version() != expected_rules.protocol_version {
            return Err(FollowError::Protocol.into());
        }
        if commitment.height() != expected_height {
            return Err(FollowError::Height.into());
        }
        if commitment.previous_cut_id() != head.cut_id() {
            return Err(FollowError::Predecessor.into());
        }
        let expected_pacing_slot = head
            .pacing_slot()
            .checked_add(1)
            .ok_or(FollowError::PacingSlot)?;
        if commitment.pacing_slot() != expected_pacing_slot {
            return Err(FollowError::PacingSlot.into());
        }
        if commitment.params_hash() != expected_rules.params_hash {
            return Err(FollowError::Parameters.into());
        }
        self.chain()
            .require_trusted_checkpoint_head(FinalizedHead::from_candidate(*candidate))?;
        Ok(expected_height)
    }

    /// The next cut moves to a later protocol version than this release knows for its height,
    /// and the committee this node knows certified it: the network follows a later release.
    pub(crate) fn newer_rules(
        &self,
        announcement: &CutAnnouncement,
    ) -> Result<Option<NewerRules>, CutEngineError> {
        let chain = self.chain();
        let view = chain
            .store()
            .finalized_state(chain.genesis(), chain.rules())?;
        let previous = view.head();
        let commitment = announcement.candidate.commitment();
        let Some(height) = previous.height().checked_add(1) else {
            return Ok(None);
        };
        let later = CertifiedCut::certifies_later_rules(
            announcement.candidate,
            &announcement.certificate,
            previous,
            chain.rules().id_at(height),
            &view.successor_committee()?,
        );
        Ok(later.then_some(NewerRules {
            height: commitment.height(),
            protocol_version: commitment.protocol_version(),
        }))
    }

    pub(super) fn next_registration_height(&self) -> Result<u64, CutEngineError> {
        self.chain()
            .finalized_head()?
            .height()
            .checked_add(1)
            .ok_or_else(|| FollowError::Height.into())
    }
}

pub(super) fn ensure_anchor_capacity_in(
    daa: &DaaControllerState,
    registration_height: u64,
    counts: &BTreeMap<u64, u32>,
) -> Result<(), CutEngineError> {
    for (&anchor_height, &count) in counts {
        let remaining = daa
            .remaining_anchor_registration_capacity_for_cut(registration_height, anchor_height)
            .map_err(WorkPoolError::from)?;
        if count > remaining {
            return Err(FollowError::AnchorRegistrationCapacity.into());
        }
    }
    Ok(())
}

fn increment_anchor_count(
    counts: &mut BTreeMap<u64, u32>,
    anchor_height: u64,
) -> Result<(), CutEngineError> {
    let count = counts.entry(anchor_height).or_default();
    *count = count
        .checked_add(1)
        .ok_or(FollowError::RegistrationArithmetic)?;
    Ok(())
}

fn stage_failure(error: CutStageError) -> CutEngineError {
    match error {
        CutStageError::RegistrationResourceLimit => FollowError::RegistrationResources,
        CutStageError::AvailabilityResourceLimit => FollowError::AvailabilityResources,
        CutStageError::Arithmetic => FollowError::RegistrationArithmetic,
        CutStageError::DuplicateWork => FollowError::DuplicateRegistration,
        CutStageError::HeightMismatch
        | CutStageError::RoleMismatch
        | CutStageError::UnexpectedWork => FollowError::StagingContext,
    }
    .into()
}

pub(super) fn stage_insert_failure(role: CutWorkRole, error: CutStageError) -> CutEngineError {
    match error {
        CutStageError::Arithmetic => work_arithmetic_error(role).into(),
        CutStageError::DuplicateWork => work_duplicate_error(role).into(),
        error => stage_failure(error),
    }
}

fn work_limit_error(role: CutWorkRole) -> FollowError {
    match role {
        CutWorkRole::Registration => FollowError::RegistrationLimit,
        CutWorkRole::Availability => FollowError::AvailabilityLimit,
    }
}

fn work_resource_error(role: CutWorkRole) -> FollowError {
    match role {
        CutWorkRole::Registration => FollowError::RegistrationResources,
        CutWorkRole::Availability => FollowError::AvailabilityResources,
    }
}

fn work_arithmetic_error(role: CutWorkRole) -> FollowError {
    match role {
        CutWorkRole::Registration => FollowError::RegistrationArithmetic,
        CutWorkRole::Availability => FollowError::AvailabilityArithmetic,
    }
}

fn work_duplicate_error(role: CutWorkRole) -> FollowError {
    match role {
        CutWorkRole::Registration => FollowError::DuplicateRegistration,
        CutWorkRole::Availability => FollowError::DuplicateAvailability,
    }
}

fn announced_raw_work_ids(
    work: &[RawWorkPayload],
    role: CutWorkRole,
) -> Result<Vec<Hash384>, CutEngineError> {
    let block_ids = work
        .iter()
        .map(|entry| entry.header.block_id())
        .collect::<Vec<_>>();
    announced_ids(&block_ids, role)?;
    Ok(block_ids)
}

fn announced_ids(ids: &[Hash384], role: CutWorkRole) -> Result<(), CutEngineError> {
    let mut seen = BTreeSet::new();
    for block_id in ids {
        if *block_id == Hash384::ZERO {
            return Err(FollowError::ZeroWorkId.into());
        }
        if !seen.insert(*block_id) {
            return Err(work_duplicate_error(role).into());
        }
    }
    Ok(())
}
