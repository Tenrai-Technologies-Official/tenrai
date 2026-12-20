use super::*;
use rocksdb::ReadOptions;

impl TraiDagStore {
    /// Resolves only the data needed to validate a live work anchor.
    pub fn finalized_anchor_at(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        height: u64,
    ) -> Result<(ResolvedFinalizedState, FinalizedAnchorDescriptor), FinalizedAnchorStoreError>
    {
        let _guard = self
            .install_lock
            .lock()
            .map_err(|_| FinalizedAnchorStoreError::LockPoisoned)?;
        self.require_finalized_state_context(genesis, rules)?;
        let current = self
            .read_finalized_head_record()
            .map_err(FinalizedStateStoreError::from)?;
        self.require_current_head(rules, current)?;
        self.finalized_anchor_at_locked(genesis, rules, current, height)
    }

    /// Resolves a retained anchor by the work reference carried in a work header.
    pub fn finalized_anchor_by_work_ref(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        work_ref: Hash384,
    ) -> Result<
        Option<(ResolvedFinalizedState, FinalizedAnchorDescriptor)>,
        FinalizedAnchorStoreError,
    > {
        let _guard = self
            .install_lock
            .lock()
            .map_err(|_| FinalizedAnchorStoreError::LockPoisoned)?;
        self.finalized_anchor_by_work_ref_locked(genesis, rules, work_ref)
    }

    /// Resolves the same retained anchor without waiting for an install to finish.
    pub fn try_finalized_anchor_by_work_ref(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        work_ref: Hash384,
    ) -> Result<
        Option<(ResolvedFinalizedState, FinalizedAnchorDescriptor)>,
        FinalizedAnchorStoreError,
    > {
        let _guard = super::super::install_lock_capability::try_acquire(self)?;
        self.finalized_anchor_by_work_ref_locked(genesis, rules, work_ref)
    }

    fn finalized_anchor_by_work_ref_locked(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        work_ref: Hash384,
    ) -> Result<
        Option<(ResolvedFinalizedState, FinalizedAnchorDescriptor)>,
        FinalizedAnchorStoreError,
    > {
        self.require_finalized_state_context(genesis, rules)?;
        let current = self
            .read_finalized_head_record()
            .map_err(FinalizedStateStoreError::from)?;
        self.require_current_head(rules, current)?;

        let genesis_head = genesis.finalized_head();
        if work_ref == genesis_head.cut_id() {
            return self
                .finalized_anchor_at_locked(genesis, rules, current, 0)
                .map(Some);
        }

        let cut = self.cf(CF_CUT).map_err(FinalizedStateStoreError::from)?;
        let Some(raw) = self
            .db
            .get_cf(&cut, work_ref.as_bytes())
            .map_err(FinalizedStateStoreError::from)?
        else {
            return Ok(None);
        };
        let record = RawCertifiedCutRecord::decode_with_limits(
            &raw,
            rules.widest_committee_limits().max_active_validators,
            rules.widest().availability_batch_limits(),
            Some(work_ref),
        )
        .map_err(FinalizedStateRecordError::from)
        .map_err(FinalizedStateStoreError::from)?;
        let candidate = record.candidate();
        let locator = FinalizedStateLocator::new(
            candidate.commitment().height(),
            work_ref,
            candidate.state().root(),
        );
        self.finalized_anchor_from_locator_locked(genesis, rules, current, locator)
            .map(Some)
    }

    fn finalized_anchor_at_locked(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        current: tenrai_traidag::DecodedFinalizedHeadRecord,
        height: u64,
    ) -> Result<(ResolvedFinalizedState, FinalizedAnchorDescriptor), FinalizedAnchorStoreError>
    {
        if height > current.height() {
            return Err(FinalizedStateStoreError::StateAfterHead.into());
        }

        let locator = if height == 0 {
            let head = genesis.finalized_head();
            FinalizedStateLocator::new(0, head.cut_id(), head.state_root())
        } else if height == current.height() {
            FinalizedStateLocator::new(current.height(), current.cut_id(), current.state_root())
        } else {
            self.finalized_locator_at(genesis, rules, height)?
                .ok_or(FinalizedAnchorStoreError::AnchorMissing)?
        };
        self.finalized_anchor_from_locator_locked(genesis, rules, current, locator)
    }

    fn finalized_anchor_from_locator_locked(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        current: tenrai_traidag::DecodedFinalizedHeadRecord,
        locator: FinalizedStateLocator,
    ) -> Result<(ResolvedFinalizedState, FinalizedAnchorDescriptor), FinalizedAnchorStoreError>
    {
        if locator.height() > current.height() {
            return Err(FinalizedStateStoreError::StateAfterHead.into());
        }
        if locator.height() == current.height()
            && (locator.cut_id() != current.cut_id()
                || locator.state_root() != current.state_root())
        {
            return Err(FinalizedStateStoreError::CurrentHeadMismatch.into());
        }
        let resolved = self.resolve_evidence_predecessor(genesis, rules, locator)?;
        let daa = self.load_daa_record(rules, resolved.state())?;
        let descriptor = derive_finalized_anchor(rules, resolved, daa)?;
        Ok((resolved, descriptor))
    }

    /// Validates the context for a historical-evidence resolver without loading unrelated state.
    pub(crate) fn require_evidence_context(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
    ) -> Result<(), FinalizedStateStoreError> {
        let _guard = self
            .install_lock
            .lock()
            .map_err(|_| FinalizedStateStoreError::LockPoisoned)?;
        self.require_finalized_state_context(genesis, rules)?;
        let current = self.read_finalized_head_record()?;
        self.require_current_head(rules, current)?;
        Ok(())
    }

    pub(crate) fn state_node_reader(&self) -> StateNodeReader<'_> {
        StateNodeReader { store: self }
    }

    pub(in crate::rocks) fn load_daa_record(
        &self,
        rules: RuleSchedule,
        state: StateCommitment,
    ) -> Result<DaaControllerStateRecord, FinalizedStateStoreError> {
        let root = state.daa_root();
        let bytes = self
            .db
            .get_cf(&self.cf(schema::CF_DAA_STATE)?, root.as_bytes())?
            .ok_or(FinalizedStateStoreError::DaaStateMissing)?;
        let record = DaaControllerStateRecord::from_bytes(&bytes)?;
        if record.commitment() != root {
            return Err(FinalizedStateStoreError::DaaStateRootMismatch);
        }
        record.require_post_state_height(state.height())?;
        let controller = record.state()?;
        let profile = rules.at(state.height());
        if controller.parameters() != profile.daa()
            || controller.capacity_profile() != profile.admission()
            || controller.controller_segment_id() != profile.controller_segment_id()
        {
            return Err(FinalizedStateStoreError::DaaStateProfileMismatch);
        }
        Ok(record)
    }

    pub(crate) fn read_finalized_head_record(
        &self,
    ) -> Result<tenrai_traidag::DecodedFinalizedHeadRecord, FinalizedStateRecordError> {
        self.read_finalized_head_record_with(&ReadOptions::default())
    }

    fn read_finalized_head_record_with(
        &self,
        reads: &ReadOptions,
    ) -> Result<tenrai_traidag::DecodedFinalizedHeadRecord, FinalizedStateRecordError> {
        let bytes = self
            .db
            .get_cf_opt(&self.cf(CF_META)?, FINALIZED_HEAD_KEY, reads)?
            .ok_or(StoreError::FinalizedHeadMissing)?;
        FinalizedHead::decode_record(&bytes)
            .map_err(|_| StoreError::FinalizedHeadMalformed)
            .map_err(FinalizedStateRecordError::from)
    }

    pub(crate) fn resolve_finalized_state_record(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        height: u64,
        cut_id: Hash384,
        state_root: Hash384,
    ) -> Result<ResolvedFinalizedState, FinalizedStateRecordError> {
        let (resolved, candidate) =
            self.resolve_indexed_finalized_state_candidate_record(genesis, rules, height)?;
        if candidate.id() != cut_id {
            return Err(FinalizedStateRecordError::HeightMismatch);
        }
        if resolved.state().root() != state_root {
            return Err(FinalizedStateRecordError::StateRoot);
        }
        Ok(resolved)
    }

    /// Resolves one indexed cut and its committed state after every retained finality record
    /// agrees. Work bodies are not consulted, so this remains usable on a pruned node.
    pub(in crate::rocks) fn resolve_indexed_finalized_state_candidate_record(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        height: u64,
    ) -> Result<(ResolvedFinalizedState, CutCandidate), FinalizedStateRecordError> {
        let indexed_cut = self
            .db
            .get_cf(&self.cf(schema::CF_CUT_HEIGHT)?, height.to_be_bytes())?
            .ok_or(FinalizedStateRecordError::HeightMissing)?;
        let cut_id = Hash384(
            indexed_cut
                .as_slice()
                .try_into()
                .map_err(|_| FinalizedStateRecordError::HeightMismatch)?,
        );

        let verified = self
            .db
            .get_cf(&self.cf(CF_VERIFIED_FINALITY)?, cut_id.as_bytes())?
            .ok_or(FinalizedStateRecordError::VerificationMissing)?;
        let verified = FinalizedHead::decode_record(&verified)
            .map_err(|_| FinalizedStateRecordError::VerificationMalformed)?;
        let expected = rules.id_at(height);
        if verified.chain_id() != genesis.chain_id()
            || verified.protocol_version() != expected.protocol_version
            || verified.params_hash() != expected.params_hash
            || verified.height() != height
            || verified.cut_id() != cut_id
        {
            return Err(FinalizedStateRecordError::VerificationMismatch);
        }
        let state_root = verified.state_root();

        let raw = self
            .db
            .get_cf(&self.cf(CF_CUT)?, cut_id.as_bytes())?
            .ok_or(FinalizedStateRecordError::CutMissing)?;
        let record = RawCertifiedCutRecord::decode_with_limits(
            &raw,
            rules.widest_committee_limits().max_active_validators,
            rules.widest().availability_batch_limits(),
            Some(cut_id),
        )?;
        let candidate = record.candidate();
        let commitment = candidate.commitment();
        if commitment.chain_id() != genesis.chain_id() || commitment.rules() != expected {
            return Err(FinalizedStateRecordError::CutIdentity);
        }
        if commitment.height() != height {
            return Err(FinalizedStateRecordError::CutHeight);
        }
        if commitment.post_state_root() != state_root {
            return Err(FinalizedStateRecordError::CutStateRoot);
        }
        if FinalizedHead::from_candidate(candidate).encode() != verified.encode() {
            return Err(FinalizedStateRecordError::VerificationMismatch);
        }

        let durable_state = self
            .db
            .get_cf(&self.cf(CF_CUT_STATE)?, cut_id.as_bytes())?
            .ok_or(FinalizedStateRecordError::StateMissing)?;
        let state = StateCommitment::from_bytes(&durable_state)?;
        if state != candidate.state() {
            return Err(FinalizedStateRecordError::StateMismatch);
        }
        if state.height() != height || state.root() != state_root {
            return Err(FinalizedStateRecordError::StateRoot);
        }
        let resolved = self.resolve_profiled_finalized_state(
            rules,
            FinalizedHead::from_candidate(candidate),
            state,
        )?;
        Ok((resolved, candidate))
    }

    /// Loads and validates the state committed by the current finalized head.
    pub fn finalized_state(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
    ) -> Result<FinalizedStateView<'_>, FinalizedStateStoreError> {
        let guard = self
            .acquire_install_lock()
            .map_err(|_| FinalizedStateStoreError::LockPoisoned)?;
        self.finalized_state_locked(&guard, genesis, rules)
    }

    /// Loads the verified current state if the install lock is available.
    pub fn try_finalized_state(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
    ) -> Result<FinalizedStateView<'_>, FinalizedStateStoreError> {
        let guard = super::super::install_lock_capability::try_acquire(self)?;
        self.finalized_state_locked(&guard, genesis, rules)
    }

    /// Reuses the caller's store-bound install capability without relocking its mutex.
    pub(crate) fn finalized_state_locked(
        &self,
        guard: &StoreInstallLockGuard<'_>,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
    ) -> Result<FinalizedStateView<'_>, FinalizedStateStoreError> {
        if !guard.guards(self) {
            return Err(FinalizedStateStoreError::InstallLockMismatch);
        }
        self.require_finalized_state_context(genesis, rules)?;
        let current = self.read_finalized_head_record()?;
        self.require_current_head(rules, current)?;
        self.resolve_finalized_state_locked(
            genesis,
            rules,
            FinalizedStateLocator::new(current.height(), current.cut_id(), current.state_root()),
            current,
        )
    }

    /// Loads a retained historical finalized state after checking it against the current tip.
    pub fn finalized_state_at(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        locator: FinalizedStateLocator,
    ) -> Result<FinalizedStateView<'_>, FinalizedStateStoreError> {
        let _guard = self
            .install_lock
            .lock()
            .map_err(|_| FinalizedStateStoreError::LockPoisoned)?;
        self.require_finalized_state_context(genesis, rules)?;
        let current = self.read_finalized_head_record()?;
        self.require_current_head(rules, current)?;
        self.resolve_finalized_state_locked(genesis, rules, locator, current)
    }

    /// Authenticate a contiguous lineage to the current durable head using local
    /// finality records. This needs neither work bodies nor history from peers.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "the bounded lineage verifier is intentionally internal until the TSP-2 atomic installer consumes it"
        )
    )]
    pub(crate) fn verified_finalized_lineage(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        ancestor: FinalizedStateLocator,
        descendant: FinalizedStateLocator,
    ) -> Result<VerifiedFinalizedLineage, FinalizedLineageStoreError> {
        let guard = self
            .acquire_install_lock()
            .map_err(|_| FinalizedLineageStoreError::LockPoisoned)?;
        self.verified_finalized_lineage_locked(&guard, genesis, rules, ancestor, descendant)
    }

    /// Read the durable descendant under the caller's install lock.
    /// The public wrapper acquires that same non-reentrant lock.
    pub(crate) fn verified_finalized_lineage_locked(
        &self,
        install_guard: &StoreInstallLockGuard<'_>,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        ancestor: FinalizedStateLocator,
        descendant: FinalizedStateLocator,
    ) -> Result<VerifiedFinalizedLineage, FinalizedLineageStoreError> {
        if !install_guard.guards(self) {
            return Err(FinalizedLineageStoreError::InstallLockMismatch);
        }
        if ancestor.height() > descendant.height() {
            return Err(FinalizedLineageStoreError::AncestorAfterDescendant {
                ancestor_height: ancestor.height(),
                descendant_height: descendant.height(),
            });
        }
        let hops = descendant.height() - ancestor.height();
        if hops > MAX_RETAINED_FINALIZED_LINEAGE_HOPS {
            return Err(FinalizedLineageStoreError::SpanExceedsLimit {
                ancestor_height: ancestor.height(),
                descendant_height: descendant.height(),
                maximum_hops: MAX_RETAINED_FINALIZED_LINEAGE_HOPS,
            });
        }
        self.require_finalized_state_context(genesis, rules)?;
        let current = self
            .read_finalized_head_record()
            .map_err(FinalizedStateStoreError::from)?;
        self.require_current_head(rules, current)?;
        self.require_current_head_records(genesis, rules, current)
            .map_err(FinalizedStateStoreError::from)?;

        let current_locator =
            FinalizedStateLocator::new(current.height(), current.cut_id(), current.state_root());
        if descendant != current_locator {
            return Err(FinalizedLineageStoreError::DescendantNotCurrent);
        }

        let ancestor = self.resolve_evidence_predecessor(genesis, rules, ancestor)?;
        if ancestor.head().height() == current.height() {
            return Ok(VerifiedFinalizedLineage {
                ancestor,
                descendant: ancestor,
            });
        }

        let first_successor_height = ancestor
            .head()
            .height()
            .checked_add(1)
            .ok_or(FinalizedStateStoreError::SuccessorHeightOverflow)?;
        let mut previous = ancestor;
        for height in first_successor_height..=current.height() {
            let (next, candidate) = self
                .resolve_indexed_finalized_state_candidate_record(genesis, rules, height)
                .map_err(FinalizedStateStoreError::from)?;
            candidate
                .validate_successor(previous.head(), rules.id_at(height))
                .map_err(|source| FinalizedLineageStoreError::NonSuccessor { height, source })?;
            previous = next;
        }

        if previous.head() != current.into_head() {
            return Err(FinalizedLineageStoreError::DescendantNotCurrent);
        }
        Ok(VerifiedFinalizedLineage {
            ancestor,
            descendant: previous,
        })
    }

    /// Resolves just the committed maps required to authorize work at one anchor.
    pub fn finalized_work_state_at(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        locator: FinalizedStateLocator,
    ) -> Result<FinalizedWorkStateView<'_>, FinalizedStateStoreError> {
        let _guard = self
            .install_lock
            .lock()
            .map_err(|_| FinalizedStateStoreError::LockPoisoned)?;
        self.require_finalized_state_context(genesis, rules)?;
        let current = self.read_finalized_head_record()?;
        self.require_current_head(rules, current)?;
        if locator.height() > current.height() {
            return Err(FinalizedStateStoreError::StateAfterHead);
        }
        if locator.height() == current.height()
            && (locator.cut_id() != current.cut_id()
                || locator.state_root() != current.state_root())
        {
            return Err(FinalizedStateStoreError::CurrentHeadMismatch);
        }
        let resolved = if locator.height() == 0 {
            self.resolve_genesis_state(rules, genesis, locator)?
        } else {
            self.resolve_finalized_state_record(
                genesis,
                rules,
                locator.height(),
                locator.cut_id(),
                locator.state_root(),
            )?
        };
        Ok(FinalizedWorkStateView {
            store: self,
            resolved,
        })
    }

    /// Resolves a finalized state, checked like any other, for the reads of a stake payout at a
    /// pool's source or exit checkpoint alone.
    pub fn finalized_stake_state_at(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        locator: FinalizedStateLocator,
    ) -> Result<FinalizedStakeStateView<'_>, FinalizedStateStoreError> {
        let resolved = self
            .finalized_work_state_at(genesis, rules, locator)?
            .resolved();
        Ok(FinalizedStakeStateView {
            view: FinalizedStateView {
                store: self,
                genesis,
                rules,
                resolved,
            },
        })
    }

    /// Returns the current head once the records that bind it are checked: its height index, its
    /// verified finality and its committed state root. The records of the state itself are
    /// checked where they are read, so asking for the head holds installs up only briefly.
    pub fn finalized_head(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
    ) -> Result<FinalizedHead, FinalizedStateStoreError> {
        self.finalized_head_with_timing(genesis, rules, None)
    }

    pub(in crate::rocks) fn finalized_head_with_timing(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        started: Option<std::time::Instant>,
    ) -> Result<FinalizedHead, FinalizedStateStoreError> {
        let guard = self
            .install_lock
            .lock()
            .map_err(|_| FinalizedStateStoreError::LockPoisoned)?;
        let acquired = started.map(|_| std::time::Instant::now());
        let head = self.checked_head_locked(genesis, rules);
        let finished = acquired.map(|_| std::time::Instant::now());
        drop(guard);
        if let (Some(started), Some(acquired), Some(finished), Ok(head)) =
            (started, acquired, finished, &head)
            && finished.duration_since(started) >= std::time::Duration::from_millis(100)
        {
            tracing::debug!(
                target: "tenrai_node::finality_timing",
                height = head.height(),
                elapsed_ms = finished.duration_since(started).as_millis(),
                install_wait_ms = acquired.duration_since(started).as_millis(),
                validate_ms = finished.duration_since(acquired).as_millis(),
                "finality checked head read was slow"
            );
        }
        head
    }

    /// Reads the durable head without waiting behind a snapshot install.
    pub fn try_finalized_head(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
    ) -> Result<FinalizedHead, FinalizedStateStoreError> {
        let _guard = self.install_lock.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => FinalizedStateStoreError::Busy,
            TryLockError::Poisoned(_) => FinalizedStateStoreError::LockPoisoned,
        })?;
        self.checked_head_locked(genesis, rules)
    }

    fn checked_head_locked(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
    ) -> Result<FinalizedHead, FinalizedStateStoreError> {
        self.checked_head_with(genesis, rules, &ReadOptions::default())
    }

    /// Validates the durable head against records from the same view. Cut installs commit them in one batch.
    pub(in crate::rocks) fn checked_head_with(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        reads: &ReadOptions,
    ) -> Result<FinalizedHead, FinalizedStateStoreError> {
        self.require_finalized_state_context_with(genesis, rules, reads)?;
        let current = self.read_finalized_head_record_with(reads)?;
        self.require_current_head_with(rules, current, reads)?;
        self.require_current_head_records_with(genesis, rules, current, reads)?;
        Ok(current.into_head())
    }

    pub(in crate::rocks) fn require_finalized_state_context(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
    ) -> Result<(), FinalizedStateStoreError> {
        self.require_finalized_state_context_with(genesis, rules, &ReadOptions::default())
    }

    fn require_finalized_state_context_with(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        reads: &ReadOptions,
    ) -> Result<(), FinalizedStateStoreError> {
        if !rules.starts_from(genesis) {
            return Err(FinalizedStateStoreError::ProfileIdentity);
        }
        self.assert_genesis_descriptor(genesis)?;
        self.require_finality_active_with(reads)
    }

    fn require_finality_active_with(
        &self,
        reads: &ReadOptions,
    ) -> Result<(), FinalizedStateStoreError> {
        let marker = self
            .db
            .get_cf_opt(&self.cf(CF_META)?, FINALITY_HALT_KEY, reads)?;
        match marker {
            None => Ok(()),
            Some(marker) if marker.as_slice() == FINALITY_HALT_VALUE => {
                Err(FinalizedStateStoreError::FinalityHalted)
            }
            Some(_) => Err(FinalizedStateStoreError::FinalityHaltMalformed),
        }
    }

    /// The durable head is the newest finalized cut and follows the rules of its height.
    pub(in crate::rocks) fn require_current_head(
        &self,
        rules: RuleSchedule,
        current: tenrai_traidag::DecodedFinalizedHeadRecord,
    ) -> Result<(), FinalizedStateStoreError> {
        self.require_current_head_with(rules, current, &ReadOptions::default())
    }

    fn require_current_head_with(
        &self,
        rules: RuleSchedule,
        current: tenrai_traidag::DecodedFinalizedHeadRecord,
        reads: &ReadOptions,
    ) -> Result<(), FinalizedStateStoreError> {
        if !rules.expects(current.height(), current.rules()) {
            return Err(FinalizedStateStoreError::CurrentHeadRules);
        }
        let Some(next_height) = current.height().checked_add(1) else {
            return Ok(());
        };
        if self
            .db
            .get_cf_opt(&self.cf(CF_CUT_HEIGHT)?, next_height.to_be_bytes(), reads)?
            .is_some()
        {
            return Err(FinalizedStateStoreError::CurrentHeadStale);
        }
        Ok(())
    }

    /// Checks the fixed records that bind a nonblocking current-head read.
    fn require_current_head_records(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        current: tenrai_traidag::DecodedFinalizedHeadRecord,
    ) -> Result<(), FinalizedStateRecordError> {
        self.require_current_head_records_with(genesis, rules, current, &ReadOptions::default())
    }

    fn require_current_head_records_with(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        current: tenrai_traidag::DecodedFinalizedHeadRecord,
        reads: &ReadOptions,
    ) -> Result<(), FinalizedStateRecordError> {
        let indexed_cut = self
            .db
            .get_cf_opt(
                &self.cf(CF_CUT_HEIGHT)?,
                current.height().to_be_bytes(),
                reads,
            )?
            .ok_or(FinalizedStateRecordError::HeightMissing)?;
        if indexed_cut.as_slice() != current.cut_id().as_bytes() {
            return Err(FinalizedStateRecordError::HeightMismatch);
        }

        if current.height() == 0 {
            if current.encode() != *genesis.head_record() {
                return Err(FinalizedStateRecordError::GenesisHeadMismatch);
            }
        } else {
            let verified = self
                .db
                .get_cf_opt(
                    &self.cf(CF_VERIFIED_FINALITY)?,
                    current.cut_id().as_bytes(),
                    reads,
                )?
                .ok_or(FinalizedStateRecordError::VerificationMissing)?;
            let verified = FinalizedHead::decode_record(&verified)
                .map_err(|_| FinalizedStateRecordError::VerificationMalformed)?;
            if verified.encode() != current.encode() {
                return Err(FinalizedStateRecordError::VerificationMismatch);
            }
        }

        let durable_state = self
            .db
            .get_cf_opt(&self.cf(CF_CUT_STATE)?, current.cut_id().as_bytes(), reads)?
            .ok_or(FinalizedStateRecordError::StateMissing)?;
        let state = StateCommitment::from_bytes(&durable_state)?;
        if state.height() != current.height() || state.root() != current.state_root() {
            return Err(FinalizedStateRecordError::StateRoot);
        }
        self.resolve_profiled_finalized_state(rules, current.into_head(), state)?;
        Ok(())
    }

    pub(in crate::rocks) fn resolve_finalized_state_locked(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        locator: FinalizedStateLocator,
        current: tenrai_traidag::DecodedFinalizedHeadRecord,
    ) -> Result<FinalizedStateView<'_>, FinalizedStateStoreError> {
        if locator.height() > current.height() {
            return Err(FinalizedStateStoreError::StateAfterHead);
        }
        if locator.height() == current.height()
            && (locator.cut_id() != current.cut_id()
                || locator.state_root() != current.state_root())
        {
            return Err(FinalizedStateStoreError::CurrentHeadMismatch);
        }

        let resolved = if locator.height() == 0 {
            self.resolve_genesis_state(rules, genesis, locator)?
        } else {
            self.resolve_finalized_state_record(
                genesis,
                rules,
                locator.height(),
                locator.cut_id(),
                locator.state_root(),
            )?
        };
        FinalizedStateView::new(self, genesis, rules, resolved)
    }

    /// Resolves only the predecessor that historical evidence needs, not the full state view.
    pub(crate) fn resolve_evidence_predecessor(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        locator: FinalizedStateLocator,
    ) -> Result<ResolvedFinalizedState, FinalizedStateStoreError> {
        if locator.height() == 0 {
            self.resolve_genesis_state(rules, genesis, locator)
        } else {
            self.resolve_finalized_state_record(
                genesis,
                rules,
                locator.height(),
                locator.cut_id(),
                locator.state_root(),
            )
            .map_err(FinalizedStateStoreError::from)
        }
    }

    pub(crate) fn resolve_genesis_state(
        &self,
        rules: RuleSchedule,
        genesis: GenesisDescriptor,
        locator: FinalizedStateLocator,
    ) -> Result<ResolvedFinalizedState, FinalizedStateStoreError> {
        let head = genesis.finalized_head();
        if locator.cut_id() != head.cut_id() || locator.state_root() != head.state_root() {
            return Err(FinalizedStateStoreError::GenesisLocatorMismatch);
        }

        let indexed = self
            .db
            .get_cf(&self.cf(CF_CUT_HEIGHT)?, 0_u64.to_be_bytes())?
            .ok_or(FinalizedStateStoreError::GenesisHeightMissing)?;
        if indexed.as_slice() != head.cut_id().as_bytes() {
            return Err(FinalizedStateStoreError::GenesisHeightMismatch);
        }
        let bytes = self
            .db
            .get_cf(&self.cf(CF_CUT_STATE)?, head.cut_id().as_bytes())?
            .ok_or(FinalizedStateStoreError::GenesisStateMissing)?;
        let state = StateCommitment::from_bytes(&bytes)?;
        if state.height() != 0 || state.root() != head.state_root() {
            return Err(FinalizedStateStoreError::GenesisStateMismatch);
        }
        self.resolve_profiled_finalized_state(rules, head, state)
            .map_err(FinalizedStateStoreError::from)
    }

    fn resolve_profiled_finalized_state(
        &self,
        rules: RuleSchedule,
        head: FinalizedHead,
        state: StateCommitment,
    ) -> Result<ResolvedFinalizedState, FinalizedStateRecordError> {
        let resolved = ResolvedFinalizedState::new(rules, head, state)?;
        let profile = rules.at(resolved.head().height());
        if profile.tsp2_parameters().private_profile().is_none()
            && resolved.state().compute_root() != disabled_compute_root()
        {
            return Err(FinalizedStateRecordError::DisabledTsp2ComputeRoot);
        }
        Ok(resolved)
    }
}
