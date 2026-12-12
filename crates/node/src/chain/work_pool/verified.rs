use super::*;

impl WorkPool {
    /// Checks capacity without changing the pool.
    pub(crate) fn can_hold_verified_batch(
        &self,
        work: &[VerifiedRawWork],
    ) -> Result<(), WorkPoolError> {
        self.can_replace_verified_batch(std::iter::empty(), work)
    }

    /// Checks a cut's artifact replacement before mutating the pool.
    pub(crate) fn can_replace_verified_batch(
        &self,
        released: impl IntoIterator<Item = Hash384>,
        work: &[VerifiedRawWork],
    ) -> Result<(), WorkPoolError> {
        let (retained_entries, encoded_bytes) = self.replaced_size(released, work)?;
        if retained_entries > self.limits.max_entries as usize {
            return Err(WorkPoolError::Full);
        }
        if encoded_bytes > self.limits.max_encoded_bytes {
            return Err(WorkPoolError::ByteBudget);
        }
        Ok(())
    }

    /// Entries and bytes the pool would hold after a cut's artifact replacement.
    pub(super) fn replaced_size(
        &self,
        released: impl IntoIterator<Item = Hash384>,
        work: &[VerifiedRawWork],
    ) -> Result<(usize, u64), WorkPoolError> {
        let mut released_ids = BTreeSet::new();
        for block_id in released {
            if !released_ids.insert(block_id) {
                return Err(WorkPoolError::Duplicate);
            }
            if !self.admitted.contains_key(&block_id) {
                return Err(WorkPoolError::MissingArtifact);
            }
        }
        let mut retained_entries = self.admitted.len();
        let mut encoded_bytes = self.encoded_bytes;
        for block_id in &released_ids {
            let entry = self
                .admitted
                .get(block_id)
                .ok_or(WorkPoolError::MissingArtifact)?;
            retained_entries = retained_entries
                .checked_sub(1)
                .ok_or(WorkPoolError::ArtifactCapacity)?;
            encoded_bytes = encoded_bytes
                .checked_sub(entry.verified.encoded_bytes())
                .ok_or(WorkPoolError::ArtifactCapacity)?;
        }

        let mut seen = BTreeSet::new();
        for entry in work {
            let block_id = entry.header.block_id();
            if !seen.insert(block_id) {
                return Err(WorkPoolError::Duplicate);
            }
            if released_ids.contains(&block_id) {
                return Err(WorkPoolError::Duplicate);
            }
            if self.admitted.contains_key(&block_id) {
                continue;
            }
            retained_entries = retained_entries.checked_add(1).ok_or(WorkPoolError::Full)?;
            encoded_bytes = encoded_bytes
                .checked_add(entry.verified.encoded_bytes())
                .ok_or(WorkPoolError::ByteBudget)?;
        }
        Ok((retained_entries, encoded_bytes))
    }

    /// The epoch verifier for `header`, cloned so TenQ can run outside the engine lock.
    /// The verifier and anchor TenQ will use for `header` at `height`, so it can run unlocked.
    pub(crate) fn pow_check(
        &self,
        header: &WorkHeader,
        height: u64,
    ) -> Option<(TenQCache, TenQAnchor)> {
        let anchor = self.anchors.resolve(header.work_ref(), height).ok()?;
        let anchor = self
            .rules
            .at(height)
            .execution_rules()
            .tenq_anchor(anchor)
            .ok()?;
        let cache = self.caches.get(&TenQCacheKey::from_anchor(anchor))?;
        Some((cache.clone(), anchor))
    }

    /// What `pow_check` gives, after preparing the epoch cache the way admission would.
    pub(crate) fn prepared_pow_check(
        &mut self,
        header: &WorkHeader,
        height: u64,
    ) -> Result<(TenQCache, TenQAnchor), WorkPoolError> {
        let anchor = self.anchors.resolve(header.work_ref(), height)?;
        let anchor = self
            .rules
            .at(height)
            .execution_rules()
            .tenq_anchor(anchor)?;
        Ok((self.epoch_cache_for(anchor)?.clone(), anchor))
    }

    pub(super) fn epoch_cache_for(
        &mut self,
        anchor: TenQAnchor,
    ) -> Result<&mut TenQCache, WorkPoolError> {
        let cache = match self.caches.entry(TenQCacheKey::from_anchor(anchor)) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                let mut cache = TenQCache::prepare(anchor)?;
                cache.set_verifier(epoch_verifier(self.verifier, &cache));
                entry.insert(cache)
            }
        };
        Ok(cache)
    }

    /// Check chain identity without reading the local head.
    pub(crate) fn require_chain(&self, header: &WorkHeader) -> Result<(), WorkPoolError> {
        if header.chain_id() != self.rules.chain_id() {
            return Err(TenQError::CacheContextMismatch.into());
        }
        Ok(())
    }

    /// Rejects a live body the pool cannot retain before TenQ runs.
    pub(crate) fn preflight_live_header(
        &self,
        height: u64,
        header: &WorkHeader,
    ) -> Result<(), WorkPoolError> {
        self.require_chain(header)?;
        let block_id = header.block_id();
        if self.admitted.contains_key(&block_id) {
            return Err(WorkPoolError::Duplicate);
        }
        if self.is_rejected(height, block_id) {
            return Err(WorkPoolError::AlreadyRejected);
        }
        // Room for wanted work is made when it is held.
        if self.wanted.contains(&block_id) {
            return Ok(());
        }
        if self.admitted.len() >= self.limits.max_entries as usize {
            return Err(WorkPoolError::Full);
        }
        let encoded_bytes = self
            .encoded_bytes
            .checked_add(u64::from(header.payload_length()))
            .ok_or(WorkPoolError::ByteBudget)?;
        if encoded_bytes > self.limits.max_encoded_bytes {
            return Err(WorkPoolError::ByteBudget);
        }
        Ok(())
    }

    /// Commits a preflighted batch.
    pub(crate) fn hold_verified_batch_prechecked(&mut self, work: Vec<VerifiedRawWork>) {
        debug_assert!(self.can_hold_verified_batch(&work).is_ok());
        for entry in work {
            let block_id = entry.header.block_id();
            if self.admitted.contains_key(&block_id) {
                continue;
            }
            self.encoded_bytes = self
                .encoded_bytes
                .checked_add(entry.verified.encoded_bytes())
                .expect("preflighted work bytes fit the queue budget");
            self.hold_transactions(&entry.body);
            let work = Arc::new(AdmittedWork {
                verified: entry.verified,
                header: entry.header,
                body: entry.body,
                cache_key: entry.cache_key,
                admitted_at_height: entry.admitted_at_height,
                held_since: Instant::now(),
            });
            self.served.insert_work(block_id, Arc::clone(&work));
            self.admitted.insert(block_id, work);
        }
    }

    /// Replaces retired artifacts with a preflighted cut batch.
    pub(crate) fn replace_verified_batch_prechecked(
        &mut self,
        released: impl IntoIterator<Item = Hash384>,
        work: Vec<VerifiedRawWork>,
    ) {
        let released = released.into_iter().collect::<Vec<_>>();
        debug_assert!(
            self.can_replace_verified_batch(released.iter().copied(), &work)
                .is_ok()
        );
        self.release(released.into_iter().collect::<BTreeSet<_>>());
        self.hold_verified_batch_prechecked(work);
    }

    /// Validates one work block against its anchor and holds it.
    #[cfg(test)]
    pub(crate) fn admit_raw_at(
        &mut self,
        registration_height: u64,
        header: WorkHeader,
        body: WorkBody,
    ) -> Result<&AdmittedWork, WorkPoolError> {
        let block_id = header.block_id();
        self.preflight_live_header(registration_height, &header)?;
        let verified = self.verify_raw_at(registration_height, header, body)?;
        self.can_hold_verified_batch(std::slice::from_ref(&verified))?;
        self.hold_verified_batch_prechecked(vec![verified]);
        self.admitted
            .get(&block_id)
            .map(Arc::as_ref)
            .ok_or(WorkPoolError::MissingArtifact)
    }

    #[cfg(test)]
    /// Admits a complete cut batch atomically.
    pub(crate) fn admit_raw_batch_at<'a, I>(
        &mut self,
        registration_height: u64,
        work: I,
    ) -> Result<(), WorkPoolError>
    where
        I: IntoIterator<Item = (&'a WorkHeader, &'a WorkBody)>,
    {
        let work = work.into_iter().collect::<Vec<_>>();
        let mut seen = BTreeSet::new();
        for (header, _) in &work {
            if !seen.insert(header.block_id()) {
                return Err(WorkPoolError::Duplicate);
            }
        }

        let mut verified = Vec::with_capacity(work.len());
        for (header, body) in work {
            if self.admitted.contains_key(&header.block_id()) {
                continue;
            }
            verified.push(self.verify_raw_at(registration_height, header.clone(), body.clone())?);
        }
        self.can_hold_verified_batch(&verified)?;
        self.hold_verified_batch_prechecked(verified);
        Ok(())
    }

    /// Expires unregistered work outside its window.
    pub(crate) fn expire_unregistered_at(
        &mut self,
        prospective_registration_height: u64,
    ) -> Vec<ExpiredWork> {
        let expired = self
            .admitted
            .iter()
            .filter_map(|(block_id, work)| {
                if self.registered.contains(block_id)
                    || self.available.contains(block_id)
                    || prospective_registration_height < work.admitted_at_height
                {
                    return None;
                }
                matches!(
                    self.anchors
                        .resolve(work.header.work_ref(), prospective_registration_height),
                    Err(AnchorIndexError::RegistrationOutsideWindow)
                )
                .then(|| expired_work(*block_id, &work.body))
            })
            .collect::<Vec<_>>();
        self.discard_unregistered(
            &expired
                .iter()
                .map(|entry| entry.block_id)
                .collect::<Vec<_>>(),
        );
        expired
    }

    /// Work whose anchor is full can never register and only blocks newer work.
    pub(crate) fn expire_saturated(
        &mut self,
        prospective_registration_height: u64,
        daa: &DaaControllerState,
    ) -> Vec<ExpiredWork> {
        let expired = self
            .admitted
            .iter()
            .filter(|(block_id, _)| {
                !self.registered.contains(block_id) && !self.available.contains(block_id)
            })
            .filter_map(|(block_id, work)| {
                let anchor = self
                    .anchors
                    .resolve(work.header.work_ref(), prospective_registration_height)
                    .ok()?;
                let remaining = daa
                    .remaining_anchor_registration_capacity_for_cut(
                        prospective_registration_height,
                        anchor.finalized_height(),
                    )
                    .ok()?;
                (remaining == 0).then(|| expired_work(*block_id, &work.body))
            })
            .collect::<Vec<_>>();
        self.discard_unregistered(
            &expired
                .iter()
                .map(|entry| entry.block_id)
                .collect::<Vec<_>>(),
        );
        expired
    }

    pub(super) fn discard_unregistered(&mut self, block_ids: &[Hash384]) {
        for block_id in block_ids {
            if self.registered.contains(block_id) || self.available.contains(block_id) {
                continue;
            }
            if let Some(work) = self.admitted.remove(block_id) {
                self.served.remove_work(block_id);
                self.release_transactions(&work.body);
                self.encoded_bytes = self
                    .encoded_bytes
                    .checked_sub(work.verified.encoded_bytes())
                    .expect("held work bytes are accounted before removal");
            }
        }
    }

    /// A rejection applies to the rules and finalized predecessor at the checked height.
    pub(crate) fn remember_rejection(&mut self, height: u64, block_id: Hash384) {
        if self.rejected.insert((height, block_id))
            && self.rejected.len() > self.limits.max_entries as usize
        {
            self.rejected.pop_first();
        }
    }

    pub(super) fn is_rejected(&self, height: u64, block_id: Hash384) -> bool {
        self.rejected.contains(&(height, block_id))
    }

    /// Pins a verified cache while authorization runs outside the engine lock.
    pub(crate) fn reserve_cache_lease(
        &self,
        work: &VerifiedRawWork,
    ) -> Result<CacheLease, WorkPoolError> {
        if !self.caches.contains_key(&work.cache_key) {
            return Err(WorkPoolError::MissingCache);
        }
        self.cache_leases.reserve(work.cache_key)
    }

    pub fn rejected(&self) -> usize {
        self.rejected.len()
    }

    pub fn get(&self, block_id: Hash384) -> Option<&AdmittedWork> {
        self.admitted.get(&block_id).map(Arc::as_ref)
    }

    /// Transaction IDs already carried by locally held work.
    pub(crate) const fn held_transaction_ids(&self) -> &BTreeMap<Hash384, usize> {
        &self.held_transactions
    }

    /// Work references retained by held blocks.
    pub(crate) fn retained_work_refs(&self) -> BTreeSet<Hash384> {
        self.admitted
            .values()
            .map(|work| work.header.work_ref())
            .collect()
    }

    /// Marks held work that is backed by the finalized availability queue.
    pub(crate) fn mark_available(
        &mut self,
        block_ids: impl IntoIterator<Item = Hash384>,
    ) -> Result<(), WorkPoolError> {
        let block_ids = block_ids.into_iter().collect::<Vec<_>>();
        for block_id in &block_ids {
            if !self.admitted.contains_key(block_id) {
                return Err(WorkPoolError::MissingArtifact);
            }
        }
        for block_id in block_ids {
            self.available.insert(block_id);
        }
        Ok(())
    }

    /// Returns locally verified work that has not entered either durable queue.
    pub(crate) fn pending_availability_work(&self) -> Vec<VerifiedRawWork> {
        self.admitted
            .iter()
            .filter(|(block_id, _)| {
                !self.available.contains(block_id) && !self.registered.contains(block_id)
            })
            .map(|(_, work)| self.copy_verified(work))
            .collect()
    }

    /// The IDs of that work, without copying it.
    pub(crate) fn pending_availability_ids(&self) -> Vec<Hash384> {
        self.admitted
            .keys()
            .filter(|block_id| {
                !self.available.contains(block_id) && !self.registered.contains(block_id)
            })
            .copied()
            .collect()
    }

    /// Those IDs that were held for `held_for`, oldest first, at most `limit` of them. Each round
    /// starts further on, so that blocks nobody takes up do not keep the others from their turn.
    pub(crate) fn lingering_availability_ids(
        &self,
        held_for: Duration,
        limit: usize,
        round: usize,
    ) -> Vec<Hash384> {
        let now = Instant::now();
        let mut lingering = self
            .admitted
            .iter()
            .filter(|(block_id, work)| {
                !self.available.contains(block_id)
                    && !self.registered.contains(block_id)
                    && now.saturating_duration_since(work.held_since) >= held_for
            })
            .map(|(block_id, work)| (work.held_since, *block_id))
            .collect::<Vec<_>>();
        lingering.sort_unstable();
        if !lingering.is_empty() {
            let start = round.wrapping_mul(limit) % lingering.len();
            lingering.rotate_left(start);
        }
        lingering.truncate(limit);
        lingering.into_iter().map(|(_, id)| id).collect()
    }

    /// The same work, oldest first and only what was held for `settled`: a proposer that
    /// names blocks it received a moment ago makes every other validator wait for them.
    pub(crate) fn settled_availability_work(&self, settled: Duration) -> Vec<VerifiedRawWork> {
        if settled.is_zero() {
            return self.pending_availability_work();
        }
        let now = Instant::now();
        let mut work = self
            .admitted
            .iter()
            .filter(|(block_id, work)| {
                !self.available.contains(block_id)
                    && !self.registered.contains(block_id)
                    && now.saturating_duration_since(work.held_since) >= settled
            })
            .collect::<Vec<_>>();
        work.sort_by_key(|(block_id, work)| (work.held_since, **block_id));
        work.into_iter()
            .map(|(_, work)| self.copy_verified(work))
            .collect()
    }

    /// Returns one block that has not entered either durable queue.
    pub(crate) fn pending_availability_work_by_id(
        &self,
        block_id: Hash384,
    ) -> Option<VerifiedRawWork> {
        (!self.available.contains(&block_id) && !self.registered.contains(&block_id))
            .then(|| self.admitted.get(&block_id))
            .flatten()
            .map(|work| self.copy_verified(work))
    }

    /// Builds a registration at the supplied height.
    pub fn registration_for(
        &self,
        block_id: Hash384,
        registration_height: u64,
    ) -> Result<WorkRegistration, WorkPoolError> {
        let work = self
            .admitted
            .get(&block_id)
            .ok_or(WorkPoolError::MissingArtifact)?;
        self.registration_for_verified_parts(work.verified, &work.header, registration_height)
    }

    /// Derives a registration before pool admission.
    pub(crate) fn registration_for_verified(
        &self,
        work: &VerifiedRawWork,
        registration_height: u64,
    ) -> Result<WorkRegistration, WorkPoolError> {
        self.registration_for_verified_parts(work.verified, &work.header, registration_height)
    }

    fn registration_for_verified_parts(
        &self,
        verified: VerifiedWork,
        header: &WorkHeader,
        registration_height: u64,
    ) -> Result<WorkRegistration, WorkPoolError> {
        let anchor = self
            .anchors
            .resolve(header.work_ref(), registration_height)?;
        Ok(WorkRegistration {
            registered: verified.register_at(registration_height, anchor)?,
            header: header.clone(),
        })
    }

    pub fn mark_registered(&mut self, registrations: &[WorkRegistration]) {
        for entry in registrations {
            let block_id = entry.registered.block_id();
            self.available.remove(&block_id);
            self.registered.insert(block_id);
        }
    }

    /// Resolves bodies for an execution set.
    /// The outputs the held blocks among `block_ids` touch; a block this pool lacks adds none.
    pub(crate) fn touched_outputs(
        &self,
        block_ids: impl IntoIterator<Item = Hash384>,
    ) -> Vec<tenrai_traidag::OutPoint> {
        super::super::engine::warm_paths::touched_by(
            block_ids
                .into_iter()
                .filter_map(|block_id| self.admitted.get(&block_id))
                .flat_map(|work| work.body.transactions()),
        )
    }

    pub fn artifacts_for(&self, execution: &ExecutionSet) -> Result<WorkArtifacts, WorkPoolError> {
        self.artifacts_for_with(execution, &[])
    }

    /// The artifacts of `execution`, a block this pool does not hold taken from `staged`, the
    /// checked work of a cut that is not installed yet.
    pub(crate) fn artifacts_for_with(
        &self,
        execution: &ExecutionSet,
        staged: &[VerifiedRawWork],
    ) -> Result<WorkArtifacts, WorkPoolError> {
        let mut envelopes = Vec::with_capacity(execution.as_slice().len());
        for block_id in execution.as_slice() {
            let (header, body) = match self.admitted.get(block_id) {
                Some(work) => (&work.header, &work.body),
                None => {
                    let work = staged_work(staged, *block_id)?;
                    (&work.header, &work.body)
                }
            };
            envelopes.push(WorkEnvelope::new(header.clone(), body.clone()));
        }
        Ok(WorkArtifacts::for_execution(execution, envelopes)?)
    }

    /// Drops work a cut has executed. The cut install calls this only after its store write, so
    /// a block leaves the served index once the store answers for it.
    pub fn release(&mut self, block_ids: impl IntoIterator<Item = Hash384>) {
        for block_id in block_ids {
            self.available.remove(&block_id);
            self.registered.remove(&block_id);
            if let Some(work) = self.admitted.remove(&block_id) {
                self.served.remove_work(&block_id);
                self.release_transactions(&work.body);
                self.encoded_bytes = self
                    .encoded_bytes
                    .saturating_sub(work.verified.encoded_bytes());
            }
        }
    }

    /// Drops caches outside local work, open anchors, and selected epochs.
    pub(crate) fn prune_unused_caches(&mut self) {
        // Keep caches if durable anchors cannot be resolved.
        let Ok(retained) = self.retained_cache_keys(&self.dataset_pins) else {
            return;
        };
        self.retain_caches(&retained);
    }

    pub(super) fn retained_cache_keys(
        &self,
        selected: &BTreeSet<TenQCacheKey>,
    ) -> Result<BTreeSet<TenQCacheKey>, WorkPoolError> {
        let mut retained = selected.clone();
        retained.extend(self.live_cache_keys());
        retained.extend(self.active_anchor_cache_keys()?);
        Ok(retained)
    }

    pub(super) fn retain_caches(&mut self, retained: &BTreeSet<TenQCacheKey>) {
        self.caches.retain(|key, _| retained.contains(key));
    }

    fn live_cache_keys(&self) -> BTreeSet<TenQCacheKey> {
        let mut retained = self
            .admitted
            .values()
            .map(|work| work.cache_key)
            .collect::<BTreeSet<_>>();
        retained.extend(self.cache_leases.active_keys());
        retained
    }

    pub(crate) fn active_anchor_cache_keys(&self) -> Result<BTreeSet<TenQCacheKey>, WorkPoolError> {
        self.anchors
            .descriptors()
            .map(|descriptor| {
                // Work mined on an anchor follows the rules of the cut after it.
                let rules = self
                    .rules
                    .at(descriptor.finalized_height().saturating_add(1))
                    .execution_rules();
                if descriptor.work_profile_id() != rules.work_profile_id() {
                    return Err(tenrai_traidag::ExecutionRulesError::WorkAnchorProfile.into());
                }
                TenQCacheKey::for_anchor_height(
                    rules.chain_id(),
                    rules.tenq_profile(),
                    descriptor.finalized_height(),
                )
                .map_err(WorkPoolError::from)
            })
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn cache_count(&self) -> usize {
        self.caches.len()
    }

    /// Resolves caches for queued work.
    pub fn caches_for(&self, entries: &[QueueEntry]) -> Result<Vec<TenQCache>, WorkPoolError> {
        self.caches_for_with(entries, &[])
    }

    /// Resolves caches for queued work, the key of a block this pool does not hold taken from
    /// `staged`.
    pub(crate) fn caches_for_with(
        &self,
        entries: &[QueueEntry],
        staged: &[VerifiedRawWork],
    ) -> Result<Vec<TenQCache>, WorkPoolError> {
        let mut keys = BTreeSet::new();
        let mut caches = Vec::new();
        for entry in entries {
            let block_id = entry.registered().block_id();
            let key = match self.admitted.get(&block_id) {
                Some(work) => work.cache_key,
                None => staged_work(staged, block_id)?.tenq_cache_key(),
            };
            if keys.insert(key) {
                let cache = self.caches.get(&key).ok_or(WorkPoolError::MissingCache)?;
                caches.push(cache.clone());
            }
        }
        Ok(caches)
    }

    fn hold_transactions(&mut self, body: &WorkBody) {
        let ids = body
            .transactions()
            .iter()
            .map(tenrai_traidag::WireTransaction::transaction_id);
        for id in ids.clone() {
            let count = self.held_transactions.entry(id).or_default();
            *count = count.saturating_add(1);
        }
        self.templates.hold(ids);
    }

    fn release_transactions(&mut self, body: &WorkBody) {
        let ids = body
            .transactions()
            .iter()
            .map(tenrai_traidag::WireTransaction::transaction_id);
        self.templates.release(
            ids.clone()
                .filter(|id| self.held_transactions.contains_key(id)),
        );
        for id in ids {
            let Some(count) = self.held_transactions.get_mut(&id) else {
                continue;
            };
            *count = count.saturating_sub(1);
            let remove = *count == 0;
            if remove {
                self.held_transactions.remove(&id);
            }
        }
    }

    pub(super) fn copy_verified(&self, work: &AdmittedWork) -> VerifiedRawWork {
        VerifiedRawWork {
            verified: work.verified,
            header: work.header.clone(),
            body: work.body.clone(),
            cache_key: work.cache_key,
            admitted_at_height: work.admitted_at_height,
        }
    }
}

pub(super) fn artifact_limits(profile: ConsensusProfile) -> Result<QueueLimits, WorkPoolError> {
    let queue = profile.queue_limits();
    let availability = profile.availability_queue_limits();
    Ok(QueueLimits {
        max_entries: queue
            .max_entries
            .checked_add(availability.max_entries)
            .ok_or(WorkPoolError::ArtifactCapacity)?,
        max_encoded_bytes: queue
            .max_encoded_bytes
            .checked_add(availability.max_encoded_bytes)
            .ok_or(WorkPoolError::ArtifactCapacity)?,
    })
}

/// The checked work of `block_id` among `staged`.
fn staged_work(
    staged: &[VerifiedRawWork],
    block_id: Hash384,
) -> Result<&VerifiedRawWork, WorkPoolError> {
    staged
        .iter()
        .find(|work| work.header.block_id() == block_id)
        .ok_or(WorkPoolError::MissingArtifact)
}
