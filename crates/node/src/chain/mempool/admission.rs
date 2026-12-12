use super::*;

#[derive(Debug, Error)]
pub enum MempoolError {
    #[error("the transaction pool is full")]
    Full,
    #[error("the transaction is already pooled")]
    Duplicate,
    #[error("the transaction pool byte budget is exhausted")]
    WireCapacity,
    #[error("the transaction pool mass budget is exhausted")]
    MassCapacity,
    #[error("the transaction cannot fit in one work body")]
    TransactionFit,
    #[error("the transaction mass is zero")]
    ZeroMass,
    #[error("the finalized fee quote does not match the transaction mass")]
    FeeMassMismatch,
    #[error("an earlier pooled transaction already reserves an input")]
    InputConflict,
    #[error("the native operation verification budget is exhausted")]
    StatefulCapacity,
    #[error("transaction pool accounting overflowed")]
    AccountingOverflow,
    #[error("the local template scheduler is unavailable")]
    TemplateScheduler,
    #[error("work templates are moving to a newly installed cut")]
    TemplateMoving,
    #[error("this node's committee seat for templates is not read yet")]
    SeatUnverified,
    #[error(transparent)]
    Body(#[from] WorkBodyError),
    #[error(transparent)]
    WorkMass(#[from] WorkMassError),
}

impl Mempool {
    pub(crate) fn new(
        max_entries: usize,
        max_wire_bytes: usize,
        max_mass: u64,
        fit: TransactionFit,
    ) -> Self {
        Self {
            max_entries,
            max_wire_bytes,
            max_mass,
            fit,
            wire_bytes: 0,
            mass: 0,
            entries: BTreeMap::new(),
            priority: BTreeSet::new(),
            next_arrival: 0,
            reserved_inputs: BTreeMap::new(),
            paying: BTreeMap::new(),
            stateful_ids: BTreeSet::new(),
            stateful_signature_checks: 0,
            templates: TemplateBook::new(),
            served: ServedHandle::default(),
        }
    }

    /// Shared template state for miners.
    pub(crate) fn template_book(&self) -> TemplateBook {
        self.templates.clone()
    }

    /// Publishes every pooled transaction to `index` from now on, those pooled already included.
    pub(crate) fn serve_into(&mut self, index: Arc<ServedIndex>) {
        for (id, entry) in &self.entries {
            index.insert_transaction(*id, Arc::clone(&entry.transaction));
        }
        self.served = ServedHandle::new(index);
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub const fn wire_bytes(&self) -> usize {
        self.wire_bytes
    }

    pub const fn mass(&self) -> u64 {
        self.mass
    }

    pub(crate) const fn capacity(&self) -> (usize, usize, u64) {
        (self.max_entries, self.max_wire_bytes, self.max_mass)
    }

    #[cfg(test)]
    pub(crate) fn limit_entries_for_test(&mut self, max_entries: usize) {
        self.max_entries = max_entries;
    }

    /// Pooled transactions from the highest fee per mass down, then by arrival.
    pub(crate) fn by_priority(&self) -> impl Iterator<Item = PooledEntry> + '_ {
        self.priority.iter().filter_map(|priority| {
            self.entries
                .get(&priority.transaction_id)
                .map(|entry| PooledEntry {
                    transaction_id: priority.transaction_id,
                    mass: entry.mass,
                    wire_bytes: entry.wire_bytes,
                    fee_atoms: priority.fee.total_atoms,
                })
        })
    }

    /// Checks properties that do not need finalized-state validation.
    pub(crate) fn preflight(
        &self,
        transaction: &WireTransaction,
        wire_bytes: usize,
        mass: u64,
    ) -> Result<(), MempoolError> {
        let id = transaction.transaction_id();
        if self.entries.contains_key(&id) {
            return Err(MempoolError::Duplicate);
        }
        if mass == 0 {
            return Err(MempoolError::ZeroMass);
        }
        if mass > self.fit.mass || wire_bytes > self.fit.wire_bytes {
            return Err(MempoolError::TransactionFit);
        }
        if transaction
            .body()
            .inputs()
            .iter()
            .any(|input| self.reserved_inputs.contains_key(input))
        {
            return Err(MempoolError::InputConflict);
        }
        Ok(())
    }

    /// Inserts a transaction after stateful admission has succeeded.
    #[cfg(test)]
    pub(crate) fn accept_admitted(
        &mut self,
        transaction: WireTransaction,
        wire_bytes: usize,
        mass: u64,
        fee: MempoolFee,
    ) -> Result<Hash384, MempoolError> {
        self.accept_admitted_with_eviction(transaction, wire_bytes, mass, fee)
            .map(|admission| admission.transaction_id())
    }

    /// Inserts a validated transaction and reports any lower-fee entries it displaced.
    #[cfg(test)]
    pub(crate) fn accept_admitted_with_eviction(
        &mut self,
        transaction: WireTransaction,
        wire_bytes: usize,
        mass: u64,
        fee: MempoolFee,
    ) -> Result<MempoolAdmission, MempoolError> {
        self.accept_admitted_at_anchor_with_eviction(
            transaction,
            wire_bytes,
            mass,
            fee,
            None,
            Arrival::now(false),
        )
    }

    /// Inserts a transaction that was checked against one finalized work anchor.
    pub(crate) fn accept_admitted_at_anchor_with_eviction(
        &mut self,
        transaction: WireTransaction,
        wire_bytes: usize,
        mass: u64,
        fee: MempoolFee,
        stateful_anchor: Option<Hash384>,
        arrival: Arrival,
    ) -> Result<MempoolAdmission, MempoolError> {
        if fee.mass() != mass {
            return Err(MempoolError::FeeMassMismatch);
        }
        self.preflight(&transaction, wire_bytes, mass)?;
        let stateful = is_stateful(&transaction);
        let signature_checks = transaction.signature_check_count();
        // Hold the book through eviction and insertion so no new lease can claim an eviction target.
        let book = self.templates.clone();
        let mut templates = book.lock()?;
        let mut evicted =
            self.select_stateful_evictions(&mut templates, stateful, signature_checks, fee)?;
        let selected = evicted.iter().copied().collect::<BTreeSet<_>>();
        evicted.extend(self.select_evictions(&mut templates, wire_bytes, mass, fee, &selected)?);
        #[cfg(test)]
        run_between_eviction_and_removal();
        self.ensure_stateful_capacity(stateful, signature_checks, &evicted)?;
        self.remove_entries_held(&mut templates, &evicted);

        let id = transaction.transaction_id();
        let priority = PoolPriority::new(fee, self.next_arrival, id);
        self.next_arrival = self.next_arrival.wrapping_add(1);
        let inputs = transaction.body().inputs().to_vec();
        let next_wire_bytes = self
            .wire_bytes
            .checked_add(wire_bytes)
            .ok_or(MempoolError::AccountingOverflow)?;
        let next_mass = self
            .mass
            .checked_add(mass)
            .ok_or(MempoolError::AccountingOverflow)?;
        self.wire_bytes = next_wire_bytes;
        self.mass = next_mass;
        for input in &inputs {
            self.reserved_inputs.insert(*input, id);
        }
        for output in transaction.body().outputs() {
            self.paying.entry(output.lock).or_default().insert(id);
        }
        if stateful {
            let next = self
                .stateful_signature_checks
                .checked_add(signature_checks)
                .ok_or(MempoolError::AccountingOverflow)?;
            debug_assert!(self.stateful_ids.len() < MAX_STATEFUL_TRANSACTIONS);
            debug_assert!(next <= MAX_STATEFUL_SIGNATURE_CHECKS);
            let inserted = self.stateful_ids.insert(id);
            debug_assert!(inserted, "a stateful transaction has one pool entry");
            self.stateful_signature_checks = next;
        }
        let inserted = self.priority.insert(priority);
        debug_assert!(inserted, "a transaction ID has one pool priority");
        let transaction = Arc::new(transaction);
        let stateful_anchor = if stateful { stateful_anchor } else { None };
        templates.offer(priority);
        templates.candidates.insert(
            id,
            TemplateCandidate {
                transaction: Arc::clone(&transaction),
                wire_bytes,
                mass,
                priority,
                stateful_anchor,
                arrival,
            },
        );
        drop(templates);
        self.served.insert_transaction(id, Arc::clone(&transaction));
        self.entries.insert(
            id,
            PooledTransaction {
                transaction,
                wire_bytes,
                mass,
                inputs,
                priority,
                signature_checks,
                stateful_anchor,
                arrival,
            },
        );
        Ok(MempoolAdmission {
            transaction_id: id,
            evicted,
        })
    }

    pub fn get(&self, id: Hash384) -> Option<&WireTransaction> {
        self.entries
            .get(&id)
            .map(|entry| entry.transaction.as_ref())
    }

    /// Pooled transactions with an output to any of these locks.
    pub(crate) fn paying<'a>(
        &self,
        locks: impl IntoIterator<Item = &'a SpendLock>,
    ) -> BTreeSet<Hash384> {
        locks
            .into_iter()
            .filter_map(|lock| self.paying.get(lock))
            .flatten()
            .copied()
            .collect()
    }

    /// Observes local cleanup without pruning expired leases or changing admission state.
    #[cfg(test)]
    pub(in crate::chain) fn reservation_state_for_test(
        &self,
        id: Hash384,
    ) -> (BTreeSet<OutPoint>, bool, bool) {
        let reserved = self
            .reserved_inputs
            .iter()
            .filter_map(|(input, owner)| (*owner == id).then_some(*input))
            .collect();
        let templates = self.templates.write();
        (
            reserved,
            templates.assigned.contains_key(&id),
            templates
                .active
                .values()
                .any(|lease| lease.transaction_ids.contains(&id)),
        )
    }

    pub fn fee(&self, id: Hash384) -> Option<u128> {
        self.entries
            .get(&id)
            .map(|entry| entry.priority.fee.total_atoms)
    }

    /// Returns native operations that must be checked again after an anchor change.
    pub(crate) fn stateful_transactions(&self) -> Vec<(Hash384, WireTransaction)> {
        self.stateful_ids
            .iter()
            .filter_map(|id| {
                self.entries
                    .get(id)
                    .map(|entry| (*id, entry.transaction.as_ref().clone()))
            })
            .collect()
    }

    /// Keeps native operations out of new templates until their current anchor check completes.
    pub(crate) fn invalidate_stateful_anchors(&mut self) {
        let mut templates = self.templates.write();
        for id in &self.stateful_ids {
            if let Some(entry) = self.entries.get_mut(id) {
                entry.stateful_anchor = None;
            }
            if let Some(candidate) = templates.candidates.get_mut(id) {
                candidate.stateful_anchor = None;
            }
        }
    }

    /// Marks native operations that passed the current finalized-anchor check.
    pub(crate) fn validate_stateful_at(
        &mut self,
        transaction_ids: impl IntoIterator<Item = Hash384>,
        anchor: Hash384,
    ) {
        let mut templates = self.templates.write();
        for id in transaction_ids {
            if self.stateful_ids.contains(&id)
                && let Some(entry) = self.entries.get_mut(&id)
            {
                entry.stateful_anchor = Some(anchor);
                if let Some(candidate) = templates.candidates.get_mut(&id) {
                    candidate.stateful_anchor = Some(anchor);
                }
            }
        }
    }

    #[cfg(test)]
    pub(super) fn lease_template_at(
        &self,
        request: TemplateRequest<'_>,
        anchor: Option<Hash384>,
        now: Instant,
    ) -> Result<TemplateLease, MempoolError> {
        self.templates.lock()?.lease(request, anchor, now)
    }

    pub(crate) fn park_template_leases(&self, ids: &[Hash384]) {
        if let Ok(mut templates) = self.templates.lock() {
            templates.park(ids);
        }
    }

    /// Leases that count against the cap, and parked ones.
    #[cfg(test)]
    pub(crate) fn template_lease_counts(&self) -> (usize, usize) {
        let templates = self.templates.lock().unwrap();
        let counted = templates.counted();
        (counted, templates.active.len() - counted)
    }

    /// Count blocks carrying each transaction until finalization.
    pub(crate) fn carried_by(&self, held: &BTreeMap<Hash384, usize>) -> (usize, usize) {
        held.iter()
            .filter_map(|(id, blocks)| self.entries.contains_key(id).then_some(blocks))
            .fold((0, 0), |(carried, copies), blocks| {
                (carried + 1, copies + blocks)
            })
    }

    pub fn release(&mut self, ids: impl IntoIterator<Item = Hash384>) {
        let ids = ids.into_iter().collect::<Vec<_>>();
        let book = self.templates.clone();
        let mut templates = book.write();
        self.remove_entries_held(&mut templates, &ids);
        templates.release(&ids);
    }
}

impl TemplateLeases {
    pub(super) fn replace_base(&mut self, mut base: TemplateBase) -> u64 {
        let version = self.next_version;
        self.next_version = version.wrapping_add(1).max(1);
        base.version = version;
        self.base = Some(Arc::new(base));
        version
    }

    /// Fills a template level by level, at random within a level, from the oldest candidates
    /// that no other local template holds and no held block carries. Within a level, what was
    /// submitted here comes first (`TemplateFill::draw_level`): a relayed transaction is then
    /// usually mined by the node it was submitted to, not by two nodes at once.
    pub(super) fn lease(
        &mut self,
        request: TemplateRequest<'_>,
        anchor: Option<Hash384>,
        now: Instant,
    ) -> Result<TemplateLease, MempoolError> {
        let TemplateRequest {
            parents,
            limit,
            body_limits,
            mass_rules,
            scheduling,
            slot,
        } = request;
        self.prune(now);
        self.stats.templates += 1;
        let requested = limit.min(body_limits.max_transactions as usize);
        if requested == 0 || self.candidates.is_empty() || self.counted() >= scheduling.leases {
            if requested == 0 {
                self.stats.asked_empty += 1;
            } else if self.candidates.is_empty() {
                self.stats.empty_pool += 1;
            } else {
                self.stats.lease_cap += 1;
            }
            let snapshot = self.snapshot(scheduling.leases);
            self.stats.report_due(now, snapshot);
            let body = WorkBody::new(parents.clone(), Vec::new(), body_limits)?;
            let payload_mass = mass_rules.payload_mass(&body)?;
            return Ok(TemplateLease {
                issue: self.next_issue(),
                body,
                payload_mass,
            });
        }
        let issue = self.next_issue();

        let parent_count = parents.as_slice().len();
        let mut fill = TemplateFill {
            requested,
            body_limits,
            max_payload_mass: mass_rules.max_payload_mass,
            chosen: Vec::with_capacity(requested),
            body_bytes: empty_body_bytes(parent_count).ok_or(MempoolError::AccountingOverflow)?,
            payload_mass: empty_body_mass(parent_count, mass_rules)
                .ok_or(MempoolError::AccountingOverflow)?,
            signature_checks: 0,
            transparent_payload_bytes: 0,
            carries_evidence: false,
            refused: 0,
            other: 0,
            young: 0,
        };
        let window = scheduling.sample.max(requested);
        let mut level = Vec::new();
        let mut later = Vec::new();
        let mut level_of = None;
        let mut taken = 0_usize;
        let Self {
            ready,
            candidates,
            held,
            stats,
            random,
            ..
        } = self;
        for priority in ready.iter() {
            if taken == window {
                break;
            }
            let id = priority.transaction_id;
            if held.contains_key(&id) {
                stats.skipped_held += 1;
                continue;
            }
            let Some(entry) = candidates.get(&id) else {
                continue;
            };
            if is_stateful(&entry.transaction)
                && anchor.is_some_and(|current| entry.stateful_anchor != Some(current))
            {
                stats.skipped_anchor += 1;
                continue;
            }
            let entry_level = fee_level(priority.fee);
            if level_of.is_some_and(|current| current != entry_level) {
                fill.draw_level(
                    &mut level,
                    &mut later,
                    (now, scheduling.relayed_wait, slot),
                    random,
                );
                if fill.is_full() {
                    break;
                }
            }
            level_of = Some(entry_level);
            level.push(entry);
            taken += 1;
        }
        fill.draw_level(
            &mut level,
            &mut later,
            (now, scheduling.relayed_wait, slot),
            random,
        );

        let full = fill.is_full();
        stats.refused_limits += fill.refused as u64;
        stats.chosen += fill.chosen.len() as u64;
        stats.chosen_other += fill.other as u64;
        stats.chosen_young += fill.young as u64;
        if fill.chosen.is_empty() {
            stats.none_chosen += 1;
        } else {
            stats.filled += 1;
        }
        if full {
            stats.full += 1;
        }
        let mut chosen = fill.chosen;
        chosen.sort_unstable_by_key(|entry| entry.priority);
        let transactions = chosen
            .iter()
            .map(|entry| entry.transaction.as_ref().clone())
            .collect::<Vec<_>>();
        let body = WorkBody::new(parents.clone(), transactions, body_limits)?;
        let payload_mass = mass_rules.payload_mass(&body)?;
        let ids = chosen
            .iter()
            .map(|entry| {
                ready.remove(&entry.priority);
                entry.priority.transaction_id
            })
            .collect::<BTreeSet<_>>();
        if !ids.is_empty() {
            self.insert(issue, now, ids);
        }
        let snapshot = self.snapshot(scheduling.leases);
        self.stats.report_due(now, snapshot);
        Ok(TemplateLease {
            issue,
            body,
            payload_mass,
        })
    }

    fn snapshot(&self, lease_cap: usize) -> TemplateSnapshot {
        let counted = self.counted();
        TemplateSnapshot {
            pooled: self.candidates.len(),
            held: self.held.len(),
            leases: counted,
            parked: self.active.len() - counted,
            lease_cap,
            leased: self.assigned.len(),
        }
    }
}
