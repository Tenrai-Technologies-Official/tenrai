use super::*;

impl Mempool {
    pub(super) fn remove_entries(&mut self, ids: &[Hash384]) {
        for id in ids {
            let Some(entry) = self.entries.remove(id) else {
                continue;
            };
            self.served.remove_transaction(id);
            self.priority.remove(&entry.priority);
            self.templates
                .get_mut()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .ready
                .remove(&entry.priority);
            self.wire_bytes = self.wire_bytes.saturating_sub(entry.wire_bytes);
            self.mass = self.mass.saturating_sub(entry.mass);
            if self.stateful_ids.remove(id) {
                self.stateful_signature_checks = self
                    .stateful_signature_checks
                    .saturating_sub(entry.signature_checks);
            }
            for input in entry.inputs {
                if self.reserved_inputs.get(&input) == Some(id) {
                    self.reserved_inputs.remove(&input);
                }
            }
            for output in entry.transaction.body().outputs() {
                let emptied = self.paying.get_mut(&output.lock).is_some_and(|ids| {
                    ids.remove(id);
                    ids.is_empty()
                });
                if emptied {
                    self.paying.remove(&output.lock);
                }
            }
        }
    }

    pub(super) fn select_evictions(
        &self,
        wire_bytes: usize,
        mass: u64,
        fee: MempoolFee,
        selected: &BTreeSet<Hash384>,
    ) -> Result<Vec<Hash384>, MempoolError> {
        let mut remaining_entries = self.entries.len();
        let mut remaining_wire_bytes = self.wire_bytes;
        let mut remaining_mass = self.mass;
        for id in selected {
            let Some(entry) = self.entries.get(id) else {
                continue;
            };
            remaining_entries = remaining_entries
                .checked_sub(1)
                .ok_or(MempoolError::AccountingOverflow)?;
            remaining_wire_bytes = remaining_wire_bytes
                .checked_sub(entry.wire_bytes)
                .ok_or(MempoolError::AccountingOverflow)?;
            remaining_mass = remaining_mass
                .checked_sub(entry.mass)
                .ok_or(MempoolError::AccountingOverflow)?;
        }
        if self.capacity_fits(
            remaining_entries,
            remaining_wire_bytes,
            remaining_mass,
            wire_bytes,
            mass,
        )? {
            return Ok(Vec::new());
        }

        let mut templates = self
            .templates
            .lock()
            .map_err(|_| MempoolError::TemplateScheduler)?;
        templates.prune(Instant::now(), &self.entries);

        let mut evicted = Vec::new();
        for priority in self.priority.iter().rev() {
            if selected.contains(&priority.transaction_id) {
                continue;
            }
            if templates.assigned.contains_key(&priority.transaction_id) {
                continue;
            }
            if fee.density_cmp(priority.fee) != Ordering::Greater {
                break;
            }
            let Some(entry) = self.entries.get(&priority.transaction_id) else {
                continue;
            };
            remaining_entries = remaining_entries
                .checked_sub(1)
                .ok_or(MempoolError::AccountingOverflow)?;
            remaining_wire_bytes = remaining_wire_bytes
                .checked_sub(entry.wire_bytes)
                .ok_or(MempoolError::AccountingOverflow)?;
            remaining_mass = remaining_mass
                .checked_sub(entry.mass)
                .ok_or(MempoolError::AccountingOverflow)?;
            evicted.push(priority.transaction_id);
            if self.capacity_fits(
                remaining_entries,
                remaining_wire_bytes,
                remaining_mass,
                wire_bytes,
                mass,
            )? {
                return Ok(evicted);
            }
        }
        self.capacity_error(
            remaining_entries,
            remaining_wire_bytes,
            remaining_mass,
            wire_bytes,
            mass,
        )?;
        Err(MempoolError::AccountingOverflow)
    }

    pub(super) fn select_stateful_evictions(
        &self,
        stateful: bool,
        signature_checks: u32,
        fee: MempoolFee,
    ) -> Result<Vec<Hash384>, MempoolError> {
        if !stateful {
            return Ok(Vec::new());
        }
        let required_signature_checks = self
            .stateful_signature_checks
            .checked_add(signature_checks)
            .ok_or(MempoolError::AccountingOverflow)?
            .saturating_sub(MAX_STATEFUL_SIGNATURE_CHECKS);
        let required_entries = self
            .stateful_ids
            .len()
            .checked_add(1)
            .ok_or(MempoolError::AccountingOverflow)?
            .saturating_sub(MAX_STATEFUL_TRANSACTIONS);
        if required_signature_checks == 0 && required_entries == 0 {
            return Ok(Vec::new());
        }

        let mut templates = self
            .templates
            .lock()
            .map_err(|_| MempoolError::TemplateScheduler)?;
        templates.prune(Instant::now(), &self.entries);

        let mut released = 0_u32;
        let mut removed = 0_usize;
        let mut evicted = Vec::new();
        for priority in self.priority.iter().rev() {
            if fee.density_cmp(priority.fee) != Ordering::Greater {
                break;
            }
            if templates.assigned.contains_key(&priority.transaction_id) {
                continue;
            }
            let Some(entry) = self.entries.get(&priority.transaction_id) else {
                continue;
            };
            if !is_stateful(&entry.transaction) {
                continue;
            }
            released = released
                .checked_add(entry.signature_checks)
                .ok_or(MempoolError::AccountingOverflow)?;
            removed = removed
                .checked_add(1)
                .ok_or(MempoolError::AccountingOverflow)?;
            evicted.push(priority.transaction_id);
            if released >= required_signature_checks && removed >= required_entries {
                return Ok(evicted);
            }
        }
        Err(MempoolError::StatefulCapacity)
    }

    pub(super) fn ensure_stateful_capacity(
        &self,
        stateful: bool,
        signature_checks: u32,
        evicted: &[Hash384],
    ) -> Result<(), MempoolError> {
        if !stateful {
            return Ok(());
        }
        let mut removed_entries = 0_usize;
        let mut removed_signature_checks = 0_u32;
        for id in evicted {
            let Some(entry) = self.entries.get(id) else {
                continue;
            };
            if !is_stateful(&entry.transaction) {
                continue;
            }
            removed_entries = removed_entries
                .checked_add(1)
                .ok_or(MempoolError::AccountingOverflow)?;
            removed_signature_checks = removed_signature_checks
                .checked_add(entry.signature_checks)
                .ok_or(MempoolError::AccountingOverflow)?;
        }
        let retained_entries = self
            .stateful_ids
            .len()
            .checked_sub(removed_entries)
            .ok_or(MempoolError::AccountingOverflow)?;
        let retained_signature_checks = self
            .stateful_signature_checks
            .checked_sub(removed_signature_checks)
            .ok_or(MempoolError::AccountingOverflow)?;
        if retained_entries >= MAX_STATEFUL_TRANSACTIONS
            || retained_signature_checks
                .checked_add(signature_checks)
                .ok_or(MempoolError::AccountingOverflow)?
                > MAX_STATEFUL_SIGNATURE_CHECKS
        {
            return Err(MempoolError::StatefulCapacity);
        }
        Ok(())
    }

    fn capacity_fits(
        &self,
        entries: usize,
        wire_bytes: usize,
        mass: u64,
        candidate_wire_bytes: usize,
        candidate_mass: u64,
    ) -> Result<bool, MempoolError> {
        Ok(entries
            .checked_add(1)
            .ok_or(MempoolError::AccountingOverflow)?
            <= self.max_entries
            && wire_bytes
                .checked_add(candidate_wire_bytes)
                .ok_or(MempoolError::AccountingOverflow)?
                <= self.max_wire_bytes
            && mass
                .checked_add(candidate_mass)
                .ok_or(MempoolError::AccountingOverflow)?
                <= self.max_mass)
    }

    fn capacity_error(
        &self,
        entries: usize,
        wire_bytes: usize,
        mass: u64,
        candidate_wire_bytes: usize,
        candidate_mass: u64,
    ) -> Result<(), MempoolError> {
        if entries
            .checked_add(1)
            .ok_or(MempoolError::AccountingOverflow)?
            > self.max_entries
        {
            return Err(MempoolError::Full);
        }
        if wire_bytes
            .checked_add(candidate_wire_bytes)
            .ok_or(MempoolError::AccountingOverflow)?
            > self.max_wire_bytes
        {
            return Err(MempoolError::WireCapacity);
        }
        if mass
            .checked_add(candidate_mass)
            .ok_or(MempoolError::AccountingOverflow)?
            > self.max_mass
        {
            return Err(MempoolError::MassCapacity);
        }
        Ok(())
    }

    /// Removes transactions that cannot execute at the next finalized height.
    pub(crate) fn expire_at(&mut self, earliest_execution_height: u64) -> Vec<Hash384> {
        let expired = self
            .entries
            .iter()
            .filter_map(|(transaction_id, entry)| {
                (entry.transaction.body().valid_until_height() < earliest_execution_height)
                    .then_some(*transaction_id)
            })
            .collect::<Vec<_>>();
        self.release(expired.iter().copied());
        expired
    }

    /// Takes the rules an upgrade brings. `reweigh` gives a transaction's mass under them, or
    /// nothing when they refuse it or its fee; what they refuse or a block no longer fits leaves
    /// the pool, the rest keeps its place by its new fee per mass.
    pub(crate) fn enter_rules(
        &mut self,
        fit: TransactionFit,
        reweigh: impl Fn(&WireTransaction, u128) -> Option<u64>,
    ) -> Vec<Hash384> {
        self.fit = fit;
        let mut refused = Vec::new();
        let mut reweighed = Vec::new();
        let mut total_mass = 0_u128;
        for (transaction_id, entry) in &self.entries {
            match reweigh(&entry.transaction, entry.priority.fee.total_atoms) {
                Some(mass)
                    if mass != 0 && mass <= fit.mass && entry.wire_bytes <= fit.wire_bytes =>
                {
                    let priority = PoolPriority {
                        fee: MempoolFee::new(entry.priority.fee.total_atoms, mass),
                        ..entry.priority
                    };
                    // A usize-sized pool of u64 masses fits u128 on the supported
                    // 32/64-bit platforms, even when its new total exceeds u64.
                    total_mass = total_mass
                        .checked_add(u128::from(mass))
                        .expect("bounded pool mass fits u128");
                    reweighed.push((priority, mass));
                }
                _ => refused.push(*transaction_id),
            }
        }
        // A rule change may increase the sum even when each transaction still
        // fits a block. Apply the existing pool bound under the new priorities.
        reweighed.sort_unstable_by_key(|(priority, _)| *priority);
        while total_mass > u128::from(self.max_mass) {
            let (priority, mass) = reweighed.pop().expect("positive total has an entry");
            total_mass -= u128::from(mass);
            refused.push(priority.transaction_id);
        }
        // Remove entries and their leases using their OLD masses. Updating
        // counters piecemeal after repricing could saturate and lose accounting.
        self.release(refused.iter().copied());
        let templates = self
            .templates
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (priority, mass) in reweighed {
            let entry = self
                .entries
                .get_mut(&priority.transaction_id)
                .expect("retained repriced entry exists");
            self.priority.remove(&entry.priority);
            templates.ready.remove(&entry.priority);
            entry.mass = mass;
            entry.priority = priority;
            self.priority.insert(entry.priority);
            templates.offer(entry.priority);
        }
        self.mass = u64::try_from(total_mass).expect("retained mass is within the u64 pool bound");
        refused
    }

    /// Evicts local transactions whose inputs were consumed by a finalized cut.
    pub(crate) fn remove_conflicting_inputs(
        &mut self,
        consumed_inputs: &BTreeSet<OutPoint>,
    ) -> Vec<Hash384> {
        let transaction_ids = consumed_inputs
            .iter()
            .filter_map(|input| self.reserved_inputs.get(input).copied())
            .collect::<BTreeSet<_>>();
        self.release(transaction_ids.iter().copied());
        transaction_ids.into_iter().collect()
    }
}

impl TemplateLeases {
    pub(super) fn next_issue(&mut self) -> u64 {
        loop {
            let issue = self.next_issue;
            self.next_issue = self.next_issue.wrapping_add(1).max(1);
            if !self.active.contains_key(&issue) {
                return issue;
            }
        }
    }

    pub(super) fn offer(&mut self, priority: PoolPriority) {
        if !self.assigned.contains_key(&priority.transaction_id) {
            self.ready.insert(priority);
        }
    }

    pub(super) fn prune(&mut self, now: Instant, entries: &BTreeMap<Hash384, PooledTransaction>) {
        let expired = self
            .active
            .iter()
            .filter_map(|(issue, lease)| (lease.expires_at <= now).then_some(*issue))
            .collect::<Vec<_>>();
        for issue in expired {
            let lease = self
                .active
                .remove(&issue)
                .expect("the expired lease was found");
            for id in lease.transaction_ids {
                if self.assigned.get(&id) == Some(&issue) {
                    self.assigned.remove(&id);
                    if let Some(entry) = entries.get(&id) {
                        self.ready.insert(entry.priority);
                    }
                }
            }
        }
    }

    pub(super) fn insert(&mut self, issue: u64, now: Instant, transaction_ids: BTreeSet<Hash384>) {
        for id in &transaction_ids {
            self.assigned.insert(*id, issue);
        }
        self.active.insert(
            issue,
            LeaseEntry {
                expires_at: now + TEMPLATE_LEASE_TTL,
                transaction_ids,
                parked: false,
            },
        );
    }

    pub(super) fn park(&mut self, ids: &[Hash384]) {
        for id in ids {
            if let Some(lease) = self
                .assigned
                .get(id)
                .and_then(|issue| self.active.get_mut(issue))
            {
                lease.parked = true;
            }
        }
    }

    /// Leases that count against the cap.
    pub(super) fn counted(&self) -> usize {
        self.active.values().filter(|lease| !lease.parked).count()
    }

    pub(super) fn release(&mut self, ids: &[Hash384]) {
        let mut empty = BTreeSet::new();
        for id in ids {
            let Some(issue) = self.assigned.remove(id) else {
                continue;
            };
            if let Some(lease) = self.active.get_mut(&issue) {
                lease.transaction_ids.remove(id);
                if lease.transaction_ids.is_empty() {
                    empty.insert(issue);
                }
            }
        }
        for issue in empty {
            self.active.remove(&issue);
        }
    }
}
