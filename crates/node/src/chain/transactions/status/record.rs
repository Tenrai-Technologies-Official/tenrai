use super::*;

impl TransactionStatusTracker {
    pub(super) fn record_receiving(&mut self, transaction_id: Hash384, block_id: Hash384) -> bool {
        if self
            .entries
            .get(&transaction_id)
            .is_some_and(TrackedTransaction::blocks_speculation)
        {
            return false;
        }

        let (state_changed, removed, added, overflowed) = {
            let entry = match self.ensure_entry(transaction_id) {
                Some(entry) => entry,
                None => return false,
            };
            let state_changed = entry.lifecycle != TransactionLifecycle::Receiving;
            entry.lifecycle = TransactionLifecycle::Receiving;
            entry.failure = None;
            let mut removed = None;
            let (added, overflowed) = if entry.observed_work.contains(&block_id) {
                (false, false)
            } else if entry.observed_work.len() < MAX_OBSERVED_WORKS_PER_TRANSACTION {
                entry.observed_work.insert(block_id);
                (true, false)
            } else {
                let largest = entry.observed_work.last().copied();
                if largest.is_some_and(|current| block_id < current) {
                    let largest = largest.expect("the nonempty observed-work set has a last ID");
                    entry.observed_work.remove(&largest);
                    entry.observed_work.insert(block_id);
                    removed = Some(largest);
                    (true, true)
                } else {
                    (false, true)
                }
            };
            if overflowed {
                entry.untracked_work_count = entry.untracked_work_count.saturating_add(1);
            }
            (state_changed, removed, added, overflowed)
        };
        if let Some(removed) = removed {
            self.remove_work_index(removed, transaction_id);
        }
        if added {
            self.by_work
                .entry(block_id)
                .or_default()
                .insert(transaction_id);
        }
        self.refile(transaction_id);
        state_changed || removed.is_some() || added || overflowed
    }

    pub(super) fn record_registered(
        &mut self,
        transaction_id: Hash384,
        block_id: Hash384,
        cut: FinalizedCut,
    ) -> bool {
        if self
            .entries
            .get(&transaction_id)
            .is_some_and(TrackedTransaction::blocks_speculation)
        {
            return false;
        }

        let changed = self.record_receiving(transaction_id, block_id);
        self.detach_work_index(transaction_id);
        let registered_changed = {
            let entry = match self.ensure_entry(transaction_id) {
                Some(entry) => entry,
                None => return changed,
            };
            let registered_changed = entry.lifecycle != TransactionLifecycle::Registered
                || entry.registered_cut != Some(cut)
                || entry.observed_work.len() != 1
                || !entry.observed_work.contains(&block_id);
            entry.lifecycle = TransactionLifecycle::Registered;
            entry.observed_work.clear();
            entry.observed_work.insert(block_id);
            entry.untracked_work_count = 0;
            entry.registered_cut = Some(cut);
            entry.failure = None;
            registered_changed
        };
        self.refile(transaction_id);
        changed || registered_changed
    }

    pub(super) fn record_execution(
        &mut self,
        transaction_id: Hash384,
        cut: FinalizedCut,
        block_id: Option<Hash384>,
        outcome: ExecutionOutcome,
    ) -> bool {
        if let Some(entry) = self.entries.get(&transaction_id)
            && let Some(existing_cut) = entry.finalized_cut
            && (existing_cut.height >= cut.height
                || outcome.priority() <= entry.finalized_priority().unwrap_or_default())
        {
            return false;
        }

        self.detach_work_index(transaction_id);
        {
            let entry = match self.ensure_entry(transaction_id) {
                Some(entry) => entry,
                None => return false,
            };
            entry.untracked_work_count = 0;
            if block_id.is_some_and(|block_id| !entry.observed_work.contains(&block_id)) {
                entry.registered_cut = None;
            }
            entry.locally_expired = false;
            if let Some(block_id) = block_id {
                entry.observed_work.clear();
                entry.observed_work.insert(block_id);
            }
            match outcome {
                ExecutionOutcome::Applied => {
                    entry.lifecycle = TransactionLifecycle::Finalized;
                    entry.finalized_cut = Some(cut);
                    entry.failure = None;
                }
                ExecutionOutcome::Failed(failure) => {
                    entry.lifecycle = TransactionLifecycle::Failed;
                    entry.finalized_cut = Some(cut);
                    entry.failure = Some(failure);
                }
            }
        }
        self.refile(transaction_id);
        self.terminal.insert(transaction_id);
        true
    }

    /// Reconciles a local watch with the durable transaction index.
    pub(crate) fn reconcile_terminal(
        &mut self,
        status: TransactionStatus,
    ) -> Option<TransactionStatus> {
        status.finalized_cut?;
        debug_assert!(status.validate().is_ok());

        let transaction_id = status.transaction_id.hash();
        if self
            .entries
            .get(&transaction_id)
            .is_some_and(|entry| !terminal_replaces(entry, &status))
        {
            return None;
        }
        self.detach_work_index(transaction_id);
        let entry = self.ensure_entry(transaction_id)?;
        entry.lifecycle = status.lifecycle;
        entry.observed_work.clear();
        if let Some(work) = status.observed_work {
            entry.observed_work.insert(work.block_id.hash());
        }
        entry.untracked_work_count = 0;
        entry.registered_cut = status.registered_cut;
        entry.finalized_cut = status.finalized_cut;
        entry.failure = status.failure;
        entry.locally_expired = false;
        let status = entry.status(transaction_id);
        self.refile(transaction_id);
        self.terminal.insert(transaction_id);
        Some(status)
    }

    /// Durable results without live watchers are served from RocksDB instead.
    pub(crate) fn discard_unwatched_terminals(&mut self, watched: &BTreeSet<Hash384>) {
        let stale = self
            .terminal
            .iter()
            .filter(|transaction_id| !watched.contains(transaction_id))
            .copied()
            .collect::<Vec<_>>();
        for transaction_id in stale {
            self.remove_entry(transaction_id);
        }
    }

    pub(super) fn ensure_entry(
        &mut self,
        transaction_id: Hash384,
    ) -> Option<&mut TrackedTransaction> {
        if !self.entries.contains_key(&transaction_id) && !self.make_room() {
            return None;
        }
        let touched = self.next_touch();
        self.entries
            .entry(transaction_id)
            .or_insert_with(|| TrackedTransaction::processing(touched))
            .touched = touched;
        self.refile(transaction_id);
        self.entries.get_mut(&transaction_id)
    }

    /// Gives up the finalized or failed entry touched longest ago until one more fits.
    fn make_room(&mut self) -> bool {
        while self.entries.len() >= self.capacity {
            let Some(&(_, transaction_id)) = self.evictable.first() else {
                return false;
            };
            self.remove_entry(transaction_id);
        }
        true
    }

    /// Files an entry under its last touch while it may be evicted, and nowhere otherwise. Every
    /// change of an entry's lifecycle or touch ends here.
    pub(super) fn refile(&mut self, transaction_id: Hash384) {
        let Some(entry) = self.entries.get_mut(&transaction_id) else {
            return;
        };
        let due = entry.is_evictable_advisory_entry().then_some(entry.touched);
        if entry.filed_at == due {
            return;
        }
        if let Some(filed) = entry.filed_at {
            self.evictable.remove(&(filed, transaction_id));
        }
        if let Some(touched) = due {
            self.evictable.insert((touched, transaction_id));
        }
        entry.filed_at = due;
    }

    fn detach_work_index(&mut self, transaction_id: Hash384) {
        let work_ids = self
            .entries
            .get(&transaction_id)
            .map(|entry| entry.observed_work.iter().copied().collect::<Vec<_>>())
            .unwrap_or_default();
        for block_id in work_ids {
            self.remove_work_index(block_id, transaction_id);
        }
    }

    pub(super) fn remove_entry(&mut self, transaction_id: Hash384) {
        self.terminal.remove(&transaction_id);
        let Some(entry) = self.entries.remove(&transaction_id) else {
            return;
        };
        if let Some(filed) = entry.filed_at {
            self.evictable.remove(&(filed, transaction_id));
        }
        for block_id in entry.observed_work {
            self.remove_work_index(block_id, transaction_id);
        }
    }

    fn remove_work_index(&mut self, block_id: Hash384, transaction_id: Hash384) {
        let empty = if let Some(transaction_ids) = self.by_work.get_mut(&block_id) {
            transaction_ids.remove(&transaction_id);
            transaction_ids.is_empty()
        } else {
            false
        };
        if empty {
            self.by_work.remove(&block_id);
        }
    }

    pub(super) fn next_touch(&mut self) -> u64 {
        self.next_touch = self.next_touch.saturating_add(1);
        self.next_touch
    }
}

fn terminal_replaces(entry: &TrackedTransaction, incoming: &TransactionStatus) -> bool {
    let Some(incoming_cut) = incoming.finalized_cut else {
        return false;
    };
    let Some(existing_cut) = entry.finalized_cut else {
        return true;
    };
    if incoming_cut.height <= existing_cut.height {
        return false;
    }
    terminal_status_priority(incoming) > entry.finalized_priority().unwrap_or_default()
}

fn terminal_status_priority(status: &TransactionStatus) -> u8 {
    match (status.lifecycle, status.failure) {
        (TransactionLifecycle::Finalized, None) => 4,
        (TransactionLifecycle::Failed, Some(TransactionFailure::Conflict)) => 3,
        (TransactionLifecycle::Failed, Some(TransactionFailure::Expired)) => 2,
        (TransactionLifecycle::Failed, Some(TransactionFailure::NoEffect)) => 1,
        _ => 0,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ReceiptOutcome {
    pub(super) block_id: Hash384,
    pub(super) result: ExecutionOutcome,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ExecutionOutcome {
    Applied,
    Failed(TransactionFailure),
}

impl ReceiptOutcome {
    pub(super) fn from_receipt(block_id: Hash384, receipt: CutStateReceipt) -> Self {
        let result = match receipt {
            CutStateReceipt::Payment(receipt) => match receipt.outcome() {
                PaymentOutcome::Applied(_) => ExecutionOutcome::Applied,
                PaymentOutcome::NoEffect(PaymentNoEffect::DuplicateCanonical)
                | PaymentOutcome::NoEffect(PaymentNoEffect::InputUnavailable) => {
                    ExecutionOutcome::Failed(TransactionFailure::Conflict)
                }
                PaymentOutcome::NoEffect(PaymentNoEffect::OutsideValidityInterval) => {
                    ExecutionOutcome::Failed(TransactionFailure::Expired)
                }
            },
            CutStateReceipt::Stake(receipt) => match receipt.outcome() {
                StakeOutcome::Applied(_) => ExecutionOutcome::Applied,
                StakeOutcome::NoEffect(StakeNoEffect::DuplicateCanonical)
                | StakeOutcome::NoEffect(StakeNoEffect::InputUnavailable) => {
                    ExecutionOutcome::Failed(TransactionFailure::Conflict)
                }
                StakeOutcome::NoEffect(
                    StakeNoEffect::OutsideValidityInterval | StakeNoEffect::EvidenceOutsideWindow,
                ) => ExecutionOutcome::Failed(TransactionFailure::Expired),
                StakeOutcome::NoEffect(
                    StakeNoEffect::StateChanged | StakeNoEffect::EvidenceLimit,
                ) => ExecutionOutcome::Failed(TransactionFailure::NoEffect),
            },
        };
        Self { block_id, result }
    }
}

impl ExecutionOutcome {
    pub(super) const fn priority(self) -> u8 {
        match self {
            Self::Applied => 4,
            Self::Failed(TransactionFailure::Conflict) => 3,
            Self::Failed(TransactionFailure::Expired) => 2,
            Self::Failed(TransactionFailure::NoEffect) => 1,
            Self::Failed(TransactionFailure::Dropped | TransactionFailure::Invalid) => 0,
        }
    }
}
