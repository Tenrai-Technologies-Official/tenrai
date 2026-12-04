use super::{bootstrap::ChainStore, events::finalized_cut, work_pool::ExpiredWork};
use std::collections::{BTreeMap, BTreeSet};
use tenrai_client_api::{
    ApiVersion, FinalizedCut, Hash384Hex, ObservedWork, TransactionFailure, TransactionLifecycle,
    TransactionStatus,
};
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    CutStateReceipt, FinalizedHead, PaymentNoEffect, PaymentOutcome, StakeNoEffect, StakeOutcome,
    TransparentWorkReceipt,
};
use tenrai_traidag_storage::{
    FinalizedTransactionLocationStoreError, FinalizedTransactionOutcome, FinalizedTransactionRecord,
};

mod record;
use record::*;

const MAX_TRACKED_TRANSACTIONS: usize = 65_536;
const MAX_OBSERVED_WORKS_PER_TRANSACTION: usize = 4;

/// Builds an API status from the durable terminal transaction index.
pub(crate) fn finalized_status(
    record: FinalizedTransactionRecord,
    registered_cut: Option<FinalizedCut>,
) -> TransactionStatus {
    let location = record.location();
    let finalized_cut = FinalizedCut {
        height: location.finalized_height(),
        cut_id: Hash384Hex::new(location.finalized_cut_id()),
        state_root: Hash384Hex::new(location.state_root()),
        validator_set_id: Hash384Hex::new(location.validator_set_id()),
    };
    let (lifecycle, failure) = match record.outcome() {
        FinalizedTransactionOutcome::Applied => (TransactionLifecycle::Finalized, None),
        FinalizedTransactionOutcome::Conflict => (
            TransactionLifecycle::Failed,
            Some(TransactionFailure::Conflict),
        ),
        FinalizedTransactionOutcome::Expired => (
            TransactionLifecycle::Failed,
            Some(TransactionFailure::Expired),
        ),
        FinalizedTransactionOutcome::NoEffect => (
            TransactionLifecycle::Failed,
            Some(TransactionFailure::NoEffect),
        ),
    };
    TransactionStatus {
        api_version: ApiVersion::V1,
        transaction_id: Hash384Hex::new(record.transaction_id()),
        lifecycle,
        observed_work: Some(ObservedWork {
            block_id: Hash384Hex::new(location.work_id()),
        }),
        registered_cut,
        finalized_cut: Some(finalized_cut),
        failure,
    }
}

/// Reads the durable terminal index without touching the live engine.
pub(crate) fn finalized_status_from_store(
    chain: &ChainStore,
    transaction_id: Hash384,
) -> Result<Option<TransactionStatus>, FinalizedTransactionLocationStoreError> {
    TerminalStatuses::new(chain).read(transaction_id)
}

/// Terminal statuses with the cut their block was registered in; each height is read once.
pub(crate) struct TerminalStatuses<'a> {
    chain: &'a ChainStore,
    cuts: BTreeMap<u64, Option<FinalizedCut>>,
}

impl<'a> TerminalStatuses<'a> {
    pub(crate) fn new(chain: &'a ChainStore) -> Self {
        Self {
            chain,
            cuts: BTreeMap::new(),
        }
    }

    pub(crate) fn read(
        &mut self,
        transaction_id: Hash384,
    ) -> Result<Option<TransactionStatus>, FinalizedTransactionLocationStoreError> {
        if let Some(record) = self
            .chain
            .store()
            .finalized_transaction_location(transaction_id)?
        {
            return Ok(Some(self.of(record)));
        }
        let funding = self
            .chain
            .store()
            .private_funding_facts(transaction_id, self.chain.rules())
            .map_err(|_| {
                FinalizedTransactionLocationStoreError::Storage(
                    tenrai_traidag_storage::StoreError::Corrupt,
                )
            })?;
        Ok(funding.map(|(head, _)| {
            let cut = FinalizedCut {
                height: head.height(),
                cut_id: Hash384Hex::new(head.cut_id()),
                state_root: Hash384Hex::new(head.state_root()),
                validator_set_id: Hash384Hex::new(head.validator_set_id()),
            };
            TransactionStatus {
                api_version: ApiVersion::V1,
                transaction_id: Hash384Hex::new(transaction_id),
                lifecycle: TransactionLifecycle::Finalized,
                observed_work: None,
                registered_cut: Some(cut),
                finalized_cut: Some(cut),
                failure: None,
            }
        }))
    }

    /// Without its retained header or cut the block's registration stays unknown.
    pub(crate) fn of(&mut self, record: FinalizedTransactionRecord) -> TransactionStatus {
        let store = self.chain.store();
        let registered = store
            .work_registration_height(record.location().work_id())
            .ok()
            .flatten()
            .and_then(|height| {
                *self.cuts.entry(height).or_insert_with(|| {
                    store
                        .historical_candidate_at(self.chain.genesis(), self.chain.rules(), height)
                        .ok()
                        .flatten()
                        .map(|candidate| finalized_cut(FinalizedHead::from_candidate(candidate)))
                })
            });
        finalized_status(record, registered)
    }
}

/// Process-local status, never read by consensus.
pub(crate) struct TransactionStatusTracker {
    entries: BTreeMap<Hash384, TrackedTransaction>,
    by_work: BTreeMap<Hash384, BTreeSet<Hash384>>,
    /// The entries with a finalized cut, so that dropping the unwatched ones after every publish
    /// looks at those alone instead of at every tracked transaction.
    terminal: BTreeSet<Hash384>,
    /// The finalized and failed entries by their last touch, so that a full tracker finds the one
    /// touched longest ago without looking at every entry.
    evictable: BTreeSet<(u64, Hash384)>,
    capacity: usize,
    next_touch: u64,
}

impl Default for TransactionStatusTracker {
    fn default() -> Self {
        Self::with_capacity(MAX_TRACKED_TRANSACTIONS)
    }
}

#[derive(Clone, Debug)]
struct TrackedTransaction {
    lifecycle: TransactionLifecycle,
    observed_work: BTreeSet<Hash384>,
    untracked_work_count: u32,
    registered_cut: Option<FinalizedCut>,
    finalized_cut: Option<FinalizedCut>,
    failure: Option<TransactionFailure>,
    locally_expired: bool,
    touched: u64,
    /// The touch `evictable` files this entry under, while it may be evicted.
    filed_at: Option<u64>,
}

impl TrackedTransaction {
    fn processing(touched: u64) -> Self {
        Self {
            lifecycle: TransactionLifecycle::Processing,
            observed_work: BTreeSet::new(),
            untracked_work_count: 0,
            registered_cut: None,
            finalized_cut: None,
            failure: None,
            locally_expired: false,
            touched,
            filed_at: None,
        }
    }

    fn status(&self, transaction_id: Hash384) -> TransactionStatus {
        TransactionStatus {
            api_version: ApiVersion::V1,
            transaction_id: Hash384Hex::new(transaction_id),
            lifecycle: self.lifecycle,
            observed_work: self
                .observed_work
                .first()
                .copied()
                .map(|block_id| ObservedWork {
                    block_id: Hash384Hex::new(block_id),
                }),
            registered_cut: self.registered_cut,
            finalized_cut: self.finalized_cut,
            failure: self.failure,
        }
    }

    fn can_reenter_speculation(&self) -> bool {
        self.lifecycle == TransactionLifecycle::Failed
            && self.finalized_cut.is_none()
            && matches!(
                self.failure,
                Some(TransactionFailure::Expired | TransactionFailure::Dropped)
            )
    }

    fn has_observed_work(&self) -> bool {
        !self.observed_work.is_empty() || self.untracked_work_count != 0
    }

    fn blocks_speculation(&self) -> bool {
        self.lifecycle == TransactionLifecycle::Registered
            || self.lifecycle == TransactionLifecycle::Finalized
            || (self.lifecycle == TransactionLifecycle::Failed && !self.can_reenter_speculation())
    }

    fn is_evictable_advisory_entry(&self) -> bool {
        matches!(
            self.lifecycle,
            TransactionLifecycle::Finalized | TransactionLifecycle::Failed
        )
    }

    fn finalized_priority(&self) -> Option<u8> {
        self.finalized_cut?;
        match (self.lifecycle, self.failure) {
            (TransactionLifecycle::Finalized, None) => Some(4),
            (TransactionLifecycle::Failed, Some(TransactionFailure::Conflict)) => Some(3),
            (TransactionLifecycle::Failed, Some(TransactionFailure::Expired)) => Some(2),
            (TransactionLifecycle::Failed, Some(TransactionFailure::NoEffect)) => Some(1),
            _ => None,
        }
    }
}

impl TransactionStatusTracker {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            by_work: BTreeMap::new(),
            terminal: BTreeSet::new(),
            evictable: BTreeSet::new(),
            capacity,
            next_touch: 0,
        }
    }

    pub(crate) fn status(&self, transaction_id: Hash384) -> Option<TransactionStatus> {
        self.entries
            .get(&transaction_id)
            .map(|entry| entry.status(transaction_id))
    }

    /// Tracks a transaction after local admission succeeds.
    pub(crate) fn processing(&mut self, transaction_id: Hash384) -> Option<TransactionStatus> {
        if self
            .entries
            .get(&transaction_id)
            .is_some_and(TrackedTransaction::can_reenter_speculation)
        {
            self.remove_entry(transaction_id);
        }

        let existed = self.entries.contains_key(&transaction_id);
        let entry = self.ensure_entry(transaction_id)?;
        if existed {
            match entry.lifecycle {
                TransactionLifecycle::Processing => return None,
                TransactionLifecycle::Receiving
                | TransactionLifecycle::Registered
                | TransactionLifecycle::Finalized
                | TransactionLifecycle::Failed => return None,
            }
        }
        Some(entry.status(transaction_id))
    }

    /// Records fully verified work without making any state spendable.
    pub(crate) fn receiving(
        &mut self,
        block_id: Hash384,
        transaction_ids: impl IntoIterator<Item = Hash384>,
    ) -> Vec<TransactionStatus> {
        let mut changed = Vec::new();
        for transaction_id in transaction_ids {
            if self.record_receiving(transaction_id, block_id)
                && let Some(status) = self.status(transaction_id)
            {
                changed.push(status);
            }
        }
        changed
    }

    /// Records work admitted by a certified availability cut.
    pub(crate) fn receiving_work(
        &mut self,
        work: impl IntoIterator<Item = (Hash384, Vec<Hash384>)>,
    ) -> Vec<TransactionStatus> {
        work.into_iter()
            .flat_map(|(block_id, transaction_ids)| self.receiving(block_id, transaction_ids))
            .collect()
    }

    /// Marks work admitted by a persisted registration cut.
    pub(crate) fn registered(
        &mut self,
        cut: FinalizedCut,
        work: impl IntoIterator<Item = (Hash384, Vec<Hash384>)>,
    ) -> Vec<TransactionStatus> {
        let mut changed = Vec::new();
        for (block_id, transaction_ids) in work {
            for transaction_id in transaction_ids {
                if self.record_registered(transaction_id, block_id, cut)
                    && let Some(status) = self.status(transaction_id)
                {
                    changed.push(status);
                }
            }
        }
        changed
    }

    /// Applies receipts only after their execution cut is durable.
    pub(crate) fn executed(
        &mut self,
        cut: FinalizedCut,
        receipts: &[TransparentWorkReceipt],
    ) -> Vec<TransactionStatus> {
        let mut outcomes = BTreeMap::<Hash384, ReceiptOutcome>::new();
        for work in receipts {
            for receipt in work.receipts() {
                let transaction_id = receipt.transaction_id();
                let next = ReceiptOutcome::from_receipt(work.block_id(), *receipt);
                outcomes.entry(transaction_id).or_insert(next);
            }
        }

        let mut changed = Vec::new();
        for (transaction_id, outcome) in outcomes {
            if self.record_execution(transaction_id, cut, Some(outcome.block_id), outcome.result)
                && let Some(status) = self.status(transaction_id)
            {
                changed.push(status);
            }
        }
        changed
    }

    /// Rewinds advisory observations after unregistered work expires.
    pub(crate) fn expire(
        &mut self,
        expired: &[ExpiredWork],
        mut in_mempool: impl FnMut(Hash384) -> bool,
    ) -> Vec<TransactionStatus> {
        let mut changed = Vec::new();
        for work in expired {
            self.by_work.remove(&work.block_id);
            let transaction_ids = work
                .transaction_ids
                .iter()
                .copied()
                .collect::<BTreeSet<_>>();
            for transaction_id in transaction_ids {
                let mut update = false;
                if let Some(entry) = self.entries.get_mut(&transaction_id) {
                    if entry.lifecycle != TransactionLifecycle::Receiving {
                        continue;
                    }
                    let removed_tracked = entry.observed_work.remove(&work.block_id);
                    let removed_untracked = !removed_tracked && entry.untracked_work_count != 0;
                    if removed_untracked {
                        entry.untracked_work_count -= 1;
                    }
                    if !removed_tracked && !removed_untracked {
                        continue;
                    }
                    if !entry.has_observed_work() {
                        if in_mempool(transaction_id) {
                            entry.lifecycle = TransactionLifecycle::Processing;
                            entry.failure = None;
                        } else if entry.locally_expired {
                            entry.lifecycle = TransactionLifecycle::Failed;
                            entry.failure = Some(TransactionFailure::Expired);
                        } else {
                            entry.lifecycle = TransactionLifecycle::Failed;
                            entry.failure = Some(TransactionFailure::Dropped);
                            tracing::debug!(transaction = %transaction_id.to_hex(), work = %work.block_id.to_hex(), "transaction lost its last unregistered work");
                        }
                    }
                    update = true;
                }
                if update {
                    self.refile(transaction_id);
                }
                if update && let Some(status) = self.status(transaction_id) {
                    changed.push(status);
                }
            }
        }
        changed
    }

    /// Records local pool expiry without changing finalized or registered work.
    pub(crate) fn mempool_expired(
        &mut self,
        transaction_ids: impl IntoIterator<Item = Hash384>,
    ) -> Vec<TransactionStatus> {
        let mut changed = Vec::new();
        for transaction_id in transaction_ids {
            let mut update = false;
            if let Some(entry) = self.entries.get_mut(&transaction_id) {
                entry.locally_expired = true;
                if entry.lifecycle == TransactionLifecycle::Processing {
                    entry.lifecycle = TransactionLifecycle::Failed;
                    entry.failure = Some(TransactionFailure::Expired);
                    update = true;
                }
            }
            if update {
                self.refile(transaction_id);
            }
            if update && let Some(status) = self.status(transaction_id) {
                changed.push(status);
            }
        }
        changed
    }

    /// Marks local entries removed without a finalized result.
    pub(crate) fn mempool_evicted(
        &mut self,
        transaction_ids: impl IntoIterator<Item = Hash384>,
    ) -> Vec<TransactionStatus> {
        let mut changed = Vec::new();
        for transaction_id in transaction_ids {
            let mut update = false;
            if let Some(entry) = self.entries.get_mut(&transaction_id)
                && entry.lifecycle == TransactionLifecycle::Processing
            {
                entry.lifecycle = TransactionLifecycle::Failed;
                entry.failure = Some(TransactionFailure::Dropped);
                update = true;
            }
            if update {
                self.refile(transaction_id);
            }
            if update && let Some(status) = self.status(transaction_id) {
                changed.push(status);
            }
        }
        changed
    }

    /// Marks local entries displaced by a finalized spend.
    pub(crate) fn mempool_conflicted(
        &mut self,
        cut: FinalizedCut,
        transaction_ids: impl IntoIterator<Item = Hash384>,
    ) -> Vec<TransactionStatus> {
        let mut changed = Vec::new();
        for transaction_id in transaction_ids {
            if self
                .entries
                .get(&transaction_id)
                .is_some_and(|entry| entry.lifecycle == TransactionLifecycle::Registered)
            {
                continue;
            }
            if self.record_execution(
                transaction_id,
                cut,
                None,
                ExecutionOutcome::Failed(TransactionFailure::Conflict),
            ) && let Some(status) = self.status(transaction_id)
            {
                changed.push(status);
            }
        }
        changed
    }
}

#[cfg(test)]
#[path = "../../tests/execution/transaction_status.rs"]
mod tests;

#[cfg(test)]
#[path = "../../tests/execution/transaction_status_eviction.rs"]
mod eviction_tests;
