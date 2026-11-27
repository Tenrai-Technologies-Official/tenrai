use super::feed::{Feed, now_millis};
use crate::chain::{bootstrap::ChainStore, transaction_status::finalized_status};
use crate::p2p::host::NodeHost;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use tenrai_client_api::{
    AtomAmount, Hash384Hex, MempoolOutput, MempoolRemovalReason, MempoolTransaction,
    MempoolTransactionRemoved, MempoolTxRemoved, MempoolTxSeen, PendingOutput, SocketEvent,
    TransactionFailure, TransactionLifecycle, TransactionStatus,
};
use tenrai_primitives::{Address, Hash384, SpendLock};

const MAX_QUEUED: usize = 65_536;
const MAX_TRACKED: usize = 100_000;
const MAX_SCANS_PER_TICK: usize = 1_024;
const MAX_CHECKS_PER_CUT: usize = 1_024;
const FINALIZED_PAGE: usize = 256;

pub(crate) type Output = (u32, SpendLock, u128);

struct Tracked {
    announced: Vec<SpendLock>,
    streamed: bool,
}

/// Mempool transactions the node has told someone about, until they finalize or leave.
#[derive(Default)]
pub(crate) struct PendingTracker {
    queue: VecDeque<Hash384>,
    tracked: BTreeMap<Hash384, Tracked>,
    order: VecDeque<Hash384>,
}

impl PendingTracker {
    pub(crate) fn queue(&mut self, id: Hash384) {
        if self.queue.len() == MAX_QUEUED {
            self.queue.pop_front();
        }
        self.queue.push_back(id);
    }

    pub(crate) fn is_idle(&self) -> bool {
        self.tracked.is_empty()
    }

    /// Reads queued transactions under one non-blocking engine read; a busy engine just waits a tick.
    pub(crate) fn scan(&mut self, node: &NodeHost, feed: &Feed) {
        if self.queue.is_empty() {
            return;
        }
        if !feed.wants_pending() {
            self.queue.clear();
            return;
        }
        let shared = node.shared_engine();
        let Ok(engine) = shared.try_read() else {
            return;
        };
        let mut seen = Vec::with_capacity(self.queue.len().min(MAX_SCANS_PER_TICK));
        let mut batch = BTreeSet::new();
        for _ in 0..MAX_SCANS_PER_TICK {
            let Some(id) = self.queue.pop_front() else {
                break;
            };
            if self.tracked.contains_key(&id) || !batch.insert(id) {
                continue;
            }
            if let Some(transaction) = engine.mempool().get(id) {
                seen.push((id, outputs_of(transaction)));
            }
        }
        drop(engine);
        let now = now_millis();
        for (id, outputs) in seen {
            self.announce(feed, id, &outputs, now);
        }
    }

    pub(crate) fn announce(&mut self, feed: &Feed, id: Hash384, outputs: &[Output], now: u64) {
        let network = feed.address_network();
        let mut paid = BTreeMap::<SpendLock, Vec<PendingOutput>>::new();
        for (index, lock, amount) in outputs {
            if feed.is_watched(*lock) {
                paid.entry(*lock).or_default().push(PendingOutput {
                    output_index: *index,
                    amount: AtomAmount::new(*amount),
                });
            }
        }
        let announced = paid.keys().copied().collect::<Vec<_>>();
        for (lock, pending) in paid {
            feed.publish(SocketEvent::MempoolTxSeen(MempoolTxSeen {
                address: Address::new(lock).to_text(network),
                transaction_id: Hash384Hex::new(id),
                outputs: pending,
                seen_at_millis: now,
            }));
        }
        let streamed = feed.mempool_listened();
        if streamed {
            feed.publish(SocketEvent::MempoolTransaction(MempoolTransaction {
                transaction_id: Hash384Hex::new(id),
                outputs: outputs
                    .iter()
                    .map(|(index, lock, amount)| MempoolOutput {
                        output_index: *index,
                        address: Address::new(*lock).to_text(network),
                        amount: AtomAmount::new(*amount),
                    })
                    .collect(),
                seen_at_millis: now,
            }));
        }
        if announced.is_empty() && !streamed {
            return;
        }
        if self.order.len() >= MAX_TRACKED
            && let Some(oldest) = self.order.pop_front()
            && let Some(entry) = self.tracked.remove(&oldest)
        {
            retire(feed, oldest, &entry, MempoolRemovalReason::Unknown, None);
        }
        self.order.push_back(id);
        self.tracked.insert(
            id,
            Tracked {
                announced,
                streamed,
            },
        );
    }

    /// Finalized outcomes come from the cut's records; unresolved entries are checked off-lock.
    pub(crate) fn settle(
        &mut self,
        node: &NodeHost,
        feed: &Feed,
        finalized: &[Outcome],
    ) -> Vec<Hash384> {
        for outcome in finalized {
            self.finish(feed, *outcome);
        }
        if self.tracked.is_empty() {
            self.order.clear();
            return Vec::new();
        }
        let tracked = &self.tracked;
        self.order.retain(|id| tracked.contains_key(id));
        let candidates = self
            .order
            .iter()
            .take(MAX_CHECKS_PER_CUT)
            .copied()
            .collect::<Vec<_>>();
        let shared = node.shared_engine();
        let Ok(engine) = shared.try_read() else {
            return Vec::new();
        };
        let checked = candidates
            .iter()
            .map(|id| {
                (
                    *id,
                    engine.mempool().get(*id).is_some(),
                    engine.local_transaction_status(*id),
                )
            })
            .collect::<Vec<_>>();
        drop(engine);
        let mut unresolved = Vec::new();
        for (id, in_mempool, status) in checked {
            let front = self.order.pop_front();
            debug_assert_eq!(front, Some(id));
            if !self.tracked.contains_key(&id) {
                continue;
            }
            if in_mempool {
                self.order.push_back(id);
                continue;
            }
            if let Some(outcome) = status.as_ref().and_then(removal) {
                self.finish(feed, (id, outcome.0, outcome.1));
            } else if status.is_some() {
                self.order.push_back(id);
            } else {
                unresolved.push(id);
            }
        }
        unresolved
    }

    pub(crate) fn settle_durable(
        &mut self,
        node: &NodeHost,
        feed: &Feed,
        outcomes: impl IntoIterator<Item = (Hash384, Option<Outcome>)>,
    ) {
        let outcomes = outcomes.into_iter().collect::<Vec<_>>();
        let unresolved = outcomes
            .iter()
            .filter_map(|(id, outcome)| outcome.is_none().then_some(*id))
            .collect::<Vec<_>>();
        let current = if unresolved.is_empty() {
            Some(BTreeMap::new())
        } else {
            let shared = node.shared_engine();
            shared.try_read().ok().map(|engine| {
                unresolved
                    .iter()
                    .map(|id| {
                        (
                            *id,
                            (
                                engine.mempool().get(*id).is_some(),
                                engine.local_transaction_status(*id),
                            ),
                        )
                    })
                    .collect::<BTreeMap<_, _>>()
            })
        };
        for (id, outcome) in outcomes {
            if let Some(outcome) = outcome {
                self.finish(feed, outcome);
                continue;
            }
            let Some(current) = &current else {
                self.retry([id]);
                continue;
            };
            let Some((in_mempool, status)) = current.get(&id) else {
                self.retry([id]);
                continue;
            };
            if *in_mempool
                || status
                    .as_ref()
                    .is_some_and(|status| removal(status).is_none())
            {
                self.retry([id]);
            } else if let Some((reason, height)) = status.as_ref().and_then(removal) {
                self.finish(feed, (id, reason, height));
            } else {
                self.finish(feed, (id, MempoolRemovalReason::Unknown, None));
            }
        }
    }

    pub(crate) fn retry(&mut self, transaction_ids: impl IntoIterator<Item = Hash384>) {
        for transaction_id in transaction_ids {
            if self.tracked.contains_key(&transaction_id) && !self.order.contains(&transaction_id) {
                self.order.push_back(transaction_id);
            }
        }
    }

    fn finish(&mut self, feed: &Feed, (id, reason, height): Outcome) {
        if let Some(entry) = self.tracked.remove(&id) {
            retire(feed, id, &entry, reason, height);
        }
    }
}

pub(crate) type Outcome = (Hash384, MempoolRemovalReason, Option<u64>);

fn retire(
    feed: &Feed,
    id: Hash384,
    entry: &Tracked,
    reason: MempoolRemovalReason,
    height: Option<u64>,
) {
    let network = feed.address_network();
    for lock in &entry.announced {
        feed.publish(SocketEvent::MempoolTxRemoved(MempoolTxRemoved {
            address: Address::new(*lock).to_text(network),
            transaction_id: Hash384Hex::new(id),
            reason,
            finalized_height: height,
        }));
    }
    if entry.streamed {
        feed.publish(SocketEvent::MempoolTransactionRemoved(
            MempoolTransactionRemoved {
                transaction_id: Hash384Hex::new(id),
                reason,
                finalized_height: height,
            },
        ));
    }
}

pub(crate) fn outputs_of(transaction: &tenrai_traidag::WireTransaction) -> Vec<Output> {
    transaction
        .body()
        .outputs()
        .iter()
        .enumerate()
        .map(|(index, output)| {
            (
                u32::try_from(index).unwrap_or(u32::MAX),
                output.lock,
                output.amount,
            )
        })
        .collect()
}

/// Only final outcomes end a pending entry; a transaction sitting in a registered block stays pending.
pub(crate) fn removal(status: &TransactionStatus) -> Option<(MempoolRemovalReason, Option<u64>)> {
    let height = status.finalized_cut.as_ref().map(|cut| cut.height);
    match status.lifecycle {
        TransactionLifecycle::Finalized => Some((MempoolRemovalReason::Finalized, height)),
        TransactionLifecycle::Failed => Some((
            match status.failure {
                Some(TransactionFailure::Expired) => MempoolRemovalReason::Expired,
                Some(TransactionFailure::Dropped) => MempoolRemovalReason::Evicted,
                Some(TransactionFailure::Conflict) => MempoolRemovalReason::Conflict,
                Some(TransactionFailure::Invalid | TransactionFailure::NoEffect) => {
                    MempoolRemovalReason::Rejected
                }
                None => MempoolRemovalReason::Unknown,
            },
            height,
        )),
        _ => None,
    }
}

/// Every transaction the cut finalized, with how it ended; read from storage, not the engine.
pub(crate) fn finalized_outcomes(chain: &ChainStore, height: u64) -> Vec<Outcome> {
    let mut outcomes = Vec::new();
    let mut after = None;
    loop {
        let Ok(page) =
            chain
                .store()
                .finalized_transaction_locations_at_height(height, after, FINALIZED_PAGE)
        else {
            return outcomes;
        };
        for record in page.records() {
            let status = finalized_status(*record, None);
            if let Some((reason, _)) = removal(&status) {
                outcomes.push((record.transaction_id(), reason, Some(height)));
            }
        }
        match page.next_after() {
            Some(next) => after = Some(next),
            None => return outcomes,
        }
    }
}
