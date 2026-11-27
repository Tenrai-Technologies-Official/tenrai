use std::collections::BTreeMap;
use tenrai_client_api::TransactionStatus;
use tenrai_primitives::Hash384;
use thiserror::Error;
use tokio::sync::broadcast;

const MAX_STATUS_SUBSCRIBERS: usize = 32;
const STATUS_UPDATE_BUFFER: usize = 8;

/// A bounded local fan-out for one transaction's advisory status.
#[derive(Default)]
pub(crate) struct TransactionStatusSubscriptions {
    senders: BTreeMap<Hash384, broadcast::Sender<TransactionStatus>>,
}

pub(crate) struct TransactionStatusSubscription {
    pub(crate) snapshot: TransactionStatus,
    pub(crate) updates: broadcast::Receiver<TransactionStatus>,
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub(crate) enum TransactionStatusSubscriptionError {
    #[error("the transaction status is not tracked by this node")]
    NotFound,
    #[error("the transaction-status subscriber limit is reached")]
    AtCapacity,
}

impl TransactionStatusSubscriptions {
    /// Takes a snapshot and joins its update stream while the engine is locked.
    pub(crate) fn subscribe(
        &mut self,
        snapshot: TransactionStatus,
    ) -> Result<TransactionStatusSubscription, TransactionStatusSubscriptionError> {
        self.remove_idle();
        if self.receiver_count() >= MAX_STATUS_SUBSCRIBERS {
            return Err(TransactionStatusSubscriptionError::AtCapacity);
        }

        let transaction_id = snapshot.transaction_id.hash();
        let sender = self
            .senders
            .entry(transaction_id)
            .or_insert_with(|| broadcast::channel(STATUS_UPDATE_BUFFER).0);
        Ok(TransactionStatusSubscription {
            snapshot,
            updates: sender.subscribe(),
        })
    }

    /// Publishes only to clients that watch the affected transaction.
    pub(crate) fn publish(&mut self, statuses: impl IntoIterator<Item = TransactionStatus>) {
        for status in statuses {
            if let Some(sender) = self.senders.get(&status.transaction_id.hash()) {
                let _ = sender.send(status);
            }
        }
        self.remove_idle();
    }

    pub(crate) fn watched_transaction_ids(&mut self) -> std::collections::BTreeSet<Hash384> {
        self.remove_idle();
        self.senders.keys().copied().collect()
    }

    fn receiver_count(&self) -> usize {
        self.senders.values().fold(0_usize, |total, sender| {
            total.saturating_add(sender.receiver_count())
        })
    }

    fn remove_idle(&mut self) {
        self.senders
            .retain(|_, sender| sender.receiver_count() != 0);
    }

    #[cfg(test)]
    fn watched_transactions(&self) -> usize {
        self.senders.len()
    }
}

#[cfg(test)]
#[path = "../tests/execution/transaction_status_events.rs"]
mod tests;
