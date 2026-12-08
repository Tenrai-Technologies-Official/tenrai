use super::{error::Failure, socket::failure_frame, state::ApiState};
use std::collections::{BTreeMap, BTreeSet};
use tenrai_client_api::{
    EventResyncReason, MAX_SOCKET_ADDRESSES, MAX_SOCKET_SUBSCRIPTIONS, ServerFrame, SocketEvent,
    SocketNotification, SocketTopic, SubscribeRequest, SubscribeRequestError, Subscribed,
    SubscriptionResync, UnsubscribeRequest, Unsubscribed,
};
use tenrai_primitives::{Address, Hash384, SpendLock};
use tokio::{
    sync::{broadcast::error::RecvError, mpsc, oneshot},
    task::JoinHandle,
};

enum Watch {
    Topic(SocketTopic),
    Addresses {
        texts: BTreeSet<String>,
        locks: Vec<SpendLock>,
    },
    Transaction {
        transaction_id: Hash384,
        start: Option<oneshot::Sender<()>>,
        task: JoinHandle<()>,
    },
}

/// The subscriptions one socket holds; feed topics share a single broadcast receiver.
#[derive(Default)]
pub(crate) struct Subscriptions {
    last_id: u64,
    active: BTreeMap<u64, Watch>,
    watched_addresses: usize,
    feed: Option<std::sync::Arc<super::feed::Feed>>,
}

impl Subscriptions {
    pub(crate) async fn subscribe(
        &mut self,
        state: &ApiState,
        request: SubscribeRequest,
        outbound: &mpsc::Sender<ServerFrame>,
    ) -> ServerFrame {
        if let Err(error) = request.validate() {
            return failure_frame(Some(request.id), Failure::invalid(subscribe_message(error)));
        }
        let subscription = self.last_id.saturating_add(1);
        let watch = match request.topic {
            SocketTopic::Transaction => {
                let Some(transaction_id) = request.transaction_id else {
                    return failure_frame(
                        Some(request.id),
                        Failure::invalid(subscribe_message(SubscribeRequestError::TransactionId)),
                    );
                };
                if let Some(existing) = self.transaction_subscription(transaction_id.hash()) {
                    return subscribed(request.id, existing, request.topic);
                }
                if !self.has_capacity() {
                    return subscription_capacity_failure(request.id);
                }
                match watch_transaction(state, transaction_id.hash(), subscription, outbound).await
                {
                    Ok((start, task)) => Watch::Transaction {
                        transaction_id: transaction_id.hash(),
                        start: Some(start),
                        task,
                    },
                    Err(failure) => return failure_frame(Some(request.id), failure),
                }
            }
            SocketTopic::Addresses => {
                if state.feed.address_index_is_off() {
                    return failure_frame(Some(request.id), state.feed.address_index_missing());
                }
                if state.feed.address_index_height().is_none() {
                    return failure_frame(
                        Some(request.id),
                        Failure::unavailable("address notifications need the address index"),
                    );
                }
                let network = state.feed.address_network();
                let mut texts = BTreeSet::new();
                let mut locks = Vec::new();
                for text in &request.addresses {
                    let Ok(address) = Address::parse_for_network(text, network) else {
                        return failure_frame(
                            Some(request.id),
                            Failure::invalid("an address is not valid on this network"),
                        );
                    };
                    if texts.insert(address.to_text(network)) {
                        locks.push(address.lock());
                    }
                }
                if let Some(existing) = self.address_subscription(&texts) {
                    return subscribed(request.id, existing, request.topic);
                }
                if !self.has_capacity() {
                    return subscription_capacity_failure(request.id);
                }
                if self.watched_addresses.saturating_add(texts.len()) > MAX_SOCKET_ADDRESSES {
                    return failure_frame(
                        Some(request.id),
                        Failure::unavailable("this socket watches the maximum number of addresses"),
                    );
                }
                match state.feed.watch(&locks) {
                    Ok(()) => {}
                    Err(super::feed::WatchError::AtCapacity) => {
                        return failure_frame(
                            Some(request.id),
                            Failure::unavailable("address notifications are at node capacity"),
                        );
                    }
                    Err(super::feed::WatchError::Unavailable) => {
                        return failure_frame(
                            Some(request.id),
                            Failure::unavailable(
                                "address notifications are temporarily unavailable",
                            ),
                        );
                    }
                }
                self.watched_addresses += texts.len();
                self.feed = Some(std::sync::Arc::clone(&state.feed));
                Watch::Addresses { texts, locks }
            }
            SocketTopic::MempoolTransactions => {
                if let Some(existing) = self.topic_subscription(request.topic) {
                    return subscribed(request.id, existing, request.topic);
                }
                if !self.has_capacity() {
                    return subscription_capacity_failure(request.id);
                }
                state.feed.listen_mempool();
                self.feed = Some(std::sync::Arc::clone(&state.feed));
                Watch::Topic(SocketTopic::MempoolTransactions)
            }
            topic => {
                if let Some(existing) = self.topic_subscription(topic) {
                    return subscribed(request.id, existing, request.topic);
                }
                if !self.has_capacity() {
                    return subscription_capacity_failure(request.id);
                }
                Watch::Topic(topic)
            }
        };
        self.last_id = subscription;
        self.active.insert(subscription, watch);
        subscribed(request.id, subscription, request.topic)
    }

    /// Starts a transaction watch after its subscription acknowledgement is sent.
    pub(crate) fn start_after_ack(&mut self, frame: &ServerFrame) {
        let ServerFrame::Subscribed(acknowledgement) = frame else {
            return;
        };
        let Some(Watch::Transaction { start, .. }) =
            self.active.get_mut(&acknowledgement.subscription)
        else {
            return;
        };
        if let Some(start) = start.take() {
            let _ = start.send(());
        }
    }

    pub(crate) fn unsubscribe(&mut self, request: UnsubscribeRequest) -> ServerFrame {
        let Some(watch) = self.active.remove(&request.subscription) else {
            return failure_frame(
                Some(request.id),
                Failure::not_found("the subscription does not exist"),
            );
        };
        self.release(watch);
        ServerFrame::Unsubscribed(Unsubscribed {
            id: request.id,
            subscription: request.subscription,
        })
    }

    pub(crate) fn notifications(&self, event: &SocketEvent) -> Vec<ServerFrame> {
        self.active
            .iter()
            .filter(|(_, watch)| matches(watch, event))
            .map(|(subscription, _)| notification(*subscription, event.clone()))
            .collect()
    }

    pub(crate) fn resync_all(&self) -> Vec<ServerFrame> {
        self.active
            .iter()
            .filter(|(_, watch)| !matches!(watch, Watch::Transaction { .. }))
            .map(|(subscription, _)| {
                ServerFrame::ResyncRequired(SubscriptionResync {
                    subscription: *subscription,
                    reason: EventResyncReason::StreamLagged,
                })
            })
            .collect()
    }

    pub(crate) fn close(&mut self) {
        let active = std::mem::take(&mut self.active);
        for watch in active.into_values() {
            self.release(watch);
        }
    }

    fn release(&mut self, watch: Watch) {
        match watch {
            Watch::Transaction { task, .. } => task.abort(),
            Watch::Addresses { texts, locks } => {
                self.watched_addresses = self.watched_addresses.saturating_sub(texts.len());
                if let Some(feed) = &self.feed {
                    feed.unwatch(&locks);
                }
            }
            Watch::Topic(SocketTopic::MempoolTransactions) => {
                if let Some(feed) = &self.feed {
                    feed.stop_listening_mempool();
                }
            }
            Watch::Topic(_) => {}
        }
    }

    fn has_capacity(&self) -> bool {
        self.active.len() < MAX_SOCKET_SUBSCRIPTIONS
    }

    fn topic_subscription(&self, topic: SocketTopic) -> Option<u64> {
        self.active.iter().find_map(|(subscription, watch)| {
            matches!(watch, Watch::Topic(current) if *current == topic).then_some(*subscription)
        })
    }

    /// A watch that ended after a final status or a resync delivers nothing more, so it is not shared.
    fn transaction_subscription(&self, transaction_id: Hash384) -> Option<u64> {
        self.active.iter().find_map(|(subscription, watch)| {
            matches!(watch, Watch::Transaction { transaction_id: current, task, .. } if *current == transaction_id && !task.is_finished())
                .then_some(*subscription)
        })
    }

    fn address_subscription(&self, texts: &BTreeSet<String>) -> Option<u64> {
        self.active.iter().find_map(|(subscription, watch)| {
            matches!(watch, Watch::Addresses { texts: current, .. } if current == texts)
                .then_some(*subscription)
        })
    }
}

fn matches(watch: &Watch, event: &SocketEvent) -> bool {
    match (watch, event) {
        (Watch::Topic(SocketTopic::Cuts), SocketEvent::CutFinalized(_))
        | (Watch::Topic(SocketTopic::Blocks), SocketEvent::BlockAccepted(_))
        | (Watch::Topic(SocketTopic::Mempool), SocketEvent::Mempool(_))
        | (Watch::Topic(SocketTopic::Rates), SocketEvent::Rates(_))
        | (Watch::Topic(SocketTopic::Sync), SocketEvent::Sync(_)) => true,
        (Watch::Addresses { texts, .. }, SocketEvent::AddressChanged(change)) => {
            texts.contains(&change.address)
        }
        (Watch::Addresses { texts, .. }, SocketEvent::MempoolTxSeen(seen)) => {
            texts.contains(&seen.address)
        }
        (Watch::Addresses { texts, .. }, SocketEvent::MempoolTxRemoved(removed)) => {
            texts.contains(&removed.address)
        }
        (
            Watch::Topic(SocketTopic::MempoolTransactions),
            SocketEvent::MempoolTransaction(_) | SocketEvent::MempoolTransactionRemoved(_),
        ) => true,
        _ => false,
    }
}

fn notification(subscription: u64, event: SocketEvent) -> ServerFrame {
    ServerFrame::Notification(SocketNotification {
        subscription,
        event,
    })
}

fn subscribed(id: u64, subscription: u64, topic: SocketTopic) -> ServerFrame {
    ServerFrame::Subscribed(Subscribed {
        id,
        subscription,
        topic,
    })
}

fn subscription_capacity_failure(id: u64) -> ServerFrame {
    failure_frame(
        Some(id),
        Failure::unavailable("this socket holds the maximum number of subscriptions"),
    )
}

fn resync(subscription: u64, reason: EventResyncReason) -> ServerFrame {
    ServerFrame::ResyncRequired(SubscriptionResync {
        subscription,
        reason,
    })
}

const fn subscribe_message(error: SubscribeRequestError) -> &'static str {
    match error {
        SubscribeRequestError::TransactionId => {
            "the transaction topic needs exactly one transaction_id"
        }
        SubscribeRequestError::Addresses => "the addresses topic needs 1 to 64 addresses",
        SubscribeRequestError::UnexpectedParameters => "this topic takes no parameters",
    }
}

async fn watch_transaction(
    state: &ApiState,
    transaction_id: Hash384,
    subscription: u64,
    outbound: &mpsc::Sender<ServerFrame>,
) -> Result<(oneshot::Sender<()>, JoinHandle<()>), Failure> {
    let watch = state.subscribe_transaction_status(transaction_id).await?;
    let outbound = outbound.clone();
    let (start, started) = oneshot::channel();
    let task = tokio::spawn(async move {
        if started.await.is_err() {
            return;
        }
        let settled = watch.snapshot.is_terminal();
        let first = notification(subscription, SocketEvent::TransactionStatus(watch.snapshot));
        if outbound.send(first).await.is_err() {
            return;
        }
        if settled {
            return;
        }
        let mut updates = watch.updates;
        loop {
            let frame = match updates.recv().await {
                Ok(status) => {
                    let settled = status.is_terminal();
                    let frame = notification(subscription, SocketEvent::TransactionStatus(status));
                    if outbound.send(frame).await.is_err() {
                        return;
                    }
                    if settled {
                        return;
                    }
                    continue;
                }
                Err(RecvError::Lagged(_)) => resync(subscription, EventResyncReason::StreamLagged),
                Err(RecvError::Closed) => resync(subscription, EventResyncReason::StreamRestarted),
            };
            let _ = outbound.send(frame).await;
            return;
        }
    });
    Ok((start, task))
}

#[cfg(test)]
#[path = "tests/socket_topics.rs"]
mod tests;
