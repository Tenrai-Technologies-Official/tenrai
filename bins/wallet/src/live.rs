use crate::{
    details::Details,
    follow::status_doc,
    output::{self, Doc, Format, trai},
    session::{Session, Settled, now_millis, settlement_name},
    socket::Feed,
};
use anyhow::Result;
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    sync::Arc,
    time::{Duration, Instant},
};
use tenrai_client_api::{MempoolRemovalReason, ServerFrame, SocketEvent, TransactionLifecycle};
use tenrai_primitives::Hash384;
use tenrai_wallet::{AccountError, ServiceError};
use tokio::sync::{Mutex, mpsc};

mod payments;
mod refresh;

const RETRY_MILLIS: [u64; 6] = [500, 1_000, 2_000, 5_000, 10_000, 30_000];
const KEEPALIVE: Duration = Duration::from_secs(25);
const STATUS_EVERY: Duration = Duration::from_secs(3);
const HTTP_REFRESH_EVERY: Duration = Duration::from_secs(3);

pub(crate) type Sink = Arc<dyn Fn(&'static str, Doc) + Send + Sync>;

enum Exit {
    Stop,
    Closed,
    /// The node refused a subscription, so some addresses had no notifications.
    Refused,
}

/// Failed attempts that count for the next delay. A refusal comes again from a node that asked
/// too soon, so it keeps backing off.
fn attempts_after(exit: &Exit, attempt: usize) -> usize {
    match exit {
        Exit::Refused => attempt,
        Exit::Stop | Exit::Closed => 0,
    }
}

struct Live {
    sink: Sink,
    announced: BTreeSet<(Hash384, String)>,
    heights: BTreeMap<String, u64>,
    baseline: u64,
    synced: u64,
    stale: bool,
    shown: Option<(u128, u128, u128)>,
    statuses: BTreeMap<Hash384, TransactionLifecycle>,
    checked: Option<Instant>,
    details: BTreeMap<Hash384, Details>,
    added: Vec<String>,
    confirmations: Option<u64>,
    maturing: Vec<(u64, Doc)>,
    refused: bool,
}

pub(crate) async fn watch(session: Session, format: Format) -> (Session, Result<()>) {
    let shared = Arc::new(Mutex::new(session));
    let sink: Sink = Arc::new(move |kind, document| {
        output::event(format, &Doc::new().put("event", kind).merge(document));
    });
    let (_, extra) = mpsc::unbounded_channel();
    let stop = async {
        let _ = tenrai_platform::stop_requested().await;
    };
    let result = follow(Arc::clone(&shared), sink, extra, None, stop).await;
    let session = match Arc::try_unwrap(shared) {
        Ok(session) => session.into_inner(),
        Err(_) => unreachable!("the live view returned while still holding the wallet"),
    };
    (session, result)
}

/// Runs until `stop`; only a broken service signature ends it early.
pub(crate) async fn follow(
    shared: Arc<Mutex<Session>>,
    sink: Sink,
    extra: mpsc::UnboundedReceiver<Vec<String>>,
    confirmations: Option<u64>,
    stop: impl Future<Output = ()>,
) -> Result<()> {
    follow_with_refresh(shared, sink, extra, confirmations, stop, HTTP_REFRESH_EVERY).await
}

async fn follow_with_refresh(
    shared: Arc<Mutex<Session>>,
    sink: Sink,
    mut extra: mpsc::UnboundedReceiver<Vec<String>>,
    confirmations: Option<u64>,
    stop: impl Future<Output = ()>,
    refresh_every: Duration,
) -> Result<()> {
    tokio::pin!(stop);
    let mut refresh =
        tokio::time::interval_at(tokio::time::Instant::now() + refresh_every, refresh_every);
    refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut live = Live::new(&*shared.lock().await, sink, confirmations);
    {
        let mut session = shared.lock().await;
        let started = live.reconcile(&mut session).await;
        live.tolerate(started)?;
        live.balance(&session);
    }
    let mut attempt = 0_usize;
    loop {
        let (url, addresses, key) = {
            let session = shared.lock().await;
            (
                session.service.socket_url(),
                session.account.addresses(),
                session.service.key(),
            )
        };
        let Some(opened) = live
            .wait_with_refresh(
                &shared,
                &mut refresh,
                Feed::open(&url, &addresses),
                &mut stop,
            )
            .await?
        else {
            return Ok(());
        };
        match opened {
            Ok(mut feed) => {
                live.emit(
                    "live",
                    Doc::new()
                        .put("service", key)
                        .put("addresses", addresses.len())
                        .put("sockets", feed.sockets())
                        .put("finalized_height", live.synced),
                );
                if attempt > 0 {
                    let mut session = shared.lock().await;
                    let resynced = live.resync(&mut session, "reconnected").await;
                    live.tolerate(resynced)?;
                }
                let exit = live.run(&shared, &mut feed, &mut extra, &mut stop).await?;
                feed.close().await;
                if matches!(exit, Exit::Stop) {
                    return Ok(());
                }
                attempt = attempts_after(&exit, attempt);
            }
            Err(error) => output::note(&format!(
                "NOTE: the live socket is unavailable: {}",
                output::error_text(&error)
            )),
        }
        let delay = Duration::from_millis(RETRY_MILLIS[attempt.min(RETRY_MILLIS.len() - 1)]);
        attempt = attempt.saturating_add(1);
        live.emit(
            "reconnecting",
            Doc::new().put(
                "in_millis",
                u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
            ),
        );
        if live
            .wait_with_refresh(&shared, &mut refresh, tokio::time::sleep(delay), &mut stop)
            .await?
            .is_none()
        {
            return Ok(());
        }
    }
}

impl Live {
    fn new(session: &Session, sink: Sink, confirmations: Option<u64>) -> Self {
        Self {
            sink,
            announced: BTreeSet::new(),
            heights: BTreeMap::new(),
            baseline: session.account.indexed_height(),
            synced: session.account.indexed_height(),
            stale: false,
            shown: None,
            statuses: BTreeMap::new(),
            checked: None,
            details: BTreeMap::new(),
            added: Vec::new(),
            confirmations,
            maturing: Vec::new(),
            refused: false,
        }
    }

    fn emit(&self, kind: &'static str, document: Doc) {
        (self.sink)(kind, document);
    }

    // Keep HTTP refreshes running during socket reconnect and backoff.
    // Await each refresh before the next tick to avoid a backlog.
    async fn wait_with_refresh<T>(
        &mut self,
        shared: &Mutex<Session>,
        refresh: &mut tokio::time::Interval,
        waiting: impl Future<Output = T>,
        stop: &mut (impl Future<Output = ()> + Unpin),
    ) -> Result<Option<T>> {
        tokio::pin!(waiting);
        loop {
            tokio::select! {
                () = &mut *stop => return Ok(None),
                result = &mut waiting => return Ok(Some(result)),
                _ = refresh.tick() => {
                    let mut session = shared.lock().await;
                    let refreshed = self.refresh_without_socket(&mut session).await;
                    self.tolerate(refreshed)?;
                    self.balance(&session);
                }
            }
        }
    }

    async fn refresh_without_socket(&mut self, session: &mut Session) -> Result<()> {
        if session.account.waiting_for_room() {
            return Ok(());
        }
        // Advance the index and settle outgoing holds even on an empty response.
        // Resync refreshes only the affected addresses.
        let settled = session.refresh().await?;
        self.report(settled);
        self.synced = self.synced.max(session.account.indexed_height());
        self.matured(session.account.indexed_height());
        self.resync(session, "socket unavailable").await?;
        self.stale = false;
        Ok(())
    }

    async fn run(
        &mut self,
        shared: &Mutex<Session>,
        feed: &mut Feed,
        extra: &mut mpsc::UnboundedReceiver<Vec<String>>,
        stop: &mut (impl Future<Output = ()> + Unpin),
    ) -> Result<Exit> {
        let mut keepalive = tokio::time::interval(KEEPALIVE);
        keepalive.tick().await;
        loop {
            let first = tokio::select! {
                () = &mut *stop => return Ok(Exit::Stop),
                _ = keepalive.tick() => {
                    if feed.ping().await.is_err() {
                        return Ok(Exit::Closed);
                    }
                    continue;
                }
                Some(addresses) = extra.recv() => {
                    self.added.extend(addresses);
                    None
                }
                frame = feed.next() => match frame {
                    Ok(Some(frame)) => Some(frame),
                    Ok(None) | Err(_) => return Ok(Exit::Closed),
                },
            };
            let (mut frames, closed) = feed.ready();
            if let Some(first) = first {
                frames.insert(0, first);
            }
            if !frames.is_empty() {
                let mut session = shared.lock().await;
                let handled = self.handle(&mut session, frames).await;
                self.tolerate(handled)?;
                if std::mem::take(&mut self.refused) {
                    return Ok(Exit::Refused);
                }
                if self.stale && !session.account.waiting_for_room() {
                    self.stale = false;
                    let resynced = self.resync(&mut session, "recovered").await;
                    self.tolerate(resynced)?;
                }
                self.balance(&session);
            }
            let added = std::mem::take(&mut self.added);
            if !added.is_empty() {
                if feed.watch(&added).await.is_err() {
                    return Ok(Exit::Closed);
                }
                self.emit("watching", Doc::new().put("added_addresses", added.len()));
            }
            if closed {
                return Ok(Exit::Closed);
            }
        }
    }

    fn tolerate(&mut self, result: Result<()>) -> Result<()> {
        match result {
            Ok(()) => Ok(()),
            Err(error) if breaks_trust(&error) => Err(error),
            Err(error) => {
                output::note(&format!(
                    "NOTE: {}; catching up with the next event",
                    output::error_text(&error)
                ));
                self.stale = true;
                Ok(())
            }
        }
    }

    async fn handle(&mut self, session: &mut Session, frames: Vec<ServerFrame>) -> Result<()> {
        let mut dirty = BTreeSet::new();
        let mut cut = None;
        let mut lagged = false;
        for frame in frames {
            match frame {
                ServerFrame::Notification(notice) => match notice.event {
                    SocketEvent::AddressChanged(change) => {
                        if session.account.owned(&change.address).is_some() {
                            dirty.insert(change.address);
                        }
                    }
                    SocketEvent::MempoolTxSeen(seen) => self.pending_seen(session, &seen).await?,
                    SocketEvent::MempoolTxRemoved(removed) => {
                        self.pending_removed(session, &removed)
                    }
                    SocketEvent::CutFinalized(summary) => cut = cut.max(Some(summary.cut.height)),
                    _ => {}
                },
                ServerFrame::ResyncRequired(_) => lagged = true,
                ServerFrame::Error(failure) => {
                    output::note(&format!(
                        "NOTE: the service refused a subscription: {}; connecting again",
                        failure.error.message.as_str()
                    ));
                    self.refused = true;
                }
                _ => {}
            }
        }
        if let Some(height) = cut {
            session.observe(height);
        }
        // A cache out of room catches up in one resync after its wait.
        if session.account.waiting_for_room() {
            self.stale |= lagged || !dirty.is_empty();
        } else if lagged {
            return self.resync(session, "lagged").await;
        } else if !dirty.is_empty() {
            let dirty = dirty.into_iter().collect::<Vec<_>>();
            self.catch_up(session, &dirty).await?;
        }
        if let Some(height) = cut {
            self.cut(session, height).await?;
        }
        Ok(())
    }

    async fn cut(&mut self, session: &mut Session, height: u64) -> Result<()> {
        self.matured(height);
        session.incoming.settle(|_, _| false, now_millis());
        let waiting = session.waiting().count();
        let expired = session.waiting().any(|sent| sent.valid_until < height);
        let due = self
            .checked
            .is_none_or(|checked| checked.elapsed() >= STATUS_EVERY);
        if waiting == 0 || !(expired || due) {
            return Ok(());
        }
        self.checked = Some(Instant::now());
        let settled = session.settle().await?;
        self.report(settled);
        Ok(())
    }

    fn report(&mut self, settled: Settled) {
        for status in &settled.statuses {
            let id = status.transaction_id.hash();
            if self.statuses.insert(id, status.lifecycle) != Some(status.lifecycle) {
                self.emit("status", status_doc(status));
            }
        }
        for (sent, outcome) in &settled.done {
            self.statuses.remove(&sent.transaction_id);
            self.emit(
                "settled",
                Doc::new()
                    .put("transaction", sent.transaction_id.to_hex())
                    .put("kind", sent.kind.clone())
                    .put("outcome", settlement_name(*outcome))
                    .put("amount", trai(sent.sent))
                    .put("fee", trai(sent.fee)),
            );
        }
    }

    fn balance(&mut self, session: &Session) {
        let (Ok(total), Ok(available), Ok(outputs)) = (
            session.account.total(),
            session.available(),
            session.account.outputs(),
        ) else {
            self.emit(
                "inventory_incomplete",
                Doc::new().put(
                    "reason",
                    "refresh the complete account inventory before spending",
                ),
            );
            return;
        };
        let current = (total, available, session.incoming.total());
        if self.shown == Some(current) {
            return;
        }
        self.shown = Some(current);
        self.emit(
            "balance",
            Doc::new()
                .put("balance", trai(current.0))
                .put("available", trai(current.1))
                .put("unconfirmed_incoming", trai(current.2))
                .put("outputs", outputs)
                .put("pending_sends", session.waiting().count())
                .put("finalized_height", session.account.indexed_height()),
        );
    }
}

fn breaks_trust(error: &anyhow::Error) -> bool {
    let trust = |service: &ServiceError| {
        matches!(
            service,
            ServiceError::Signature
                | ServiceError::Stranger
                | ServiceError::Unsigned(_)
                | ServiceError::Identity
        )
    };
    error.chain().any(|cause| {
        cause.downcast_ref::<ServiceError>().is_some_and(trust)
            || matches!(cause.downcast_ref::<AccountError>(), Some(AccountError::Service(service)) if trust(service))
    })
}

pub(crate) const fn reason_name(reason: MempoolRemovalReason) -> &'static str {
    match reason {
        MempoolRemovalReason::Finalized => "finalized",
        MempoolRemovalReason::Expired => "expired",
        MempoolRemovalReason::Evicted => "evicted",
        MempoolRemovalReason::Conflict => "conflict",
        MempoolRemovalReason::Rejected => "rejected",
        MempoolRemovalReason::Unknown => "unknown",
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) async fn follow_with_refresh_for_test(
    shared: Arc<Mutex<Session>>,
    sink: Sink,
    extra: mpsc::UnboundedReceiver<Vec<String>>,
    stop: impl Future<Output = ()>,
) -> Result<()> {
    follow_with_refresh(shared, sink, extra, None, stop, Duration::from_millis(10)).await
}

/// Applies signed address changes as a socket event would, on the session's own follower.
#[cfg(test)]
pub(crate) async fn apply_for_test(
    session: &mut Session,
    sink: Sink,
    changes: &[tenrai_client_api::AddressChange],
) -> Result<()> {
    let mut live = Live::new(session, sink, None);
    live.apply(session, changes, false).await
}
