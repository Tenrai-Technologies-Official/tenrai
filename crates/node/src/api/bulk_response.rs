//! Keeps proof responses bounded while a client is reading them, including after signing.
use super::error::Failure;
use axum::{
    body::{Body, Bytes, to_bytes},
    extract::{Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
};
use futures_util::stream;
use std::{io, sync::Arc, time::Duration};
use tenrai_client_api::MAX_SIGNED_RESPONSE_BYTES;
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, watch},
    time::{Instant, sleep_until, timeout_at},
};

const RESPONSE_SLOTS: usize = 8;
const CHUNK_BYTES: usize = 16 * 1024;
const RESPONSE_DEADLINE: Duration = Duration::from_secs(120);
pub(super) const HTTP_WRITE_BUFFER_BYTES: usize = 64 * 1024;

type WorkLease = Arc<OwnedSemaphorePermit>;
tokio::task_local! {
    static ACTIVE_RESPONSE: WorkLease;
}

/// Blocking reads and signature workers retain the same slot even if their caller is cancelled.
pub(super) fn work_lease() -> Option<WorkLease> {
    ACTIVE_RESPONSE.try_with(Arc::clone).ok()
}

#[derive(Clone)]
pub(super) struct Budget {
    slots: Arc<Semaphore>,
    deadline: Duration,
    request_bodies: super::signing::RequestBodyBudget,
}

impl Budget {
    pub(super) fn new(request_bodies: super::signing::RequestBodyBudget) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(RESPONSE_SLOTS)),
            deadline: RESPONSE_DEADLINE,
            request_bodies,
        }
    }
}

fn is_proof_response(path: &str) -> bool {
    path.starts_with("/v1/finality/")
        || path.starts_with("/v1/proofs/")
        || path == "/v1/private/nullifier-updates"
}

/// Installed outside signing and before the router's copy used by WebSocket RPC.
pub(super) async fn bound(State(budget): State<Budget>, request: Request, next: Next) -> Response {
    if !is_proof_response(request.uri().path()) {
        return next.run(request).await;
    }
    // Apply the body cap before taking a proof permit. Reuse the buffer for signing.
    let (parts, body) = match super::signing::collect_request(
        request,
        super::MAX_REQUEST_BYTES,
        &budget.request_bodies,
    )
    .await
    {
        Ok(collected) => collected,
        Err(failure) => return failure.into_response(),
    };
    let request = super::signing::cached_request(parts, body);
    let Ok(permit) = Arc::clone(&budget.slots).try_acquire_owned() else {
        return Failure::busy().into_response();
    };
    let lease = Arc::new(permit);
    let expires = Instant::now() + budget.deadline;
    let deadline = request
        .extensions()
        .get::<ConnectionDeadline>()
        .map(|connection| connection.arm(expires));
    let collected = ACTIVE_RESPONSE.scope(Arc::clone(&lease), async move {
        let response = next.run(request).await;
        let (parts, body) = response.into_parts();
        to_bytes(body, MAX_SIGNED_RESPONSE_BYTES)
            .await
            .map(|body| (parts, body))
    });
    let (parts, bytes) = match timeout_at(expires, collected).await {
        Ok(Ok(response)) => response,
        Ok(Err(_)) => return Failure::internal().into_response(),
        Err(_) => {
            return Failure::unavailable("the proof response did not finish in time")
                .into_response();
        }
    };
    let payload = Payload {
        bytes,
        offset: 0,
        expires,
        failed: false,
        _lease: lease,
        _deadline: deadline,
    };
    let chunks = stream::unfold(payload, |mut payload| async move {
        if payload.failed || payload.offset == payload.bytes.len() {
            return None;
        }
        if Instant::now() >= payload.expires {
            payload.failed = true;
            payload.bytes = Bytes::new();
            return Some((
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "proof response transmission expired",
                )),
                payload,
            ));
        }
        let end = payload
            .offset
            .saturating_add(CHUNK_BYTES)
            .min(payload.bytes.len());
        // A slice would retain the entire large backing allocation after its body is dropped.
        let chunk = Bytes::copy_from_slice(&payload.bytes[payload.offset..end]);
        payload.offset = end;
        Some((Ok(chunk), payload))
    });
    Response::from_parts(parts, Body::from_stream(chunks))
}

struct Payload {
    bytes: Bytes,
    offset: usize,
    expires: Instant,
    failed: bool,
    _lease: WorkLease,
    _deadline: Option<DeadlineLease>,
}

#[derive(Clone)]
pub(super) struct ActiveDeadline {
    identity: Arc<()>,
    expires: Instant,
}

/// One HTTP connection owns the timer; it keeps running when Hyper stops polling a blocked body.
#[derive(Clone)]
pub(super) struct ConnectionDeadline {
    sender: watch::Sender<Option<ActiveDeadline>>,
}

impl ConnectionDeadline {
    pub(super) fn new() -> (Self, watch::Receiver<Option<ActiveDeadline>>) {
        let (sender, receiver) = watch::channel(None);
        (Self { sender }, receiver)
    }

    fn arm(&self, expires: Instant) -> DeadlineLease {
        let identity = Arc::new(());
        self.sender.send_replace(Some(ActiveDeadline {
            identity: Arc::clone(&identity),
            expires,
        }));
        DeadlineLease {
            connection: self.clone(),
            identity,
        }
    }

    pub(super) async fn expired(mut receiver: watch::Receiver<Option<ActiveDeadline>>) {
        loop {
            let active = receiver.borrow_and_update().clone();
            let Some(active) = active else {
                if receiver.changed().await.is_err() {
                    return;
                }
                continue;
            };
            tokio::select! {
                _ = sleep_until(active.expires) => {
                    let current = receiver.borrow().clone();
                    if current.as_ref().is_some_and(|current|
                        Arc::ptr_eq(&current.identity, &active.identity)
                            && current.expires <= Instant::now()) {
                        return;
                    }
                }
                changed = receiver.changed() => {
                    if changed.is_err() { return; }
                }
            }
        }
    }
}

struct DeadlineLease {
    connection: ConnectionDeadline,
    identity: Arc<()>,
}

impl Drop for DeadlineLease {
    fn drop(&mut self) {
        self.connection.sender.send_if_modified(|current| {
            if current
                .as_ref()
                .is_some_and(|active| Arc::ptr_eq(&active.identity, &self.identity))
            {
                *current = None;
                true
            } else {
                false
            }
        });
    }
}

#[cfg(test)]
#[path = "tests/bulk_response.rs"]
mod tests;
