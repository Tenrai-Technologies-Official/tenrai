use super::request_limit::{ClientKey, client_key};
use axum::{Router, extract::ConnectInfo};
use hyper::{Request, body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{
    collections::BTreeMap,
    net::IpAddr,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};
use tokio::net::TcpListener;
use tower::Service;

const ACCEPT_RETRY: Duration = Duration::from_millis(50);

/// Open API connections, in total and per address; a connection over either cap is closed at once.
pub(super) struct Connections {
    held: Mutex<Held>,
    total: usize,
    per_ip: usize,
}

#[derive(Default)]
struct Held {
    total: usize,
    per_ip: BTreeMap<ClientKey, usize>,
}

pub(super) struct ConnectionSlot {
    connections: Arc<Connections>,
    key: ClientKey,
}

impl Connections {
    pub(super) fn new(total: usize, per_ip: usize) -> Arc<Self> {
        Arc::new(Self {
            held: Mutex::default(),
            total,
            per_ip,
        })
    }

    pub(super) fn admit(self: &Arc<Self>, address: IpAddr) -> Option<ConnectionSlot> {
        let key = client_key(address);
        let mut held = self.locked();
        let mine = held.per_ip.get(&key).copied().unwrap_or(0);
        if held.total >= self.total || mine >= self.per_ip {
            return None;
        }
        held.total += 1;
        held.per_ip.insert(key, mine + 1);
        Some(ConnectionSlot {
            connections: Arc::clone(self),
            key,
        })
    }

    fn locked(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        let mut held = self.connections.locked();
        held.total = held.total.saturating_sub(1);
        if let Some(mine) = held.per_ip.get_mut(&self.key) {
            *mine = mine.saturating_sub(1);
            if *mine == 0 {
                held.per_ip.remove(&self.key);
            }
        }
    }
}

/// HTTP/1.1 with upgrades, as axum serves it, plus the connection caps and a deadline for every request head.
pub(super) async fn serve(
    listener: TcpListener,
    app: Router,
    connections: Arc<Connections>,
    header_timeout: Duration,
) -> std::io::Result<()> {
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(header_timeout)
        .max_buf_size(super::bulk_response::HTTP_WRITE_BUFFER_BYTES);
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                tracing::warn!(%error, "accepting an API connection failed");
                tokio::time::sleep(ACCEPT_RETRY).await;
                continue;
            }
        };
        let Some(slot) = connections.admit(peer.ip()) else {
            tracing::debug!(peer = %peer.ip(), "API connection refused by the connection cap");
            continue;
        };
        let _ = stream.set_nodelay(true);
        let app = app.clone();
        let builder = builder.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let (deadlines, expired) = super::bulk_response::ConnectionDeadline::new();
            let service = service_fn(move |mut request: Request<Incoming>| {
                request.extensions_mut().insert(deadlines.clone());
                request.extensions_mut().insert(ConnectInfo(peer));
                let mut app = app.clone();
                async move { app.call(request).await }
            });
            let connection = builder
                .serve_connection(TokioIo::new(stream), service)
                .with_upgrades();
            tokio::select! {
                result = connection => {
                    if let Err(error) = result {
                        tracing::trace!(%error, "API connection ended");
                    }
                }
                _ = super::bulk_response::ConnectionDeadline::expired(expired) => {
                    tracing::debug!(%peer, "API proof response exceeded its transmission deadline");
                }
            }
        });
    }
}

#[cfg(test)]
#[path = "tests/listener.rs"]
mod tests;
