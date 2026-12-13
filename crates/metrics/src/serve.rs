use crate::CONTENT_TYPE;
use axum::{
    Router,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto::Builder,
    service::TowerToHyperService,
};
use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    sync::{Notify, Semaphore},
};
use tower::ServiceBuilder;
use tower_http::timeout::TimeoutLayer;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const RENDERS_AT_ONCE: usize = 2;
const MAX_CONNECTIONS: usize = 64;
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Serves only GET /metrics. The blocking pool runs at most two renders at a time.
/// Additional scrapes receive 503 without queueing.
pub async fn serve<F>(bind: SocketAddr, render: F) -> io::Result<SocketAddr>
where
    F: Fn() -> String + Send + Sync + 'static,
{
    let render = Arc::new(render);
    let renders = Arc::new(Semaphore::new(RENDERS_AT_ONCE));
    let app = Router::new()
        .route(
            "/metrics",
            get(move || scrape(Arc::clone(&render), Arc::clone(&renders))),
        )
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            REQUEST_TIMEOUT,
        ));
    let listener = TcpListener::bind(bind).await?;
    let address = listener.local_addr()?;
    if !address.ip().is_loopback() {
        tracing::warn!("metrics on {address} can be read by anyone who reaches that address");
    }
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    tokio::spawn(async move {
        let mut listener = listener;
        loop {
            let (stream, _) = axum::serve::Listener::accept(&mut listener).await;
            admit(stream, &app, &slots);
        }
    });
    Ok(address)
}

// Take the slot before spawning so a full listener never queues connection tasks.
fn admit<S>(stream: S, app: &Router, slots: &Arc<Semaphore>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Ok(slot) = slots.clone().try_acquire_owned() else {
        return;
    };
    let app = app.clone();
    tokio::spawn(async move {
        let _slot = slot;
        let activity = Arc::new(Notify::new());
        let started = activity.clone();
        let service = ServiceBuilder::new()
            .map_request(move |request| {
                started.notify_one();
                request
            })
            .service(app);
        let mut builder = Builder::new(TokioExecutor::new());
        builder
            .http1()
            .timer(TokioTimer::new())
            .header_read_timeout(REQUEST_TIMEOUT);
        let connection =
            builder.serve_connection(TokioIo::new(stream), TowerToHyperService::new(service));
        tokio::pin!(connection);
        loop {
            tokio::select! {
                result = &mut connection => {
                    if let Err(error) = result {
                        tracing::trace!(%error, "metrics connection ended");
                    }
                    break;
                }
                _ = activity.notified() => {}
                _ = tokio::time::sleep(IDLE_TIMEOUT) => break,
            }
        }
    });
}

async fn scrape<F>(render: Arc<F>, renders: Arc<Semaphore>) -> Response
where
    F: Fn() -> String + Send + Sync + 'static,
{
    let Ok(permit) = renders.try_acquire_owned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let rendered = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        render()
    })
    .await;
    match rendered {
        Ok(text) => (
            [
                (header::CONTENT_TYPE, CONTENT_TYPE),
                (header::CACHE_CONTROL, "no-store"),
            ],
            text,
        )
            .into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    #[tokio::test(start_paused = true)]
    async fn an_incomplete_request_releases_its_slot_at_the_header_deadline() {
        let slots = Arc::new(Semaphore::new(1));
        let (mut client, server) = duplex(1024);
        client
            .write_all(b"GET /metrics HTTP/1.1\r\n")
            .await
            .unwrap();
        admit(server, &Router::new(), &slots);
        tokio::task::yield_now().await;
        assert_eq!(slots.available_permits(), 0);
        tokio::time::advance(REQUEST_TIMEOUT + Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(slots.available_permits(), 1);
    }

    #[tokio::test]
    async fn render_capacity_is_separate_from_connection_capacity() {
        let renders = Arc::new(Semaphore::new(RENDERS_AT_ONCE));
        let held = renders.try_acquire_many(RENDERS_AT_ONCE as u32).unwrap();
        let reply = scrape(Arc::new(|| panic!("no free renderer")), renders.clone()).await;
        assert_eq!(reply.status(), StatusCode::SERVICE_UNAVAILABLE);
        drop(held);
        let reply = scrape(Arc::new(|| "up 1\n".to_owned()), renders.clone()).await;
        assert_eq!(reply.status(), StatusCode::OK);
        assert_eq!(renders.available_permits(), RENDERS_AT_ONCE);
    }

    #[tokio::test(start_paused = true)]
    async fn capacity_returns_after_disconnect_and_idle_timeout() {
        let slots = Arc::new(Semaphore::new(1));
        let app = Router::new().route("/metrics", get(|| async { "up" }));
        let (client, server) = duplex(1024);
        admit(server, &app, &slots);
        assert_eq!(slots.available_permits(), 0);
        let (mut busy, server) = duplex(1024);
        admit(server, &app, &slots);
        assert_eq!(busy.read(&mut [0]).await.unwrap(), 0);
        drop(client);
        tokio::task::yield_now().await;
        assert_eq!(slots.available_permits(), 1);

        let (mut idle, server) = duplex(1024);
        admit(server, &app, &slots);
        tokio::task::yield_now().await;
        tokio::time::advance(IDLE_TIMEOUT + Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(slots.available_permits(), 1);
        assert_eq!(idle.read(&mut [0]).await.unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn active_scrapes_can_reuse_a_connection_past_the_idle_period() {
        let slots = Arc::new(Semaphore::new(1));
        let app = Router::new().route("/metrics", get(|| async { "up" }));
        let (mut client, server) = duplex(4096);
        admit(server, &app, &slots);
        for _ in 0..8 {
            client
                .write_all(b"GET /metrics HTTP/1.1\r\nHost: test\r\n\r\n")
                .await
                .unwrap();
            let mut response = Vec::new();
            while !response.ends_with(b"\r\n\r\nup") {
                response.push(client.read_u8().await.unwrap());
                assert!(response.len() < 4096);
            }
            assert!(response.starts_with(b"HTTP/1.1 200"));
            tokio::time::advance(Duration::from_secs(5)).await;
        }
        assert_eq!(slots.available_permits(), 0);
    }
}
