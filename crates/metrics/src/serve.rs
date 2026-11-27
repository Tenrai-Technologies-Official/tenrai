use crate::CONTENT_TYPE;
use axum::{
    Router,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::Semaphore};
use tower_http::timeout::TimeoutLayer;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const RENDERS_AT_ONCE: usize = 2;

/// Serves `render` at `GET /metrics` and nothing else. Rendering runs on the blocking pool, at
/// most two at a time; further scrapes are answered 503 instead of queueing.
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
    tokio::spawn(async move {
        if let Err(error) = axum::serve(listener, app).await {
            tracing::warn!("the metrics server stopped: {error}");
        }
    });
    Ok(address)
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
