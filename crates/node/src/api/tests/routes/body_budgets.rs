use super::*;
use axum::{body::Bytes, response::Response};
use std::{
    convert::Infallible,
    sync::atomic::{AtomicUsize, Ordering},
    task::Poll,
    time::Duration,
};
use tokio::{sync::Notify, task::JoinHandle, time::timeout};

fn stalled_upload(
    peer: SocketAddr,
    held: &Arc<AtomicUsize>,
    ready: &Arc<Notify>,
    expected: usize,
) -> Request<Body> {
    let (held, ready) = (Arc::clone(held), Arc::clone(ready));
    let mut polls = 0_u8;
    let body = Body::from_stream(futures_util::stream::poll_fn(move |_| {
        polls = polls.saturating_add(1);
        if polls == 1 {
            return Poll::Ready(Some(Ok::<_, std::io::Error>(Bytes::from_static(
                b"{\"transaction\":",
            ))));
        }
        if polls == 2 && held.fetch_add(1, Ordering::SeqCst) + 1 == expected {
            ready.notify_one();
        }
        Poll::Pending
    }));
    let mut request = Request::post("/v1/transactions")
        .header("content-type", "application/json")
        .body(body)
        .unwrap();
    request.extensions_mut().insert(ConnectInfo(peer));
    request
}

fn uploads(
    router: &Router,
    peers: impl IntoIterator<Item = SocketAddr>,
    held: &Arc<AtomicUsize>,
    ready: &Arc<Notify>,
    expected: usize,
) -> Vec<JoinHandle<Result<Response, Infallible>>> {
    peers
        .into_iter()
        .map(|peer| {
            tokio::spawn(
                router
                    .clone()
                    .oneshot(stalled_upload(peer, held, ready, expected)),
            )
        })
        .collect()
}

async fn end(pending: Vec<JoinHandle<Result<Response, Infallible>>>) {
    for task in pending {
        task.abort();
        let _ = task.await;
    }
}

#[tokio::test]
async fn loopback_uploads_count_only_toward_the_global_body_bound() {
    let (public, _, _, path) = api_routers_with_cuts("api-loopback-bodies", 1);
    let (held, ready) = (Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()));
    let loopback = (0..8).map(|port| SocketAddr::from(([127, 0, 0, 1], 41_000 + port)));
    let mut pending = uploads(&public, loopback, &held, &ready, 8);
    timeout(Duration::from_secs(5), ready.notified())
        .await
        .expect("eight loopback uploads hold their bodies at once");
    assert_eq!(held.load(Ordering::SeqCst), 8);

    let (held, ready) = (Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()));
    let remote = |port| SocketAddr::from(([198, 51, 100, 7], port));
    pending.extend(uploads(
        &public,
        (0..4).map(|port| remote(42_000 + port)),
        &held,
        &ready,
        4,
    ));
    timeout(Duration::from_secs(5), ready.notified())
        .await
        .unwrap();
    let fifth = public
        .clone()
        .oneshot(stalled_upload(remote(42_004), &held, &ready, 5))
        .await
        .unwrap();
    assert_eq!(
        fifth.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "another address keeps its four bodies"
    );

    end(pending).await;
    drop(public);
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn public_uploads_cannot_take_the_mining_listeners_bodies() {
    let (public, mining, _, path) = api_routers_with_cuts("api-mining-bodies", 1);
    let (held, ready) = (Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()));
    // The whole global bound: four uploads from each of eight addresses.
    let peers = (0..32_u8)
        .map(|index| SocketAddr::from(([192, 0, 2, 1 + index / 4], 43_000 + u16::from(index))));
    let pending = uploads(&public, peers, &held, &ready, 32);
    timeout(Duration::from_secs(5), ready.notified())
        .await
        .unwrap();

    let (status, _) = post(&public, "/v1/transactions", serde_json::json!({})).await;
    assert_eq!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "the public bodies are taken"
    );
    let (status, _) = post(&mining, "/v1/mining/templates", serde_json::json!({})).await;
    assert_ne!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "the mining listener has bodies of its own"
    );

    end(pending).await;
    drop((public, mining));
    let _ = std::fs::remove_dir_all(path);
}
