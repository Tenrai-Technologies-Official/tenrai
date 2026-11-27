use super::*;
use axum::{Router, body::Bytes, http::Request, routing::any};
use futures_util::stream;
use std::{
    io,
    sync::atomic::{AtomicUsize, Ordering},
    task::Poll,
};
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_primitives::AddressNetwork;
use tokio::sync::Notify;
use tower::ServiceExt;

fn fixture() -> (Router, Signing, Arc<AtomicUsize>) {
    let signing = Signing::new(
        Arc::new(ResponseSigner::new(MlDsa65KeygenSeed::from_bytes(
            [0x91; 32],
        ))),
        Hash384([0x33; 48]),
        Feed::new(AddressNetwork::Development),
    );
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&calls);
    let router = Router::new()
        .route(
            "/probe",
            any(move || {
                let observed = Arc::clone(&observed);
                async move {
                    observed.fetch_add(1, Ordering::SeqCst);
                    "ok"
                }
            }),
        )
        .layer(axum::middleware::from_fn_with_state(
            signing.clone(),
            sign_responses,
        ));
    (router, signing, calls)
}

fn signed_request(body: Body) -> Request<Body> {
    Request::post("/probe")
        .header(HEADER_NONCE, hex::encode([1; REQUEST_NONCE_BYTES]))
        .body(body)
        .unwrap()
}

fn pending_body(polled: Arc<AtomicUsize>, ready: Arc<Notify>, expected: usize) -> Body {
    let mut first = true;
    Body::from_stream(stream::poll_fn(move |_| {
        if first {
            first = false;
            if polled.fetch_add(1, Ordering::SeqCst) + 1 == expected {
                ready.notify_one();
            }
        }
        Poll::<Option<Result<Bytes, io::Error>>>::Pending
    }))
}

#[tokio::test]
async fn incomplete_bodies_do_not_take_signing_slots_from_an_honest_request() {
    let (router, signing, calls) = fixture();
    let polled = Arc::new(AtomicUsize::new(0));
    let ready = Arc::new(Notify::new());
    let mut stalled = Vec::new();
    for _ in 0..SIGNING_SLOTS {
        stalled.push(tokio::spawn(router.clone().oneshot(signed_request(
            pending_body(Arc::clone(&polled), Arc::clone(&ready), SIGNING_SLOTS),
        ))));
    }
    timeout(Duration::from_secs(5), ready.notified())
        .await
        .unwrap();
    assert_eq!(polled.load(Ordering::SeqCst), SIGNING_SLOTS);
    assert_eq!(signing.slots.available_permits(), SIGNING_SLOTS);
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    let response = timeout(
        Duration::from_secs(5),
        router.oneshot(signed_request(Body::empty())),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().contains_key(HEADER_SIGNATURE));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    for task in stalled {
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }
    assert_eq!(signing.slots.available_permits(), SIGNING_SLOTS);
}

#[tokio::test(start_paused = true)]
async fn an_incomplete_body_expires_without_reaching_the_route_or_signer() {
    let (router, signing, calls) = fixture();
    let ready = Arc::new(Notify::new());
    let task = tokio::spawn(router.oneshot(signed_request(pending_body(
        Arc::new(AtomicUsize::new(0)),
        Arc::clone(&ready),
        1,
    ))));
    ready.notified().await;
    tokio::time::advance(REQUEST_BODY_DEADLINE - Duration::from_millis(1)).await;
    assert!(!task.is_finished());
    tokio::time::advance(Duration::from_millis(1)).await;
    let response = timeout(Duration::from_secs(1), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
    assert!(!response.headers().contains_key(HEADER_SIGNATURE));
    let body = to_bytes(response.into_body(), 1024).await.unwrap();
    assert!(
        std::str::from_utf8(&body)
            .unwrap()
            .contains("did not arrive in time")
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(signing.slots.available_permits(), SIGNING_SLOTS);
}

#[tokio::test(start_paused = true)]
async fn dripping_bytes_do_not_restart_the_absolute_body_deadline() {
    assert_dripping_body_times_out(true).await;
}

#[tokio::test(start_paused = true)]
async fn an_unsigned_drip_has_the_same_absolute_body_deadline() {
    assert_dripping_body_times_out(false).await;
}

async fn assert_dripping_body_times_out(signed: bool) {
    let (router, signing, calls) = fixture();
    let ready = Arc::new(Notify::new());
    let observed = Arc::clone(&ready);
    let body = Body::from_stream(stream::unfold((), move |_| {
        let observed = Arc::clone(&observed);
        async move {
            observed.notify_one();
            tokio::time::sleep(Duration::from_secs(9)).await;
            Some((Ok::<_, io::Error>(Bytes::from_static(b"x")), ()))
        }
    }));
    let request = if signed {
        signed_request(body)
    } else {
        Request::post("/probe").body(body).unwrap()
    };
    let task = tokio::spawn(router.oneshot(request));
    ready.notified().await;
    for _ in 0..3 {
        tokio::time::advance(Duration::from_secs(9)).await;
        ready.notified().await;
        assert!(!task.is_finished());
    }
    tokio::time::advance(Duration::from_secs(3)).await;
    let response = timeout(Duration::from_secs(1), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(signing.slots.available_permits(), SIGNING_SLOTS);
}

#[tokio::test]
async fn empty_unsigned_gets_and_upgrade_requests_never_take_crypto_slots() {
    let (router, signing, calls) = fixture();
    let _busy = Arc::clone(&signing.slots)
        .acquire_many_owned(SIGNING_SLOTS as u32)
        .await
        .unwrap();
    for upgrade in [false, true] {
        let mut request = Request::get("/probe");
        if upgrade {
            request = request
                .header(header::UPGRADE, "websocket")
                .header(HEADER_NONCE, hex::encode([1; REQUEST_NONCE_BYTES]));
        }
        let response = timeout(
            Duration::from_secs(1),
            router.clone().oneshot(request.body(Body::empty()).unwrap()),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(!response.headers().contains_key(HEADER_SIGNATURE));
    }
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn an_unsigned_streaming_response_is_returned_without_collecting_it() {
    let (_, signing, _) = fixture();
    let router = Router::new()
        .route(
            "/stream",
            any(|| async { Body::from_stream(stream::pending::<Result<Bytes, io::Error>>()) }),
        )
        .layer(axum::middleware::from_fn_with_state(
            signing,
            sign_responses,
        ));
    let response = timeout(
        Duration::from_secs(1),
        router.oneshot(Request::get("/stream").body(Body::empty()).unwrap()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!response.headers().contains_key(HEADER_SIGNATURE));
    assert!(
        timeout(Duration::from_secs(1), to_bytes(response.into_body(), 1024))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn oversized_unknown_length_bodies_keep_413_for_signed_and_unsigned_requests() {
    let (router, signing, calls) = fixture();
    for signed in [false, true] {
        let body = Body::from_stream(stream::once(async {
            Ok::<_, io::Error>(Bytes::from(vec![b'x'; MAX_REQUEST_BODY_BYTES + 1]))
        }));
        let request = if signed {
            signed_request(body)
        } else {
            Request::post("/probe").body(body).unwrap()
        };
        assert!(!request.headers().contains_key(header::CONTENT_LENGTH));
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(!response.headers().contains_key(HEADER_SIGNATURE));
        let body = to_bytes(response.into_body(), 1024).await.unwrap();
        assert!(
            std::str::from_utf8(&body)
                .unwrap()
                .contains("payload_too_large")
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(signing.slots.available_permits(), SIGNING_SLOTS);
}

#[tokio::test]
async fn unrelated_body_read_failures_stay_400_and_do_not_echo_error_details() {
    let (router, signing, calls) = fixture();
    let body = Body::from_stream(stream::once(async {
        Err::<Bytes, _>(io::Error::other("untrusted body transport error details"))
    }));
    let response = router.oneshot(signed_request(body)).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(!response.headers().contains_key(HEADER_SIGNATURE));
    let body = to_bytes(response.into_body(), 1024).await.unwrap();
    assert!(!std::str::from_utf8(&body).unwrap().contains("untrusted"));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(signing.slots.available_permits(), SIGNING_SLOTS);
}
