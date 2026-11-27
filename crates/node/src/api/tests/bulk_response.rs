use super::*;
use crate::api::{
    feed::Feed,
    signing::{self, Signing},
};
use crate::chain::engine::EngineLock;
use axum::{
    Router,
    http::{Request, StatusCode, header},
    routing::get,
};
use futures_util::StreamExt;
use std::sync::{
    Condvar, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use tenrai_auth::{
    ML_DSA65_SIGNATURE_BYTES, MlDsa65KeygenSeed,
    api_envelope::{
        HEADER_HEIGHT, HEADER_NONCE, HEADER_SIGNATURE, REQUEST_NONCE_BYTES, ResponseEnvelope,
        ResponseSigner, body_digest, verify,
    },
};
use tenrai_primitives::{AddressNetwork, Hash384};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::Notify,
    time::timeout,
};
use tower::ServiceExt;

#[tokio::test]
async fn incomplete_signed_and_unsigned_requests_do_not_reserve_proof_response_slots() {
    for signed in [false, true] {
        let budget = Budget::new(signing::RequestBodyBudget::new());
        let (router, _, calls) = fixture(CHUNK_BYTES + 1, budget.clone());
        let ready = Arc::new(Notify::new());
        let polled = Arc::new(AtomicUsize::new(0));
        let mut pending = Vec::new();
        for _ in 0..RESPONSE_SLOTS {
            let ready = Arc::clone(&ready);
            let polled = Arc::clone(&polled);
            let mut first = true;
            let body = Body::from_stream(futures_util::stream::poll_fn(move |_| {
                if first {
                    first = false;
                    if polled.fetch_add(1, Ordering::SeqCst) + 1 == RESPONSE_SLOTS {
                        ready.notify_one();
                    }
                }
                std::task::Poll::<Option<Result<Bytes, io::Error>>>::Pending
            }));
            let (parts, _) = request(signed).into_parts();
            pending.push(tokio::spawn(
                router.clone().oneshot(Request::from_parts(parts, body)),
            ));
        }
        timeout(Duration::from_secs(5), ready.notified())
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(budget.slots.available_permits(), RESPONSE_SLOTS);
        let honest = router.clone().oneshot(request(signed)).await.unwrap();
        assert_eq!(honest.status(), StatusCode::OK);
        assert_eq!(honest.headers().contains_key(HEADER_SIGNATURE), signed);
        assert_eq!(
            to_bytes(honest.into_body(), MAX_SIGNED_RESPONSE_BYTES)
                .await
                .unwrap()
                .len(),
            CHUNK_BYTES + 1
        );
        assert_eq!(budget.slots.available_permits(), RESPONSE_SLOTS);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        for task in pending {
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        }
    }
}

fn fixture(size: usize, mut budget: Budget) -> (Router, Arc<ResponseSigner>, Arc<AtomicUsize>) {
    let signer = Arc::new(ResponseSigner::new(MlDsa65KeygenSeed::from_bytes(
        [0x72; 32],
    )));
    let signing = Signing::new(
        Arc::clone(&signer),
        Hash384([0x41; 48]),
        Feed::new(AddressNetwork::Development),
    );
    let calls = Arc::new(AtomicUsize::new(0));
    budget.request_bodies = signing.request_body_budget();
    let private_calls = Arc::clone(&calls);
    let private = Router::new()
        .route(
            "/v1/private/transfers",
            axum::routing::post(move || {
                let calls = Arc::clone(&private_calls);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    "ok"
                }
            }),
        )
        .layer(axum::middleware::from_fn_with_state(
            signing.clone(),
            signing::sign_private_responses,
        ));
    let observed = Arc::clone(&calls);
    let router = Router::new()
        .route(
            "/v1/finality/bridge",
            get(move || {
                let observed = Arc::clone(&observed);
                async move {
                    observed.fetch_add(1, Ordering::SeqCst);
                    Response::builder()
                        .header(header::CONTENT_LENGTH, size.to_string())
                        .body(Body::from(vec![0x62_u8; size]))
                        .unwrap()
                }
            }),
        )
        .route("/health", get(|| async { "ok" }))
        .layer(axum::middleware::from_fn_with_state(
            signing.clone(),
            signing::sign_responses,
        ))
        .layer(axum::middleware::from_fn_with_state(budget, bound));
    (router.merge(private), signer, calls)
}

fn request(signed: bool) -> Request<Body> {
    let mut request = Request::get("/v1/finality/bridge");
    if signed {
        request = request.header(HEADER_NONCE, hex::encode([0x23; REQUEST_NONCE_BYTES]));
    }
    request.body(Body::empty()).unwrap()
}

fn stalled_request(
    peer: std::net::SocketAddr,
    private: bool,
    polled: Arc<AtomicUsize>,
    ready: Arc<Notify>,
    expected: usize,
) -> Request<Body> {
    let mut stage = 0;
    let body = Body::from_stream(futures_util::stream::poll_fn(move |_| {
        if stage == 0 {
            stage = 1;
            return std::task::Poll::Ready(Some(Ok::<_, io::Error>(Bytes::from(vec![
                0x61;
                if private {
                    2 * 1024 * 1024
                } else {
                    64 * 1024
                }
            ]))));
        }
        if stage == 1 {
            stage = 2;
            if polled.fetch_add(1, Ordering::SeqCst) + 1 == expected {
                ready.notify_one();
            }
        }
        std::task::Poll::Pending
    }));
    let path = if private {
        "/v1/private/transfers"
    } else {
        "/v1/finality/bridge"
    };
    let mut request = Request::builder()
        .method(if private { "POST" } else { "GET" })
        .uri(path)
        .header(HEADER_NONCE, hex::encode([0x23; REQUEST_NONCE_BYTES]))
        .body(body)
        .unwrap();
    request
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(peer));
    request
}

#[tokio::test]
async fn ordinary_and_private_body_readers_share_a_global_bound_without_blocking_empty_proofs() {
    let budget = Budget::new(signing::RequestBodyBudget::new());
    let (router, _, calls) = fixture(1024, budget);
    let polled = Arc::new(AtomicUsize::new(0));
    let ready = Arc::new(Notify::new());
    let mut pending = Vec::new();
    for index in 0_u8..32 {
        let peer =
            std::net::SocketAddr::from(([192, 0, 2, 1 + index / 4], 1000 + u16::from(index)));
        pending.push(tokio::spawn(router.clone().oneshot(stalled_request(
            peer,
            index % 2 == 0,
            Arc::clone(&polled),
            Arc::clone(&ready),
            32,
        ))));
    }
    timeout(Duration::from_secs(5), ready.notified())
        .await
        .unwrap();
    assert_eq!(polled.load(Ordering::SeqCst), 32);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let refused_polls = Arc::new(AtomicUsize::new(0));
    let refused = router
        .clone()
        .oneshot(stalled_request(
            "198.51.100.1:3000".parse().unwrap(),
            true,
            Arc::clone(&refused_polls),
            Arc::new(Notify::new()),
            1,
        ))
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refused_polls.load(Ordering::SeqCst), 0);
    let healthy = router
        .clone()
        .oneshot(Request::get("/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(
        to_bytes(healthy.into_body(), 1024).await.unwrap().as_ref(),
        b"ok"
    );
    let empty_proof = router.clone().oneshot(request(true)).await.unwrap();
    assert_eq!(empty_proof.status(), StatusCode::OK);
    assert!(empty_proof.headers().contains_key(HEADER_SIGNATURE));
    assert_eq!(
        to_bytes(empty_proof.into_body(), 2048).await.unwrap().len(),
        1024
    );
    for task in pending {
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }
    let (parts, _) = request(true).into_parts();
    let recovered = router
        .oneshot(Request::from_parts(parts, Body::from("complete request")))
        .await
        .unwrap();
    assert_eq!(recovered.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(recovered.into_body(), 2048).await.unwrap().len(),
        1024
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn four_nonempty_readers_share_an_ipv6_prefix_and_release_it_after_cancellation() {
    let budget = Budget::new(signing::RequestBodyBudget::new());
    let (router, _, calls) = fixture(1024, budget);
    let polled = Arc::new(AtomicUsize::new(0));
    let ready = Arc::new(Notify::new());
    let mut pending = Vec::new();
    for index in 1..=4 {
        pending.push(tokio::spawn(router.clone().oneshot(stalled_request(
            format!("[2001:db8::{index}]:3000").parse().unwrap(),
            index % 2 == 0,
            Arc::clone(&polled),
            Arc::clone(&ready),
            4,
        ))));
    }
    timeout(Duration::from_secs(5), ready.notified())
        .await
        .unwrap();
    let refused = router
        .clone()
        .oneshot(stalled_request(
            "[2001:db8::99]:3000".parse().unwrap(),
            false,
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Notify::new()),
            1,
        ))
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    let (parts, _) = request(true).into_parts();
    let mut other = Request::from_parts(parts, Body::from("other prefix"));
    other.extensions_mut().insert(axum::extract::ConnectInfo(
        "[2001:db8:0:1::1]:3000"
            .parse::<std::net::SocketAddr>()
            .unwrap(),
    ));
    let other = router.clone().oneshot(other).await.unwrap();
    assert_eq!(other.status(), StatusCode::OK);
    to_bytes(other.into_body(), 2048).await.unwrap();
    for task in pending {
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }
    let (parts, _) = request(false).into_parts();
    let mut recovered = Request::from_parts(parts, Body::from("released prefix"));
    recovered
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(
            "[2001:db8::99]:3000"
                .parse::<std::net::SocketAddr>()
                .unwrap(),
        ));
    let recovered = router.oneshot(recovered).await.unwrap();
    assert_eq!(recovered.status(), StatusCode::OK);
    to_bytes(recovered.into_body(), 2048).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn signed_and_unsigned_proofs_keep_slots_through_body_lifetime_and_leave_status_available() {
    for signed in [false, true] {
        let budget = Budget::new(signing::RequestBodyBudget::new());
        let (router, _, calls) = fixture(CHUNK_BYTES * 3 + 1, budget.clone());
        let mut held = Vec::new();
        for _ in 0..RESPONSE_SLOTS {
            let response = router.clone().oneshot(request(signed)).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers().contains_key(HEADER_SIGNATURE), signed);
            held.push(response);
        }
        assert_eq!(budget.slots.available_permits(), 0);
        assert_eq!(calls.load(Ordering::SeqCst), RESPONSE_SLOTS);
        let refused = router.clone().oneshot(request(signed)).await.unwrap();
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            RESPONSE_SLOTS,
            "a rejected response must not start another expensive route"
        );
        let healthy = router
            .clone()
            .oneshot(Request::get("/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            to_bytes(healthy.into_body(), 1024).await.unwrap().as_ref(),
            b"ok"
        );

        let mut stream = held.pop().unwrap().into_body().into_data_stream();
        let chunk = stream.next().await.unwrap().unwrap();
        assert_eq!(chunk.len(), CHUNK_BYTES);
        assert_eq!(budget.slots.available_permits(), 0);
        drop(stream);
        assert_eq!(budget.slots.available_permits(), 1);
        assert_eq!(
            chunk.as_ref(),
            vec![0x62; CHUNK_BYTES],
            "the queued tail remains independently bounded"
        );
        let replacement = router.clone().oneshot(request(signed)).await.unwrap();
        assert_eq!(replacement.status(), StatusCode::OK);
        drop(replacement);
        for response in held {
            let mut stream = response.into_body().into_data_stream();
            let mut length = 0;
            while let Some(chunk) = stream.next().await {
                let chunk = chunk.unwrap();
                assert!(chunk.len() <= CHUNK_BYTES);
                length += chunk.len();
            }
            assert_eq!(length, CHUNK_BYTES * 3 + 1);
        }
        assert_eq!(budget.slots.available_permits(), RESPONSE_SLOTS);
    }
}

#[tokio::test]
async fn chunked_signed_proofs_preserve_the_exact_body_and_genuine_signature() {
    let budget = Budget::new(signing::RequestBodyBudget::new());
    let (router, signer, _) = fixture(CHUNK_BYTES * 2 + 37, budget.clone());
    let response = router.oneshot(request(true)).await.unwrap();
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = to_bytes(response.into_body(), MAX_SIGNED_RESPONSE_BYTES)
        .await
        .unwrap();
    assert_eq!(body.as_ref(), vec![0x62; CHUNK_BYTES * 2 + 37]);
    let signature: [u8; ML_DSA65_SIGNATURE_BYTES] =
        hex::decode(headers[HEADER_SIGNATURE].to_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
    verify(
        signer.public_key(),
        &ResponseEnvelope {
            chain_id: Hash384([0x41; 48]),
            method: "GET",
            target: "/v1/finality/bridge",
            request_digest: body_digest(b""),
            status,
            response_digest: body_digest(&body),
            identity: *signer.identity(),
            nonce: [0x23; REQUEST_NONCE_BYTES],
            tip_height: headers[HEADER_HEIGHT].to_str().unwrap().parse().unwrap(),
        },
        &signature,
    )
    .unwrap();
    assert_eq!(budget.slots.available_permits(), RESPONSE_SLOTS);
}

struct TrackedBytes {
    bytes: Vec<u8>,
    dropped: Arc<AtomicUsize>,
}

impl AsRef<[u8]> for TrackedBytes {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Drop for TrackedBytes {
    fn drop(&mut self) {
        self.dropped.fetch_add(1, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn a_queued_chunk_does_not_retain_the_large_response_allocation_after_disconnect() {
    let budget = Budget::new(signing::RequestBodyBudget::new());
    let dropped = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&dropped);
    let router = Router::new()
        .route(
            "/v1/finality/bridge",
            get(move || {
                let dropped = Arc::clone(&observed);
                async move {
                    Body::from(Bytes::from_owner(TrackedBytes {
                        bytes: vec![0x61; MAX_SIGNED_RESPONSE_BYTES],
                        dropped,
                    }))
                }
            }),
        )
        .layer(axum::middleware::from_fn_with_state(budget.clone(), bound));
    let response = router.oneshot(request(false)).await.unwrap();
    assert_eq!(dropped.load(Ordering::SeqCst), 0);
    let mut body = response.into_body().into_data_stream();
    let queued = body.next().await.unwrap().unwrap();
    assert_eq!(queued.len(), CHUNK_BYTES);
    assert_eq!(dropped.load(Ordering::SeqCst), 0);
    drop(body);
    assert_eq!(
        dropped.load(Ordering::SeqCst),
        1,
        "the original 8 MiB owner must be released while the queued chunk remains alive"
    );
    assert_eq!(budget.slots.available_permits(), RESPONSE_SLOTS);
    assert_eq!(queued.as_ref(), vec![0x61; CHUNK_BYTES]);
}

#[tokio::test]
async fn oversized_signed_and_unsigned_proofs_are_not_published() {
    for signed in [false, true] {
        let budget = Budget::new(signing::RequestBodyBudget::new());
        let (router, _, _) = fixture(MAX_SIGNED_RESPONSE_BYTES + 1, budget.clone());
        let response = router.oneshot(request(signed)).await.unwrap();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = to_bytes(response.into_body(), 1024).await.unwrap();
        assert!(!body.is_empty());
        assert_eq!(budget.slots.available_permits(), RESPONSE_SLOTS);
    }
}

#[tokio::test(start_paused = true)]
async fn an_old_body_cannot_clear_a_new_connection_deadline() {
    let (connection, receiver) = ConnectionDeadline::new();
    let old = connection.arm(Instant::now() + Duration::from_secs(10));
    let current = connection.arm(Instant::now() + Duration::from_secs(20));
    drop(old);
    let timer = tokio::spawn(ConnectionDeadline::expired(receiver));
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(10)).await;
    assert!(!timer.is_finished());
    drop(current);
    tokio::time::advance(Duration::from_secs(11)).await;
    assert!(
        !timer.is_finished(),
        "completed bodies clear only their own timer"
    );
    let _next = connection.arm(Instant::now() + Duration::from_secs(1));
    tokio::time::advance(Duration::from_secs(1)).await;
    timer.await.unwrap();
}

struct BlockingRelease(Arc<(Mutex<bool>, Condvar)>);
impl Drop for BlockingRelease {
    fn drop(&mut self) {
        *self.0.0.lock().unwrap() = true;
        self.0.1.notify_all();
    }
}

#[tokio::test]
async fn cancelling_a_real_blocking_proof_query_retains_its_response_slot_until_worker_exit() {
    use crate::chain::{
        api_limits::RpcLimits,
        engine::tests::{directory, engine},
    };
    use crate::p2p::host::NodeHost;
    let path = directory("api-bulk-worker-lease");
    let node = NodeHost::new(Arc::new(EngineLock::new(engine(&path))));
    let signer = Arc::new(ResponseSigner::new(MlDsa65KeygenSeed::from_bytes(
        [0x73; 32],
    )));
    let (state, signing, _) =
        crate::api::build_state(node.clone(), signer, RpcLimits::default()).unwrap();
    let budget = Budget {
        slots: Arc::new(Semaphore::new(1)),
        deadline: RESPONSE_DEADLINE,
        request_bodies: signing.request_body_budget(),
    };
    let started = Arc::new(Notify::new());
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let release = BlockingRelease(Arc::clone(&gate));
    let observed = Arc::clone(&started);
    let work_state = state.clone();
    let router = Router::new()
        .route(
            "/v1/finality/bridge",
            get(move || {
                let state = work_state.clone();
                let observed = Arc::clone(&observed);
                let gate = Arc::clone(&gate);
                async move {
                    state
                        .proof_query(move |_| {
                            observed.notify_one();
                            let (mutex, condition) = &*gate;
                            let (done, waited) = condition
                                .wait_timeout_while(
                                    mutex.lock().unwrap(),
                                    Duration::from_secs(10),
                                    |done| !*done,
                                )
                                .unwrap();
                            assert!(
                                *done && !waited.timed_out(),
                                "fixture releases the actual worker"
                            );
                            Ok("ok")
                        })
                        .await
                }
            }),
        )
        .layer(axum::middleware::from_fn_with_state(
            signing,
            signing::sign_responses,
        ))
        .layer(axum::middleware::from_fn_with_state(budget.clone(), bound));
    let (parts, _) = request(false).into_parts();
    let pending = tokio::spawn(
        router
            .clone()
            .oneshot(Request::from_parts(parts, Body::from("request"))),
    );
    timeout(Duration::from_secs(5), started.notified())
        .await
        .unwrap();
    pending.abort();
    assert!(pending.await.unwrap_err().is_cancelled());
    assert_eq!(budget.slots.available_permits(), 0);
    assert_eq!(
        budget.request_bodies.available(),
        31,
        "the physical worker keeps the nonempty request lease after its caller is cancelled"
    );
    let refused = router.clone().oneshot(request(false)).await.unwrap();
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    drop(release);
    timeout(Duration::from_secs(5), async {
        while budget.slots.available_permits() != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(budget.request_bodies.available(), 32);
    drop(router);
    drop(state);
    drop(node);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn a_real_tcp_slow_reader_expires_and_releases_the_bulk_response_budget() {
    let budget = Budget {
        slots: Arc::new(Semaphore::new(1)),
        deadline: Duration::from_secs(2),
        request_bodies: signing::RequestBodyBudget::new(),
    };
    let (router, _, calls) = fixture(MAX_SIGNED_RESPONSE_BYTES, budget.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(crate::api::listener::serve(
        listener,
        router,
        crate::api::listener::Connections::new(8, 8),
        Duration::from_secs(5),
    ));
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(1024).unwrap();
    let mut slow = socket.connect(address).await.unwrap();
    slow.write_all(b"GET /v1/finality/bridge HTTP/1.1\r\nhost: node\r\n\r\n")
        .await
        .unwrap();
    let mut header = Vec::new();
    timeout(Duration::from_secs(5), async {
        while !header.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            slow.read_exact(&mut byte).await.unwrap();
            header.push(byte[0]);
            assert!(header.len() < 16 * 1024);
        }
    })
    .await
    .unwrap();
    assert!(header.starts_with(b"HTTP/1.1 200"));
    assert_eq!(
        budget.slots.available_permits(),
        0,
        "the 8 MiB response is blocked behind the deliberately tiny receive window"
    );
    timeout(Duration::from_secs(5), async {
        while budget.slots.available_permits() != 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let mut healthy = tokio::net::TcpStream::connect(address).await.unwrap();
    healthy
        .write_all(b"GET /health HTTP/1.1\r\nhost: node\r\nconnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = String::new();
    timeout(
        Duration::from_secs(5),
        healthy.read_to_string(&mut response),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(response.starts_with("HTTP/1.1 200"));
    assert!(response.ends_with("ok"));
    let mut recovered = tokio::net::TcpStream::connect(address).await.unwrap();
    recovered
        .write_all(b"GET /v1/finality/bridge HTTP/1.1\r\nhost: node\r\nconnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    timeout(Duration::from_secs(5), recovered.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(response.starts_with(b"HTTP/1.1 200"));
    assert!(response.ends_with(&vec![0x62_u8; MAX_SIGNED_RESPONSE_BYTES]));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    drop(slow);
    server.abort();
    let _ = server.await;
}
