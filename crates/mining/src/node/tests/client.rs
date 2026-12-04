use super::*;
use crate::node::TemplateFeed;
use axum::{
    Json, Router,
    body::Body,
    http::StatusCode as HttpStatus,
    routing::{get, post},
};
use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicU32, Ordering},
};
use tenrai_primitives::params::consensus::WORK_TRANSACTIONS;
use tenrai_traidag::{
    Network, ParentSet, RewardLock, consensus_profile::canonical::execution_rules,
};

const DEVELOPMENT_ADDRESS: &str =
    "dtrai1qyq3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygs45vp8k";

fn work() -> (WorkHeader, WorkBody) {
    let chain_id = Hash384([9; 48]);
    let rules = execution_rules(
        Network::Development,
        chain_id,
        Hash384([1; 48]),
        WORK_TRANSACTIONS,
    )
    .unwrap();
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        Vec::new(),
        rules.work_body(),
    )
    .unwrap();
    let header = WorkHeader::new(
        chain_id,
        Hash384([3; 48]),
        body.parents_root(),
        body.payload_root(),
        u32::try_from(body.encode().len()).unwrap(),
        rules.work_mass().payload_mass(&body).unwrap(),
        RewardLock::key_mldsa65([4; 40]).unwrap(),
        [5; 32],
        [6; 32],
    )
    .unwrap();
    (header, body)
}

async fn serve(router: Router) -> NodeClient {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    NodeClient::new(&url).unwrap()
}

#[tokio::test]
async fn a_mined_empty_template_is_replaced_without_waiting_for_a_cut() {
    let (header, body) = work();
    let chain = NodeChain {
        network: ApiNetwork::Development,
        chain_id: header.chain_id(),
        height: 0,
    };
    let payout = Address::new(header.reward_lock());
    let calls = Arc::new(AtomicU32::new(0));
    let client = serve(Router::new().route(
        "/v1/mining/templates",
        post(move |Json(request): Json<Value>| {
            let calls = Arc::clone(&calls);
            let body_hex = hex::encode(body.encode());
            async move {
                assert_eq!(request["max_transactions"], WORK_TRANSACTIONS);
                let issue = calls.fetch_add(1, Ordering::SeqCst) + 1;
                Json(json!({
                    "job_id": Hash384([u8::try_from(issue).unwrap(); 48]).to_hex(),
                    "chain_id": header.chain_id().to_hex(),
                    "pow_algorithm_id": tenrai_traidag::TENQ_ALGORITHM_ID,
                    "spec_revision": tenrai_traidag::TENQ_SPEC_REVISION,
                    "work_ref": header.work_ref().to_hex(),
                    "target": hex::encode([u8::MAX; 32]),
                    "registration_height": 1,
                    "registration_window_end": 5,
                    "parents_root": header.parents_root().to_hex(),
                    "payload_root": header.payload_root().to_hex(),
                    "payload_length": header.payload_length(),
                    "payload_mass": header.payload_mass(),
                    "reward_lock": hex::encode(header.reward_lock().as_bytes()),
                    "body_hex": body_hex,
                }))
            }
        }),
    ))
    .await;
    let mut feed = TemplateFeed::new(client, chain, payout, "test".into());
    let carried = feed.carried();
    carried.refresh();
    let first = tokio::time::timeout(Duration::from_secs(2), feed.next())
        .await
        .unwrap()
        .unwrap();
    carried.mark_empty(first.job_id());
    let next = tokio::time::timeout(Duration::from_secs(2), feed.next())
        .await
        .unwrap()
        .unwrap();
    assert!(first.same_work(&next));
    assert_ne!(first.header().extranonce(), next.header().extranonce());
    assert_ne!(first.job_id(), next.job_id());
}

fn error(message: &str, retry: Option<u64>) -> Json<Value> {
    Json(json!({
        "api_version": 1,
        "code": "unavailable",
        "message": message,
        "retry_after_millis": retry,
    }))
}

#[tokio::test]
async fn a_busy_node_is_retried_until_it_accepts() {
    let (header, body) = work();
    let block_id = header.block_id().to_hex();
    let calls = Arc::new(AtomicU32::new(0));
    let seen = Arc::clone(&calls);
    let client = serve(Router::new().route(
        "/v1/mining/candidates",
        post(move || {
            let seen = Arc::clone(&seen);
            let block_id = block_id.clone();
            async move {
                if seen.fetch_add(1, Ordering::SeqCst) < 2 {
                    (HttpStatus::SERVICE_UNAVAILABLE, error("busy", Some(10)))
                } else {
                    (
                        HttpStatus::OK,
                        Json(json!({"block_id": block_id, "status": "accepted"})),
                    )
                }
            }
        }),
    ))
    .await;
    assert_eq!(
        client.submit(&header, &body).await.unwrap(),
        Submission::Accepted
    );
    assert_eq!(calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn conflicts_and_invalid_work_carry_the_node_message() {
    let (header, body) = work();
    let client = serve(Router::new().route(
        "/v1/mining/candidates",
        post(|| async { (HttpStatus::CONFLICT, error("anchor is closed", None)) }),
    ))
    .await;
    assert_eq!(
        client.submit(&header, &body).await.unwrap(),
        Submission::Stale("anchor is closed".into())
    );

    let client = serve(Router::new().route(
        "/v1/mining/candidates",
        post(|| async { (HttpStatus::BAD_REQUEST, error("bad work", None)) }),
    ))
    .await;
    assert_eq!(
        client.submit(&header, &body).await.unwrap(),
        Submission::Rejected("bad work".into())
    );
}

#[tokio::test]
async fn a_foreign_block_id_is_an_error() {
    let (header, body) = work();
    let client = serve(Router::new().route(
        "/v1/mining/candidates",
        post(|| async {
            Json(json!({"block_id": Hash384([7; 48]).to_hex(), "status": "accepted"}))
        }),
    ))
    .await;
    assert!(matches!(
        client.submit(&header, &body).await,
        Err(NodeError::BlockId)
    ));
}

#[tokio::test]
async fn failed_reads_report_status_and_message() {
    let client = serve(Router::new().route(
        "/v1/mining/templates",
        post(|| async {
            (
                HttpStatus::SERVICE_UNAVAILABLE,
                error("no work template is available yet", Some(250)),
            )
        }),
    ))
    .await;
    let chain = NodeChain {
        network: ApiNetwork::Development,
        chain_id: Hash384([9; 48]),
        height: 1,
    };
    let payout = Address::parse(DEVELOPMENT_ADDRESS).unwrap().address;
    match client.mining_template(&chain, &payout, "test").await {
        Err(NodeError::Status { status, message }) => {
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(message, "no work template is available yet");
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[tokio::test]
async fn a_gateway_limit_on_templates_names_the_wait() {
    let client = serve(Router::new().route(
        "/v1/mining/templates",
        post(|| async {
            (
                HttpStatus::TOO_MANY_REQUESTS,
                [("retry-after", "2")],
                error(
                    "too many requests from this client; retry shortly",
                    Some(1_000),
                ),
            )
        }),
    ))
    .await;
    let chain = NodeChain {
        network: ApiNetwork::Development,
        chain_id: Hash384([9; 48]),
        height: 1,
    };
    let payout = Address::parse(DEVELOPMENT_ADDRESS).unwrap().address;
    assert!(matches!(
        client.mining_template(&chain, &payout, "test").await,
        Err(NodeError::Throttled(wait)) if wait == Duration::from_secs(2)
    ));
}

#[tokio::test]
async fn a_found_block_beyond_the_gateway_rate_goes_in_after_the_wait() {
    let (header, body) = work();
    let block_id = header.block_id().to_hex();
    let calls = Arc::new(AtomicU32::new(0));
    let seen = Arc::clone(&calls);
    let client = serve(Router::new().route(
        "/v1/mining/candidates",
        post(move || {
            let seen = Arc::clone(&seen);
            let block_id = block_id.clone();
            async move {
                if seen.fetch_add(1, Ordering::SeqCst) == 0 {
                    (
                        HttpStatus::TOO_MANY_REQUESTS,
                        [("retry-after", "1")],
                        error("too many requests from this client; retry shortly", None),
                    )
                } else {
                    (
                        HttpStatus::OK,
                        [("retry-after", "0")],
                        Json(json!({"block_id": block_id, "status": "accepted"})),
                    )
                }
            }
        }),
    ))
    .await;
    assert_eq!(
        client.submit(&header, &body).await.unwrap(),
        Submission::Accepted
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn oversized_declared_node_reply_is_rejected() {
    let client = serve(Router::new().route(
        "/v1/node/info",
        get(|| async { " ".repeat(MAX_NODE_REPLY_BYTES + 1) }),
    ))
    .await;
    assert!(matches!(
        client.info().await,
        Err(NodeError::ResponseTooLarge(MAX_NODE_REPLY_BYTES))
    ));
}

#[tokio::test]
async fn a_chunked_reply_cannot_bypass_the_byte_limit() {
    let client = serve(Router::new().route(
        "/v1/node/info",
        get(|| async {
            // Streaming responses have no Content-Length to trust or preflight.
            let chunks = futures_util::stream::iter([
                Ok::<_, std::convert::Infallible>(vec![b' '; MAX_NODE_REPLY_BYTES / 2]),
                Ok(vec![b' '; MAX_NODE_REPLY_BYTES / 2]),
                Ok(vec![b' '; 1]),
            ]);
            Body::from_stream(chunks)
        }),
    ))
    .await;
    assert!(matches!(
        client.info().await,
        Err(NodeError::ResponseTooLarge(MAX_NODE_REPLY_BYTES))
    ));
}

#[tokio::test]
async fn bounded_reply_including_the_exact_limit_still_decodes() {
    let client = serve(Router::new().route(
        "/bounded",
        get(|| async {
            let json = "{\"ok\":true}";
            format!("{json}{}", " ".repeat(MAX_NODE_REPLY_BYTES - json.len()))
        }),
    ))
    .await;
    let answer: Value = client.get("bounded").await.unwrap();
    assert_eq!(answer, json!({"ok": true}));
}

#[tokio::test]
async fn candidate_acknowledgements_have_the_same_body_limit() {
    let (header, body) = work();
    let client = serve(Router::new().route(
        "/v1/mining/candidates",
        post(|| async { " ".repeat(MAX_NODE_REPLY_BYTES + 1) }),
    ))
    .await;
    assert!(matches!(
        client.submit(&header, &body).await,
        Err(NodeError::ResponseTooLarge(MAX_NODE_REPLY_BYTES))
    ));
}

#[tokio::test]
async fn error_bodies_are_bounded_before_parsing_or_logging() {
    let client = serve(Router::new().route(
        "/v1/node/info",
        get(|| async {
            (
                HttpStatus::SERVICE_UNAVAILABLE,
                "x".repeat(MAX_NODE_ERROR_BYTES + 1),
            )
        }),
    ))
    .await;
    assert!(matches!(
        client.info().await,
        Err(NodeError::ResponseTooLarge(MAX_NODE_ERROR_BYTES))
    ));
}

#[tokio::test]
async fn valid_json_error_messages_cannot_flood_the_log() {
    let client = serve(Router::new().route(
        "/v1/node/info",
        get(|| async {
            (
                HttpStatus::SERVICE_UNAVAILABLE,
                error(&"x".repeat(1000), None),
            )
        }),
    ))
    .await;
    match client.info().await {
        Err(NodeError::Status { status, message }) => {
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(message, "x".repeat(MAX_NODE_ERROR_CHARS));
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[tokio::test]
async fn node_requests_never_follow_redirects_to_another_origin() {
    let visits = Arc::new(AtomicU32::new(0));
    let seen = Arc::clone(&visits);
    let target = serve(Router::new().route(
        "/redirected",
        get(move || {
            let seen = Arc::clone(&seen);
            async move {
                seen.fetch_add(1, Ordering::SeqCst);
                Json(json!({"ok": true}))
            }
        }),
    ))
    .await;
    let destination = endpoint(target.url(), "redirected").to_string();
    let client = serve(Router::new().route(
        "/redirect",
        get(move || {
            let destination = destination.clone();
            async move { axum::response::Redirect::temporary(&destination) }
        }),
    ))
    .await;
    assert!(matches!(
        client.get::<Value>("redirect").await,
        Err(NodeError::Status {
            status: StatusCode::TEMPORARY_REDIRECT,
            ..
        })
    ));
    assert_eq!(visits.load(Ordering::SeqCst), 0);
}
