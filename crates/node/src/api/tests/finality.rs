//! The routes that let a client check finality itself.

use super::routes::api_routers_with_node;
use crate::api::PublicApi;
use crate::chain::api_limits::RpcLimits;
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::ConnectInfo,
    http::{Request, StatusCode},
};
use serde_json::Value;
use std::net::SocketAddr;
use tenrai_traidag::{FinalityTracker, TrustedGenesisFinalityBundle};
use tower::ServiceExt;

async fn get(router: &Router, path: &str) -> (StatusCode, Value) {
    let mut request = Request::get(path).body(Body::empty()).unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 9))));
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 16 << 20).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

#[tokio::test]
async fn a_client_verifies_a_served_cut_from_its_genesis() {
    let (router, _, node, _, path) = api_routers_with_node(
        "api-finality",
        6,
        RpcLimits::default(),
        PublicApi::default(),
    );
    let chain = node.shared_engine().read().unwrap().chain().clone();
    let bundle = TrustedGenesisFinalityBundle::for_test(
        chain.rules(),
        chain.genesis(),
        chain.genesis_state().state(),
    );
    let tracker = FinalityTracker::from_trust_root(bundle).unwrap();
    assert!(!tracker.needs_bridge_for(6).unwrap());

    for height in 1..=6 {
        let (status, answer) = get(&router, &format!("/v1/finality/cuts/{height}")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(answer["height"], height);
        let proof = hex::decode(answer["proof"].as_str().unwrap()).unwrap();
        let verified = tracker.verify_cut(&proof).unwrap();
        assert_eq!(verified.head().height(), height);

        let mut changed = proof;
        let last = changed.len() - 1;
        changed[last] ^= 1;
        assert!(
            tracker.verify_cut(&changed).is_err(),
            "a changed answer is refused"
        );
    }

    let (status, _) = get(&router, "/v1/finality/cuts/7").await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "a cut this node has not finalized"
    );
    let (status, _) = get(&router, "/v1/finality/cuts/zero").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let genesis = hex::encode(tracker.anchor().head().encode());
    let (status, answer) = get(&router, &format!("/v1/finality/bridge?after={genesis}")).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "no epoch has ended yet: {answer}"
    );
    for maximum in [1, 64] {
        let (status, _) = get(
            &router,
            &format!("/v1/finality/bridge?after={genesis}&max_links={maximum}"),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "a bounded request is accepted even before a bridge exists"
        );
    }
    for maximum in ["0", "65", "-1", "4294967296", "many"] {
        let (status, _) = get(
            &router,
            &format!("/v1/finality/bridge?after={genesis}&max_links={maximum}"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    let (status, _) = get(
        &router,
        &format!("/v1/finality/bridge?after={genesis}&max_links=1&max_links=2"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = get(&router, "/v1/finality/bridge?after=00").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = get(&router, "/v1/finality/bridge?after=zz").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _) = get(
        &router,
        "/v1/private/nullifier-updates?from_height=0&at_height=1&root=zz",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = get(
        &router,
        "/v1/private/nullifier-updates?from_height=0&at_height=1&root=00",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    drop(router);
    drop(node);
    super::socket::remove_served_store(&path).await;
}

#[test]
fn the_largest_bridge_response_fits_the_current_client_json_budget() {
    let largest = tenrai_traidag_storage::TraiDagStore::MAX_SNAPSHOT_BRIDGE_RESPONSE_BYTES;
    let answer = tenrai_client_api::FinalityBridge {
        api_version: tenrai_client_api::ApiVersion::V1,
        source_height: u64::MAX,
        target_height: u64::MAX,
        bytes: hex::encode(vec![0_u8; largest]),
    };
    let json = serde_json::to_vec(&answer).unwrap();
    assert!(json.len() < 6 * 1024 * 1024 + 64 * 1024);
    assert!(json.len() <= tenrai_client_api::MAX_SIGNED_RESPONSE_BYTES);
}
