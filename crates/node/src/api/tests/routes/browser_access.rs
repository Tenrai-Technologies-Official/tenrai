use super::*;

pub(in crate::api::tests) fn api_with_cuts_and_browser_access(
    label: &str,
    cuts: usize,
    browser_access: BrowserAccess,
) -> (Router, Arc<Feed>, std::path::PathBuf) {
    let (public, _, feed, path) = api_routers(
        label,
        cuts,
        RpcLimits::default(),
        PublicApi {
            browser_access,
            ..PublicApi::default()
        },
    );
    (public, feed, path)
}

#[tokio::test]
async fn failures_carry_the_shared_error_document() {
    let (router, _, path) = api_with_cuts("api-errors", 1);

    let (status, error) = get(&router, "/v1/transactions/xyz").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(error["code"], "invalid_request");

    let unknown = "ab".repeat(48);
    let (status, error) = get(&router, &format!("/v1/transactions/{unknown}")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(error["code"], "not_found");

    let (status, error) = get(&router, &format!("/v1/blocks/{unknown}")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(error["api_version"], 1);

    let (status, error) = get(&router, "/v1/no-such-route").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(error["code"], "not_found");

    let (status, error) = get(&router, "/v1/cuts?limit=abc").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(error["code"], "invalid_request");

    let (status, error) = get(&router, "/v1/staking/positions").await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(error["code"], "invalid_request");
    drop(router);
    let _ = std::fs::remove_dir_all(&path);
}

#[tokio::test]
async fn socket_requests_reach_the_same_routes() {
    let (router, _, path) = api_with_cuts("api-socket", 1);

    let frame = route(
        router,
        SocketAddr::from(PEER),
        SocketRequest {
            id: 42,
            path: "/v1/chain/head".into(),
        },
    )
    .await;
    let ServerFrame::Response(response) = frame else {
        panic!("a request frame is answered with a response frame");
    };
    assert_eq!(response.id, 42);
    assert_eq!(response.status, 200);
    assert_eq!(response.body["height"], 1);
    let _ = std::fs::remove_dir_all(&path);
}

#[tokio::test]
async fn socket_requests_reject_oversized_responses() {
    let router = Router::new().route(
        "/v1/large",
        route_get(|| async { "x".repeat(MAX_SOCKET_RESPONSE_BYTES + 1) }),
    );
    let frame = route(
        router,
        SocketAddr::from(PEER),
        SocketRequest {
            id: 43,
            path: "/v1/large".into(),
        },
    )
    .await;
    assert!(matches!(frame, ServerFrame::Error(_)));
}

#[tokio::test]
async fn public_routes_do_not_expose_mining_control() {
    let (router, _, path) = api_with_cuts("api-public-mining-routes", 1);

    for path in ["/v1/mining/templates", "/v1/mining/candidates"] {
        let (status, _) = post(&router, path, serde_json::json!({})).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
    }

    drop(router);
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn mining_control_keeps_the_miner_context_and_cut_stream() {
    let (_, mining, _, path) = api_routers_with_cuts("api-mining-control", 1);

    for route in ["/v1/node/info", "/v1/node/sync", "/v1/chain/rates"] {
        let (status, _) = get(&mining, route).await;
        assert_eq!(status, StatusCode::OK, "{route}");
    }
    let (status, _) = get(&mining, "/v1/events").await;
    assert_ne!(status, StatusCode::NOT_FOUND);
    let (status, _) = post(&mining, "/v1/mining/templates", serde_json::json!({})).await;
    assert_ne!(status, StatusCode::NOT_FOUND);

    drop(mining);
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn mining_control_rejects_native_payouts_as_invalid_requests() {
    let (_, mining, node, _, path) = api_routers_with_node(
        "api-native-mining-payout",
        1,
        RpcLimits::default(),
        PublicApi::default(),
    );
    node.allow_unsynced_mining(true);
    let payout = Address::new(tenrai_primitives::SpendLock::native_v1([1; 40]))
        .to_text(node.rules().unwrap().network().address_network());
    let (status, error) = post(
        &mining,
        "/v1/mining/templates",
        serde_json::json!({ "payout": payout, "max_transactions": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(error["code"], "invalid_request");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("direct or threshold")
    );
    drop((mining, node));
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn status_batches_split_known_from_unknown() {
    let (router, _, path) = api_with_cuts("api-status-batch", 1);
    let unknown = "cd".repeat(48);

    let (status, batch) = post(
        &router,
        "/v1/transactions/status",
        serde_json::json!({ "api_version": 1, "transaction_ids": [unknown, unknown] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(batch["statuses"].as_array().unwrap().len(), 0);
    assert_eq!(batch["unknown"], serde_json::json!([unknown]));

    let too_many = vec![unknown; 1_025];
    let (status, _) = post(
        &router,
        "/v1/transactions/status",
        serde_json::json!({ "api_version": 1, "transaction_ids": too_many }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    drop(router);
    let _ = std::fs::remove_dir_all(&path);
}

#[tokio::test]
async fn default_browser_access_rejects_web_pages_but_not_native_clients() {
    let (router, mining, _, path) = api_routers_with_cuts("api-cors", 1);
    let send = |router: &Router, mut request: Request<Body>| {
        let router = router.clone();
        async move {
            request
                .extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(PEER)));
            router.oneshot(request).await.unwrap()
        }
    };
    let header = |response: &axum::response::Response, name: &str| {
        response
            .headers()
            .get(name)
            .map(|value| value.to_str().unwrap().to_owned())
            .unwrap_or_default()
    };

    let read = send(
        &router,
        Request::get("/v1/chain/head")
            .header("origin", "https://explorer.example")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(read.status(), StatusCode::FORBIDDEN);
    assert!(header(&read, "access-control-allow-origin").is_empty());
    assert_eq!(header(&read, "x-content-type-options"), "nosniff");

    let preflight = send(
        &router,
        Request::options("/v1/transactions/status")
            .header("origin", "https://wallet.example")
            .header("access-control-request-method", "POST")
            .header(
                "access-control-request-headers",
                "content-type,x-tenrai-request-nonce",
            )
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(preflight.status(), StatusCode::FORBIDDEN);
    assert!(header(&preflight, "access-control-allow-origin").is_empty());

    let native = send(
        &router,
        Request::get("/v1/chain/head").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(native.status(), StatusCode::OK);

    let mining = send(
        &mining,
        Request::get("/v1/node/info")
            .header("origin", "https://explorer.example")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(mining.status(), StatusCode::FORBIDDEN);
    drop((router, mining));
    let _ = std::fs::remove_dir_all(&path);
}

#[tokio::test]
async fn listed_browser_origins_limit_the_web_pages() {
    let access = BrowserAccess::from_origins(vec!["https://wallet.example".into()]).unwrap();
    let (router, _, path) = api_with_cuts_and_browser_access("api-cors-listed", 1, access);
    let send = |mut request: Request<Body>| {
        let router = router.clone();
        async move {
            request
                .extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(PEER)));
            router.oneshot(request).await.unwrap()
        }
    };
    let header = |response: &axum::response::Response, name: &str| {
        response
            .headers()
            .get(name)
            .map(|value| value.to_str().unwrap().to_owned())
            .unwrap_or_default()
    };

    let read = send(
        Request::get("/v1/chain/head")
            .header("origin", "https://wallet.example")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(read.status(), StatusCode::OK);
    assert_eq!(
        header(&read, "access-control-allow-origin"),
        "https://wallet.example"
    );
    assert!(header(&read, "access-control-expose-headers").contains("x-tenrai-signature"));

    let preflight = send(
        Request::options("/v1/transactions/status")
            .header("origin", "https://wallet.example")
            .header("access-control-request-method", "POST")
            .header(
                "access-control-request-headers",
                "content-type,x-tenrai-request-nonce",
            )
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(preflight.status(), StatusCode::OK);
    assert_eq!(
        header(&preflight, "access-control-allow-origin"),
        "https://wallet.example"
    );

    let other = send(
        Request::get("/v1/chain/head")
            .header("origin", "https://explorer.example")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(other.status(), StatusCode::FORBIDDEN);
    assert!(header(&other, "access-control-allow-origin").is_empty());
    assert_eq!(header(&other, "x-content-type-options"), "nosniff");

    let native = send(Request::get("/v1/chain/head").body(Body::empty()).unwrap()).await;
    assert_eq!(native.status(), StatusCode::OK);
    drop(router);
    let _ = std::fs::remove_dir_all(&path);
}

#[tokio::test]
async fn a_wallet_finds_the_positions_its_addresses_hold() {
    let (router, _, path) = api_with_cuts("api-positions", 1);
    let (status, validators) = get(&router, "/v1/staking/validators").await;
    assert_eq!(status, StatusCode::OK);
    let validator = &validators["validators"][0];
    let owner = validator["owner_address"].as_str().unwrap().to_owned();

    let (status, found) = post(
        &router,
        "/v1/staking/positions",
        serde_json::json!({ "api_version": 1, "addresses": [owner.clone()] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let positions = found["positions"].as_array().unwrap();
    assert!(
        positions
            .iter()
            .any(|position| position["position_id"] == validator["self_bond_position_id"])
    );
    assert!(positions.iter().all(|position| {
        position["owner_address"] == owner.as_str() || position["reward_address"] == owner.as_str()
    }));

    assert!(positions.iter().all(|position| {
        position["state"] != "bonded" || position["cuts_until_withdrawable"].is_null()
    }));

    let (status, page) = post(
        &router,
        "/v1/staking/positions?limit=0",
        serde_json::json!({ "api_version": 1, "addresses": [owner.clone()] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(page["positions"].as_array().unwrap().len() <= 1);
    assert!(page["next_cursor"].is_null());

    let (status, _) = post(
        &router,
        "/v1/staking/positions?cursor=not-an-identifier",
        serde_json::json!({ "api_version": 1, "addresses": [owner.clone()] }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _) = post(
        &router,
        "/v1/staking/positions",
        serde_json::json!({ "api_version": 1, "addresses": vec![owner; 65] }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    drop(router);
    let _ = std::fs::remove_dir_all(&path);
}

#[tokio::test]
async fn an_address_sees_when_its_unbonding_stake_comes_back() {
    let (router, _, path) = api_with_cuts("api-unbonding", 1);
    let (_, validators) = get(&router, "/v1/staking/validators").await;
    let owner = validators["validators"][0]["owner_address"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, unbonding) = get(&router, &format!("/v1/address/{owner}/unbonding")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(unbonding["address"], owner.as_str());
    assert_eq!(unbonding["finalized_height"], 1);
    let interval = unbonding["target_cut_interval_millis"].as_u64().unwrap();
    let delay = unbonding["unbonding_delay_cuts"].as_u64().unwrap();
    assert!(interval > 0 && delay > 0);
    assert_eq!(unbonding["estimated_unbonding_millis"], delay * interval);
    assert_eq!(unbonding["unbonding"], "0");
    assert_eq!(unbonding["withdrawable"], "0");
    assert_eq!(unbonding["positions"], serde_json::json!([]));

    let (status, _) = get(&router, "/v1/address/not-an-address/unbonding").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    drop(router);
    let _ = std::fs::remove_dir_all(&path);
}
