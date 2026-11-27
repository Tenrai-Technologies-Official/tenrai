use super::*;
use crate::{
    bans::Bans,
    clients::ClientLimits,
    stats::{BridgeInfo, ListenerInfo, Share},
};
use axum::{
    body::{Body, to_bytes},
    http::{Request, header},
    response::Response,
};
use serde_json::Value;
use tenrai_mining::stratum::{Protocol, ShareDifficulty};
use tower::ServiceExt;

const ADDRESS: &str =
    "dtrai1qyq3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygs45vp8k";

fn state() -> ApiState {
    let stats = Arc::new(Stats::new(BridgeInfo {
        network: "development".into(),
        chain_id: "ab".repeat(48),
        listeners: vec![ListenerInfo {
            port: 28720,
            tls: false,
            protocol: "v1",
            web: false,
        }],
        password: false,
        tag: None,
        start_difficulty: 65_536.0,
        min_difficulty: 1.0,
        max_difficulty: None,
        share_interval: 20,
    }));
    let admission = ClientAdmission::new(
        ClientLimits {
            total: 8,
            per_ip: 4,
        },
        &ShareDifficulty::from_u64(20),
    )
    .unwrap();
    ApiState {
        stats,
        admission,
        bans: Arc::new(Bans::new(None)),
        explorer: Some("https://explorer.example/".into()),
    }
}

async fn get(app: &Router, path: &str) -> (StatusCode, Response) {
    let response = app
        .clone()
        .oneshot(Request::get(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    (response.status(), response)
}

async fn json(response: Response) -> Value {
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn the_dashboard_is_a_static_page_with_a_strict_policy() {
    let app = router(state(), true);
    let (status, page) = get(&app, "/").await;
    assert_eq!(status, StatusCode::OK);
    let headers = page.headers();
    assert!(
        headers[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    assert!(
        headers[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .starts_with("default-src 'self'")
    );
    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    for path in [
        "/app.js",
        "/common.js",
        "/qr.js",
        "/theme.js",
        "/dashboard.css",
        "/tenrai-logo-white.png",
        "/tenrai-logo-technologies-white.png",
        "/favicon.ico",
        "/manifest.webmanifest",
        "/tenrai-icon-192.png",
        "/tenrai-icon-512.png",
        "/tenrai-apple-touch-icon.png",
        "/fonts/inter-latin.woff2",
        "/fonts/jetbrains-mono-latin.woff2",
    ] {
        assert_eq!(get(&app, path).await.0, StatusCode::OK, "{path}");
    }
    assert!(!DASHBOARD.page.contains("<script>") && !DASHBOARD.page.contains("style="));
}

#[tokio::test]
async fn without_the_dashboard_only_statistics_are_served() {
    let app = router(state(), false);
    assert_eq!(get(&app, "/").await.0, StatusCode::NOT_FOUND);
    let (status, response) = get(&app, "/v1/stats").await;
    assert_eq!(status, StatusCode::OK);
    let summary = json(response).await;
    assert_eq!(summary["network"], "development");
    assert_eq!(summary["stratum"]["listeners"][0]["port"], 28720);
    assert_eq!(summary["stratum"]["listeners"][0]["protocol"], "v1");
    assert_eq!(summary["protocols"][0]["protocol"], "v1");
    assert_eq!(summary["protocols"].as_array().unwrap().len(), 1);
    assert_eq!(summary["explorer"], "https://explorer.example/");
}

#[tokio::test]
async fn a_miner_is_looked_up_by_a_plain_address() {
    let state = state();
    let login = format!("{ADDRESS}.rig1");
    state
        .stats
        .connected(&login, ADDRESS, "rig1", "tenrai-miner/0.1.0", Protocol::V2);
    state.stats.share(
        &login,
        Protocol::V2,
        Share::Valid(ShareDifficulty::from_u64(600)),
    );
    let app = router(state, false);

    let (status, response) = get(&app, &format!("/v1/miners/{ADDRESS}")).await;
    assert_eq!(status, StatusCode::OK);
    let miner = json(response).await;
    assert_eq!(miner["workers"][0]["worker"], "rig1");
    assert_eq!(miner["workers"][0]["protocol"], "v2");
    assert_eq!(miner["workers"][0]["shares"]["valid"], 1);

    assert_eq!(
        get(&app, "/v1/miners/dtrai1unknown").await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get(&app, "/v1/miners/%3Cscript%3E").await.0,
        StatusCode::BAD_REQUEST
    );
    let (_, workers) = get(&app, "/v1/workers").await;
    assert_eq!(
        json(workers).await["workers"][0]["agent"],
        "tenrai-miner/0.1.0"
    );
}

#[tokio::test]
async fn an_address_gets_its_verification_words() {
    let app = router(state(), false);
    let (status, response) = get(&app, &format!("/v1/address/{ADDRESS}/words")).await;
    assert_eq!(status, StatusCode::OK);
    let found = json(response).await;
    assert_eq!(found["address"], ADDRESS);
    assert_eq!(
        found["verification_words"],
        tenrai_mining::verification_words(ADDRESS).unwrap()
    );
    let long = "q".repeat(200);
    for bad in ["dtrai1unknown", "%3Cscript%3E", long.as_str()] {
        assert_eq!(
            get(&app, &format!("/v1/address/{bad}/words")).await.0,
            StatusCode::BAD_REQUEST,
            "{bad}"
        );
    }
}

#[tokio::test]
async fn the_block_list_is_capped() {
    let app = router(state(), false);
    let (status, response) = get(&app, "/v1/blocks?limit=100000").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json(response).await["blocks"], serde_json::json!([]));
    assert_eq!(
        get(&app, "/v1/blocks?limit=many").await.0,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn the_charts_get_a_point_a_minute() {
    let state = state();
    state.stats.chart();
    let app = router(state, false);
    let (status, response) = get(&app, "/v1/history").await;
    assert_eq!(status, StatusCode::OK);
    let history = json(response).await;
    assert_eq!(history["step_seconds"], 60);
    assert_eq!(history["times"].as_array().unwrap().len(), 1);
    assert_eq!(history["series"]["hashrate"], serde_json::json!([0.0]));
    assert_eq!(
        history["series"]["network_hashrate"],
        serde_json::json!([null])
    );
}

#[tokio::test]
async fn each_address_gets_its_own_chart() {
    let state = state();
    let login = format!("{ADDRESS}.rig1");
    state
        .stats
        .connected(&login, ADDRESS, "rig1", "tenrai-miner/0.1.0", Protocol::V1);
    state.stats.chart();
    let app = router(state, false);
    let (status, response) = get(&app, &format!("/v1/miners/{ADDRESS}/history")).await;
    assert_eq!(status, StatusCode::OK);
    let history = json(response).await;
    assert_eq!(history["times"].as_array().unwrap().len(), 1);
    assert_eq!(history["series"]["hashrate"], serde_json::json!([0.0]));
    assert_eq!(
        get(&app, "/v1/miners/dtrai1unknown/history").await.0,
        StatusCode::NOT_FOUND
    );
}
