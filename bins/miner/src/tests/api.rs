use super::*;
use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use serde_json::Value;
use std::time::Duration;
use tenrai_mining::{TenQMode, console::Finds};
use tower::ServiceExt;

fn stats() -> Arc<Stats> {
    let stats = Arc::new(Stats::new(
        vec![("GPU0 Test".into(), None, true)],
        Finds::Shares,
        TenQMode::Full,
    ));
    stats.store(stats.measure(Duration::from_secs(5), true));
    stats
}

async fn get(app: &Router, path: &str) -> axum::response::Response {
    app.clone()
        .oneshot(Request::get(path).body(Body::empty()).unwrap())
        .await
        .unwrap()
}

#[tokio::test]
async fn statistics_are_served_for_hiveos_and_other_tools() {
    let app = router(stats(), false);
    let response = get(&app, "/v1/stats").await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    let snapshot: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(snapshot["algorithm"], "tenq");
    assert_eq!(snapshot["tenq_mode"], "full");
    assert_eq!(snapshot["devices"][0]["name"], "GPU0 Test");
    for field in [
        "hashrate",
        "hashrate_15m",
        "accepted",
        "rejected",
        "uptime_seconds",
    ] {
        assert!(snapshot.get(field).is_some(), "{field}");
    }
    assert_eq!(get(&app, "/").await.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_dashboard_is_served_only_when_asked_for() {
    let app = router(stats(), true);
    let page = get(&app, "/").await;
    assert_eq!(page.status(), StatusCode::OK);
    assert!(
        page.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .starts_with("default-src 'self'")
    );
    for path in [
        "/app.js",
        "/common.js",
        "/qr.js",
        "/theme.js",
        "/dashboard.css",
        "/tenrai-logo-white.png",
        "/tenrai-logo-technologies-white.png",
        "/manifest.webmanifest",
        "/tenrai-icon-192.png",
        "/tenrai-icon-512.png",
        "/tenrai-apple-touch-icon.png",
        "/fonts/inter-latin.woff2",
        "/fonts/jetbrains-mono-latin.woff2",
    ] {
        assert_eq!(get(&app, path).await.status(), StatusCode::OK, "{path}");
    }
    let font = get(&app, "/fonts/inter-latin.woff2").await;
    assert_eq!(font.headers()[header::CONTENT_TYPE], "font/woff2");
    assert_eq!(
        font.headers()[header::CACHE_CONTROL],
        "public, max-age=86400"
    );
    assert_eq!(
        get(&app, "/").await.headers()[header::CACHE_CONTROL],
        "no-store"
    );
    assert!(!DASHBOARD.page.contains("<script>") && !DASHBOARD.page.contains("style="));
}

#[tokio::test]
async fn the_charts_get_the_hashrate_once_a_minute() {
    let app = router(stats(), false);
    let response = get(&app, "/v1/history").await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    let history: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(history["step_seconds"], 60);
    assert_eq!(history["times"].as_array().unwrap().len(), 1);
    assert!(history["series"]["hashrate"][0].is_number());
    assert_eq!(history["series"]["network_difficulty"][0], Value::Null);
}
