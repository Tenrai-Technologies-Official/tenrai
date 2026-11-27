use super::routes::api_routers;
use crate::api::{
    MAX_REQUEST_BYTES, PublicApi,
    landing::{Facts, page, rendered, with_host},
    socket::{
        MAX_CLIENT_FRAME_BYTES, MAX_IN_FLIGHT, MAX_SOCKET_RESPONSE_BYTES, REQUESTS_PER_SECOND,
    },
};
use crate::chain::api_limits::{LANE_WAIT, RpcLimits};
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::ConnectInfo,
    http::{HeaderMap, HeaderName, HeaderValue, Request, StatusCode, Uri, header},
    response::Response,
};
use std::net::SocketAddr;
use tenrai_auth::api_envelope::{
    HEADER_HEIGHT, HEADER_IDENTITY, HEADER_NONCE, HEADER_SIGNATURE, HEADER_VERSION,
};
use tenrai_client_api::{
    MAX_ADDRESS_BATCH, MAX_SOCKET_ADDRESSES, MAX_SOCKET_PATH_BYTES, MAX_SOCKET_SUBSCRIPTIONS,
    MAX_STATUS_BATCH, MAX_UTXO_MEMBERSHIP_PROOFS, MAX_WORK_CONFIRMATIONS,
};
use tenrai_primitives::params::{network::Ports, node::EVENT_REPLAY_WINDOW};
use tower::ServiceExt;

const IDENTITY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn facts(limits: RpcLimits, listed_origins: bool) -> Facts<'static> {
    Facts {
        identity: IDENTITY,
        address_prefix: "ttrai",
        limits,
        listed_origins,
    }
}

fn host(value: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::HOST, HeaderValue::from_str(value).unwrap());
    headers
}

fn shown(limits: RpcLimits, listed_origins: bool) -> String {
    rendered(
        &page(&facts(limits, listed_origins)),
        &Uri::from_static("/"),
        &host("192.0.2.7:28701"),
        r#"<p class="health">Synced</p>"#,
    )
}

fn limited() -> RpcLimits {
    RpcLimits {
        per_ip_requests_per_second: 20,
        per_ip_request_burst: 60,
        per_ip_stream_slots: 4,
        status_slots: 61,
        state_query_slots: 13,
        stake_query_slots: 3,
        proof_query_slots: 5,
        submit_slots: 7,
        event_stream_slots: 101,
        event_replay_slots: 9,
        transaction_status_stream_slots: 33,
        ..RpcLimits::default()
    }
}

#[test]
fn the_page_lists_the_node_routes_and_nothing_of_the_gateway() {
    let page = shown(RpcLimits::default(), false);
    for route in [
        "/v1/node/history-sync",
        "/v1/node/peers",
        "<code>/v1/transactions</code>",
        "/v1/proofs/utxos",
        "/v1/events",
        "/v1/transactions/{id}/status/stream",
        "mempool_transactions",
    ] {
        assert!(page.contains(route), "{route}");
    }
    for elsewhere in ["/v1/gateway/", "/v1/archive/", "/v1/mining/"] {
        assert!(!page.contains(elsewhere), "{elsewhere}");
    }
}

#[test]
fn the_limits_are_the_ones_this_node_runs_with() {
    let defaults = shown(RpcLimits::default(), false);
    assert!(defaults.contains("<td>1000 per second, bursting to 2000</td>"));
    assert!(defaults.contains("<td>32 at once</td>"));
    assert!(defaults.contains("<td>429</td>"));

    let open = shown(
        RpcLimits {
            per_ip_requests_per_second: 0,
            per_ip_stream_slots: 0,
            ..RpcLimits::default()
        },
        false,
    );
    assert_eq!(open.matches("<td>No limit</td>").count(), 2);
    assert!(!open.contains("<td>429</td>"));

    let page = shown(limited(), false);
    assert!(page.contains("<td>20 per second, bursting to 60</td>"));
    assert!(page.contains("<td>4 at once</td>"));
    assert!(page.contains("<td>429</td>"));
    for slots in [61, 13, 3, 5, 7, 101, 9, 33] {
        assert!(page.contains(&format!("<td>{slots}</td>")), "{slots}");
    }
    assert!(page.contains(&format!("up to {} seconds", LANE_WAIT.as_secs())));
}

#[test]
fn the_documented_protocol_limits_match_the_code() {
    let page = shown(RpcLimits::default(), false);
    for fact in [
        format!("Status of up to {MAX_STATUS_BATCH} transactions"),
        format!("up to {MAX_ADDRESS_BATCH} addresses"),
        format!("up to {MAX_UTXO_MEMBERSHIP_PROOFS} outputs"),
        format!("up to {MAX_WORK_CONFIRMATIONS};"),
        format!("{MAX_SOCKET_SUBSCRIPTIONS} subscriptions and {MAX_SOCKET_ADDRESSES} watched"),
        format!("{REQUESTS_PER_SECOND} requests per second with {MAX_IN_FLIGHT} at a time"),
        format!("paths up to {} KiB", MAX_SOCKET_PATH_BYTES / 1024),
        format!("messages up to {} KiB", MAX_CLIENT_FRAME_BYTES / 1024),
        format!("answers up to {} KiB", MAX_SOCKET_RESPONSE_BYTES / 1024),
        format!("body over {} KiB", MAX_REQUEST_BYTES / 1024),
        format!("<td>{} KiB</td>", MAX_REQUEST_BYTES / 1024),
    ] {
        assert!(page.contains(&fact), "{fact}");
    }
    assert_eq!(
        EVENT_REPLAY_WINDOW.as_secs(),
        3_600,
        "the page says one hour"
    );
}

#[test]
fn the_page_names_this_node_its_network_and_its_origin_rule() {
    let page = shown(RpcLimits::default(), false);
    assert!(page.contains(&format!("{HEADER_IDENTITY}: {IDENTITY}")));
    for name in [
        HEADER_NONCE,
        HEADER_HEIGHT,
        HEADER_SIGNATURE,
        HEADER_VERSION,
    ] {
        assert!(page.contains(name), "{name}");
    }
    assert!(page.contains("ttrai1qyq…7jvh"));
    assert_eq!(
        page.matches("trai1qyq").count(),
        page.matches("ttrai1qyq").count()
    );
    assert!(!page.contains("<td>403</td>"));
    assert!(shown(RpcLimits::default(), true).contains("<td>403</td>"));
}

#[test]
fn examples_use_the_host_the_browser_asked_for() {
    let page = page(&facts(RpcLimits::default(), false));
    let root = Uri::from_static("/");

    let lan = with_host(&page, &root, &host("192.0.2.7:28701"));
    assert!(lan.contains("API=http://192.0.2.7:28701"));
    assert!(lan.contains("new WebSocket(\"ws://192.0.2.7:28701/v1/ws\""));

    let mut forwarded = host("node.example.org");
    forwarded.insert("x-forwarded-proto", HeaderValue::from_static("https"));
    let proxied = with_host(&page, &root, &forwarded);
    assert!(proxied.contains("API=https://node.example.org"));
    assert!(proxied.contains("wss://node.example.org/v1/ws"));

    let authority = Uri::from_static("http://[::1]:28701/");
    assert!(with_host(&page, &authority, &HeaderMap::new()).contains("API=http://[::1]:28701"));

    for hostile in [
        "node.example\"><script>alert(1)</script>",
        "user@node.example",
        "",
    ] {
        let answer = with_host(&page, &root, &host(hostile));
        assert!(
            answer.contains(&format!("API={}", Ports::MAINNET.rpc_url())),
            "{hostile}"
        );
        assert_eq!(answer.matches("<script").count(), 1, "{hostile}");
    }
    let unnamed = with_host(&page, &root, &HeaderMap::new());
    assert!(unnamed.contains(&format!("API={}", Ports::MAINNET.rpc_url())));
}

#[test]
fn the_page_loads_only_its_own_files_and_embeds_no_code() {
    for (limits, listed_origins) in [(RpcLimits::default(), false), (limited(), true)] {
        let page = shown(limits, listed_origins).to_ascii_lowercase();
        assert!(!page.contains("<!--"), "every marker is filled");
        assert_eq!(page.matches("<script").count(), 1);
        assert!(page.contains("<script src=\"/theme.js?v="));
        assert!(page.contains("<link rel=\"stylesheet\" href=\"/landing.css?v="));
        for embedded in ["<style", " style=", " onclick=", "src=\"http", "@import"] {
            assert!(!page.contains(embedded), "{embedded}");
        }
        assert_eq!(
            page.matches("url(").count(),
            page.matches("url(\"/fonts/").count()
        );
        assert_eq!(
            page.matches("href=\"http").count(),
            page.matches("<a href=\"http").count()
        );
    }
}

async fn fetch(router: &Router, path: &str) -> Response {
    let mut request = Request::get(path)
        .header(header::HOST, "127.0.0.1:28701")
        .body(Body::empty())
        .unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40_001))));
    router.clone().oneshot(request).await.unwrap()
}

fn header_text(response: &Response, name: HeaderName) -> String {
    response
        .headers()
        .get(name)
        .map(|value| value.to_str().unwrap().to_owned())
        .unwrap_or_default()
}

#[tokio::test]
async fn the_node_serves_its_page_beside_the_data_routes() {
    let (router, _, _, path) =
        api_routers("api-landing", 1, RpcLimits::default(), PublicApi::default());

    let page = fetch(&router, "/").await;
    assert_eq!(page.status(), StatusCode::OK);
    assert!(header_text(&page, header::CONTENT_TYPE).starts_with("text/html"));
    let policy = header_text(&page, header::CONTENT_SECURITY_POLICY);
    assert!(
        policy.contains("script-src 'self'; style-src 'self'"),
        "{policy}"
    );
    assert!(!policy.contains("unsafe"), "{policy}");
    assert!(policy.contains("frame-ancestors 'none'"), "{policy}");
    assert!(policy.contains("manifest-src 'self'"), "{policy}");
    assert!(policy.contains("font-src 'self'"), "{policy}");
    assert_eq!(header_text(&page, header::CACHE_CONTROL), "no-store");
    assert_eq!(
        header_text(&page, header::X_CONTENT_TYPE_OPTIONS),
        "nosniff"
    );
    assert_eq!(header_text(&page, header::REFERRER_POLICY), "no-referrer");
    let body = to_bytes(page.into_body(), 1 << 20).await.unwrap();
    let body = String::from_utf8(body.to_vec()).unwrap();
    assert!(body.contains("API=http://127.0.0.1:28701"));
    assert!(body.contains(r#"<section class="health""#), "{body}");
    assert!(body.contains("Finalized cut"), "{body}");

    for (file, kind) in [
        ("/landing.css", "text/css; charset=utf-8"),
        ("/theme.js", "text/javascript; charset=utf-8"),
    ] {
        let answer = fetch(&router, file).await;
        assert_eq!(answer.status(), StatusCode::OK, "{file}");
        assert_eq!(header_text(&answer, header::CONTENT_TYPE), kind);
    }
    let logo = fetch(&router, "/tenrai-logo-white.png").await;
    assert_eq!(logo.status(), StatusCode::OK);
    assert_eq!(header_text(&logo, header::CONTENT_TYPE), "image/png");
    assert_eq!(
        header_text(&logo, header::CACHE_CONTROL),
        "public, max-age=86400"
    );
    assert_eq!(
        fetch(&router, "/favicon.ico").await.status(),
        StatusCode::OK
    );
    let manifest = fetch(&router, "/manifest.webmanifest").await;
    assert_eq!(
        header_text(&manifest, header::CONTENT_TYPE),
        "application/manifest+json"
    );
    for icon in [
        "/tenrai-logo-technologies-white.png",
        "/tenrai-icon-192.png",
        "/tenrai-icon-512.png",
        "/tenrai-apple-touch-icon.png",
    ] {
        assert_eq!(
            fetch(&router, icon).await.status(),
            StatusCode::OK,
            "{icon}"
        );
    }
    for font in [
        "/fonts/inter-latin.woff2",
        "/fonts/jetbrains-mono-latin.woff2",
    ] {
        let answer = fetch(&router, font).await;
        assert_eq!(answer.status(), StatusCode::OK, "{font}");
        assert_eq!(header_text(&answer, header::CONTENT_TYPE), "font/woff2");
        assert_eq!(
            header_text(&answer, header::CACHE_CONTROL),
            "public, max-age=86400"
        );
    }

    let data = fetch(&router, "/v1/chain/head").await;
    assert_eq!(data.status(), StatusCode::OK);
    assert_eq!(
        header_text(&data, header::CONTENT_SECURITY_POLICY),
        "default-src 'none'; frame-ancestors 'none'"
    );
    assert_eq!(header_text(&data, header::CACHE_CONTROL), "no-store");
    drop(router);
    let _ = std::fs::remove_dir_all(&path);
}

#[tokio::test]
async fn the_page_loads_its_fonts_while_web_pages_stay_off_the_api() {
    let (router, _, _, path) = api_routers(
        "api-landing-origin",
        1,
        RpcLimits::default(),
        PublicApi::default(),
    );
    let from_page = |path: &str| {
        let mut request = Request::get(path)
            .header(header::HOST, "127.0.0.1:28701")
            .header(header::ORIGIN, "http://127.0.0.1:28701")
            .body(Body::empty())
            .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40_002))));
        router.clone().oneshot(request)
    };
    let font = from_page("/fonts/inter-latin.woff2").await.unwrap();
    assert_eq!(font.status(), StatusCode::OK);
    let data = from_page("/v1/chain/head").await.unwrap();
    assert_eq!(data.status(), StatusCode::FORBIDDEN);
    drop(router);
    let _ = std::fs::remove_dir_all(&path);
}

#[tokio::test]
async fn an_operator_can_turn_the_page_off() {
    let (router, _, _, path) = api_routers(
        "api-landing-off",
        1,
        RpcLimits::default(),
        PublicApi {
            landing_page: false,
            ..PublicApi::default()
        },
    );
    for page in [
        "/",
        "/landing.css",
        "/theme.js",
        "/tenrai-logo-white.png",
        "/favicon.ico",
        "/fonts/inter-latin.woff2",
    ] {
        assert_eq!(
            fetch(&router, page).await.status(),
            StatusCode::NOT_FOUND,
            "{page}"
        );
    }
    assert_eq!(
        fetch(&router, "/v1/chain/head").await.status(),
        StatusCode::OK
    );
    drop(router);
    let _ = std::fs::remove_dir_all(&path);
}

#[tokio::test]
async fn the_page_counts_against_the_per_address_limit() {
    let (router, _, _, path) = api_routers(
        "api-landing-limit",
        1,
        RpcLimits {
            per_ip_requests_per_second: 1,
            per_ip_request_burst: 1,
            ..RpcLimits::default()
        },
        PublicApi::default(),
    );
    assert_eq!(fetch(&router, "/").await.status(), StatusCode::OK);
    assert_eq!(
        fetch(&router, "/").await.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    drop(router);
    let _ = std::fs::remove_dir_all(&path);
}
