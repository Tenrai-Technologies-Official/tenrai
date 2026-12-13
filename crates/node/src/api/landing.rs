use super::{live, state::ApiState};
use crate::chain::api_limits::{LANE_WAIT, RpcLimits};
use axum::{
    Router,
    http::{HeaderMap, Uri, header},
    response::{Html, IntoResponse, Response},
    routing::get,
};
use std::sync::Arc;
use tenrai_primitives::params::network::Ports;

const TEMPLATE: &str = include_str!("landing/index.html");
const STYLE: &str = include_str!("landing/style.css");
const THEME: &str = include_str!("../../../mining/dashboard/theme.js");
const LOGO: &[u8] = include_bytes!("../../../mining/dashboard/tenrai-logo-white.png");
const LOGO_TECHNOLOGIES: &[u8] =
    include_bytes!("../../../mining/dashboard/tenrai-logo-technologies-white.png");
const ICON: &[u8] = include_bytes!("../../../mining/dashboard/favicon.ico");
const ICON_192: &[u8] = include_bytes!("../../../mining/dashboard/tenrai-icon-192.png");
const ICON_512: &[u8] = include_bytes!("../../../mining/dashboard/tenrai-icon-512.png");
const TOUCH_ICON: &[u8] = include_bytes!("../../../mining/dashboard/tenrai-apple-touch-icon.png");
const SANS: &[u8] = include_bytes!("../../../mining/dashboard/fonts/inter-latin.woff2");
const MONO: &[u8] = include_bytes!("../../../mining/dashboard/fonts/jetbrains-mono-latin.woff2");
const MANIFEST: &str = include_str!("landing/manifest.webmanifest");
const PAGE_POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; \
                           font-src 'self'; manifest-src 'self'; base-uri 'none'; \
                           form-action 'none'; frame-ancestors 'none'";
const ASSET_CACHE: &str = "public, max-age=86400";
const MAX_HOST_BYTES: usize = 255;

pub(crate) struct Facts<'a> {
    pub(crate) identity: &'a str,
    pub(crate) address_prefix: &'a str,
    pub(crate) limits: RpcLimits,
    pub(crate) listed_origins: bool,
}

/// The overview a browser gets at `/`, with the node's own routes and limits.
#[derive(Clone)]
pub(crate) struct LandingPage(Arc<str>);

impl LandingPage {
    pub(crate) fn new(facts: &Facts<'_>) -> Self {
        Self(page(facts).into())
    }

    pub(crate) fn routes(self, state: ApiState) -> Router {
        Router::new()
            .route(
                "/",
                get(move |uri: Uri, headers: HeaderMap| {
                    let page = Arc::clone(&self.0);
                    let health = health(&state);
                    async move { answer(&page, &uri, &headers, &health) }
                }),
            )
            .route(
                "/landing.css",
                get(|| async { asset("text/css; charset=utf-8", STYLE.as_bytes()) }),
            )
            .route(
                "/theme.js",
                get(|| async { asset("text/javascript; charset=utf-8", THEME.as_bytes()) }),
            )
            .route(
                "/tenrai-logo-white.png",
                get(|| async { asset("image/png", LOGO) }),
            )
            .route(
                "/tenrai-logo-technologies-white.png",
                get(|| async { asset("image/png", LOGO_TECHNOLOGIES) }),
            )
            .route(
                "/favicon.ico",
                get(|| async { asset("image/x-icon", ICON) }),
            )
            .route(
                "/manifest.webmanifest",
                get(|| async { asset("application/manifest+json", MANIFEST.as_bytes()) }),
            )
            .route(
                "/tenrai-icon-192.png",
                get(|| async { asset("image/png", ICON_192) }),
            )
            .route(
                "/tenrai-icon-512.png",
                get(|| async { asset("image/png", ICON_512) }),
            )
            .route(
                "/tenrai-apple-touch-icon.png",
                get(|| async { asset("image/png", TOUCH_ICON) }),
            )
            .route(
                "/fonts/inter-latin.woff2",
                get(|| async { asset("font/woff2", SANS) }),
            )
            .route(
                "/fonts/jetbrains-mono-latin.woff2",
                get(|| async { asset("font/woff2", MONO) }),
            )
    }
}

pub(crate) fn page(facts: &Facts<'_>) -> String {
    let limits = facts.limits;
    let per_ip = limits.per_ip_requests_per_second > 0 || limits.per_ip_stream_slots > 0;
    let page = block(TEMPLATE, "origins", facts.listed_origins);
    let page = block(&page, "per_ip", per_ip);
    let values = [
        ("identity", facts.identity.to_owned()),
        ("prefix", facts.address_prefix.to_owned()),
        ("requests", requests(limits)),
        ("sockets", sockets(limits)),
        ("status_slots", limits.status_slots.to_string()),
        ("state_query_slots", limits.state_query_slots.to_string()),
        ("stake_query_slots", limits.stake_query_slots.to_string()),
        ("proof_query_slots", limits.proof_query_slots.to_string()),
        ("submit_slots", limits.submit_slots.to_string()),
        ("event_stream_slots", limits.event_stream_slots.to_string()),
        ("event_replay_slots", limits.event_replay_slots.to_string()),
        (
            "transaction_status_stream_slots",
            limits.transaction_status_stream_slots.to_string(),
        ),
        ("lane_wait", LANE_WAIT.as_secs().to_string()),
        ("style", version(STYLE.as_bytes())),
        ("script", version(THEME.as_bytes())),
    ];
    values.iter().fold(page, |page, (name, value)| {
        page.replace(&format!("<!--@{name}-->"), value)
    })
}

pub(crate) fn with_host(page: &str, uri: &Uri, headers: &HeaderMap) -> String {
    let (api, socket) = base_urls(uri, headers);
    page.replace("<!--@api-->", &api)
        .replace("<!--@socket-->", &socket)
}

pub(crate) fn rendered(page: &str, uri: &Uri, headers: &HeaderMap, health: &str) -> String {
    with_host(page, uri, headers).replace("<!--@health-->", health)
}

fn answer(page: &str, uri: &Uri, headers: &HeaderMap, health: &str) -> Response {
    (
        [
            (header::CONTENT_SECURITY_POLICY, PAGE_POLICY),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        Html(rendered(page, uri, headers, health)),
    )
        .into_response()
}

fn health(state: &ApiState) -> String {
    let Ok(snapshot) = state.snapshot() else {
        return tiles(&[("Status", "Unavailable".to_owned(), Some(false))]);
    };
    let sync = live::sync_status(&state.node, snapshot.head.height());
    let rates = state.feed.rates();
    let window = |seconds| {
        rates
            .windows
            .iter()
            .find(|window| window.seconds == seconds)
    };
    let stalled = window(60).is_some_and(|window| window.cuts_per_second == 0.0);
    let status = if !sync.synced && sync.behind_by == 0 && sync.peers > 0 {
        "Catching up".to_owned()
    } else if !sync.synced {
        format!("Syncing, {} behind", grouped(sync.behind_by))
    } else if stalled {
        "Stalled".to_owned()
    } else {
        "Healthy".to_owned()
    };
    let recent = window(30);
    tiles(&[
        ("Status", status, Some(sync.synced && !stalled)),
        ("Finalized cut", grouped(sync.finalized_height), None),
        (
            "Cut every",
            rates
                .average_cut_interval_millis
                .map_or("-".to_owned(), |millis| format!("{:.2} s", millis / 1000.0)),
            None,
        ),
        (
            "Blocks/s",
            recent.map_or("-".to_owned(), |window| {
                format!("{:.1}", window.registered_blocks_per_second)
            }),
            None,
        ),
        (
            "Tx/s",
            recent.map_or("-".to_owned(), |window| {
                format!("{:.1}", window.transactions_per_second)
            }),
            None,
        ),
        ("Hashrate", hashrate(rates.network_hashes_per_second), None),
        ("Peers", sync.peers.to_string(), None),
    ])
}

fn hashrate(value: f64) -> String {
    let units = ["H/s", "kH/s", "MH/s", "GH/s", "TH/s", "PH/s", "EH/s"];
    let mut value = value.max(0.0);
    let mut unit = 0;
    while value >= 1000.0 && unit < units.len() - 1 {
        value /= 1000.0;
        unit += 1;
    }
    format!("{value:.2} {}", units[unit])
}

fn tiles(items: &[(&str, String, Option<bool>)]) -> String {
    let mut html = String::from(r#"<section class="health" aria-label="Health">"#);
    for (label, value, state) in items {
        let state = match state {
            Some(true) => r#" data-state="ok""#,
            Some(false) => r#" data-state="off""#,
            None => "",
        };
        html.push_str(&format!(
            r#"<div class="health__item"><p class="health__k">{label}</p><p class="health__v"{state}>{value}</p></div>"#
        ));
    }
    html.push_str("</section>");
    html
}

pub(crate) fn version(body: &[u8]) -> String {
    let hash = body.iter().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3)
    });
    format!("{hash:016x}")
}

fn grouped(value: u64) -> String {
    let digits = value.to_string();
    let mut text = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            text.push(',');
        }
        text.push(digit);
    }
    text
}

fn requests(limits: RpcLimits) -> String {
    match limits.per_ip_requests_per_second {
        0 => "No limit".to_owned(),
        rate => format!(
            "{rate} per second, bursting to {}",
            limits.per_ip_request_burst
        ),
    }
}

fn sockets(limits: RpcLimits) -> String {
    match limits.per_ip_stream_slots {
        0 => "No limit".to_owned(),
        slots => format!("{slots} at once"),
    }
}

/// The examples use the host the browser asked for, unless it holds more than host characters.
fn base_urls(uri: &Uri, headers: &HeaderMap) -> (String, String) {
    let host = uri
        .authority()
        .map(|authority| authority.as_str())
        .or_else(|| headers.get(header::HOST)?.to_str().ok())
        .filter(|host| is_host(host));
    let Some(host) = host else {
        let api = Ports::MAINNET.rpc_url();
        let socket = api.replacen("http", "ws", 1);
        return (api, socket);
    };
    let secure = headers
        .get("x-forwarded-proto")
        .is_some_and(|scheme| scheme.as_bytes().eq_ignore_ascii_case(b"https"));
    let (http, ws) = if secure {
        ("https", "wss")
    } else {
        ("http", "ws")
    };
    (format!("{http}://{host}"), format!("{ws}://{host}"))
}

fn is_host(host: &str) -> bool {
    (1..=MAX_HOST_BYTES).contains(&host.len())
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-:[]".contains(&byte))
}

/// Keeps or drops every `<!--#name-->…<!--/name-->` part of the template.
fn block(page: &str, name: &str, shown: bool) -> String {
    let open = format!("<!--#{name}-->");
    let close = format!("<!--/{name}-->");
    let mut kept = String::with_capacity(page.len());
    let mut rest = page;
    while let Some(start) = rest.find(&open) {
        kept.push_str(&rest[..start]);
        let inner = &rest[start + open.len()..];
        let end = inner.find(&close).expect("every landing block is closed");
        if shown {
            kept.push_str(&inner[..end]);
        }
        rest = &inner[end + close.len()..];
    }
    kept.push_str(rest);
    kept
}

fn asset(mime: &'static str, body: &'static [u8]) -> Response {
    (
        [
            (header::CONTENT_TYPE, mime),
            (header::CACHE_CONTROL, ASSET_CACHE),
        ],
        body,
    )
        .into_response()
}
