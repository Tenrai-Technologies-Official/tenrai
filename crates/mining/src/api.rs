use axum::{
    Json, Router,
    http::{HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use std::{io, net::SocketAddr, time::Duration};
use tokio::net::TcpListener;
use tower_http::{
    cors::{Any, CorsLayer},
    timeout::TimeoutLayer,
};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const STYLE: &[u8] = concat!(
    include_str!("../dashboard/styles/base.css"),
    "\n",
    include_str!("../dashboard/styles/layout.css"),
    "\n",
    include_str!("../dashboard/styles/components.css"),
    "\n",
    include_str!("../dashboard/styles/responsive.css"),
)
.as_bytes();
const COMMON: &[u8] = include_bytes!("../dashboard/common.js");
const QR: &[u8] = include_bytes!("../dashboard/qr.js");
const THEME: &[u8] = include_bytes!("../dashboard/theme.js");
const LOGO: &[u8] = include_bytes!("../dashboard/tenrai-logo-white.png");
const LOGO_TECHNOLOGIES: &[u8] = include_bytes!("../dashboard/tenrai-logo-technologies-white.png");
const ICON: &[u8] = include_bytes!("../dashboard/favicon.ico");
const ICON_192: &[u8] = include_bytes!("../dashboard/tenrai-icon-192.png");
const ICON_512: &[u8] = include_bytes!("../dashboard/tenrai-icon-512.png");
const TOUCH_ICON: &[u8] = include_bytes!("../dashboard/tenrai-apple-touch-icon.png");
const SANS: &[u8] = include_bytes!("../dashboard/fonts/inter-latin.woff2");
const MONO: &[u8] = include_bytes!("../dashboard/fonts/jetbrains-mono-latin.woff2");
const FONT_CACHE: &str = "public, max-age=86400";
const POLICY: &str = "default-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

/// Dashboard assets specific to one binary.
#[derive(Clone, Copy)]
pub struct Dashboard {
    pub page: &'static str,
    pub script: &'static str,
    pub manifest: &'static str,
}

/// Adds the dashboard, cross-origin reads, a request timeout and the hardening headers.
pub fn finish(routes: Router, dashboard: Option<Dashboard>) -> Router {
    let mut app = routes;
    if let Some(Dashboard {
        page,
        script,
        manifest,
    }) = dashboard
    {
        app = app
            .route(
                "/",
                get(move || asset("text/html; charset=utf-8", page.as_bytes())),
            )
            .route(
                "/app.js",
                get(move || asset("text/javascript; charset=utf-8", script.as_bytes())),
            )
            .route(
                "/common.js",
                get(|| asset("text/javascript; charset=utf-8", COMMON)),
            )
            .route(
                "/qr.js",
                get(|| asset("text/javascript; charset=utf-8", QR)),
            )
            .route(
                "/theme.js",
                get(|| asset("text/javascript; charset=utf-8", THEME)),
            )
            .route(
                "/dashboard.css",
                get(|| asset("text/css; charset=utf-8", STYLE)),
            )
            .route(
                "/manifest.webmanifest",
                get(move || asset("application/manifest+json", manifest.as_bytes())),
            )
            .route("/tenrai-logo-white.png", get(|| asset("image/png", LOGO)))
            .route(
                "/tenrai-logo-technologies-white.png",
                get(|| asset("image/png", LOGO_TECHNOLOGIES)),
            )
            .route("/favicon.ico", get(|| asset("image/x-icon", ICON)))
            .route("/tenrai-icon-192.png", get(|| asset("image/png", ICON_192)))
            .route("/tenrai-icon-512.png", get(|| asset("image/png", ICON_512)))
            .route(
                "/tenrai-apple-touch-icon.png",
                get(|| asset("image/png", TOUCH_ICON)),
            )
            .route("/fonts/inter-latin.woff2", get(|| font(SANS)))
            .route("/fonts/jetbrains-mono-latin.woff2", get(|| font(MONO)));
    }
    app.layer(
        CorsLayer::new()
            .allow_origin(Any)
            .allow_methods([Method::GET]),
    )
    .layer(TimeoutLayer::with_status_code(
        StatusCode::REQUEST_TIMEOUT,
        REQUEST_TIMEOUT,
    ))
    .layer(axum::middleware::map_response(json_errors))
    .layer(axum::middleware::map_response(harden))
}

pub async fn serve(bind: SocketAddr, app: Router) -> io::Result<SocketAddr> {
    let listener = TcpListener::bind(bind).await?;
    let address = listener.local_addr()?;
    tokio::spawn(async move {
        if let Err(error) = axum::serve(listener, app).await {
            tracing::warn!("the statistics server stopped: {error}");
        }
    });
    Ok(address)
}

async fn asset(content_type: &'static str, body: &'static [u8]) -> Response {
    ([(header::CONTENT_TYPE, content_type)], body).into_response()
}

async fn font(body: &'static [u8]) -> Response {
    (
        [
            (header::CONTENT_TYPE, "font/woff2"),
            (header::CACHE_CONTROL, FONT_CACHE),
        ],
        body,
    )
        .into_response()
}

/// Refusals without a body get a short JSON reason.
async fn json_errors(response: Response) -> Response {
    let status = response.status();
    let json = response
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|kind| kind.as_bytes().starts_with(b"application/json"));
    if json || !(status.is_client_error() || status.is_server_error()) {
        return response;
    }
    let reason = match status {
        StatusCode::NOT_FOUND => "not found",
        StatusCode::METHOD_NOT_ALLOWED => "this route takes another method",
        StatusCode::REQUEST_TIMEOUT => "the request took too long",
        StatusCode::SERVICE_UNAVAILABLE => "not available yet",
        _ => "the request does not fit this route",
    };
    (status, Json(serde_json::json!({ "error": reason }))).into_response()
}

async fn harden(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers
        .entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    for (name, value) in [
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::CONTENT_SECURITY_POLICY, POLICY),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

#[cfg(test)]
#[path = "tests/api.rs"]
mod tests;
