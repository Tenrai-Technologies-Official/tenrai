use super::error::Failure;
use axum::{
    extract::{Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tenrai_auth::api_envelope::{
    HEADER_HEIGHT, HEADER_IDENTITY, HEADER_NONCE, HEADER_SIGNATURE, HEADER_VERSION,
};
use thiserror::Error;
use tower_http::cors::{AllowOrigin, CorsLayer};
use url::Url;

const MAX_BROWSER_ORIGINS: usize = 32;
const MAX_BROWSER_ORIGIN_BYTES: usize = 256;
const PREFLIGHT_CACHE: Duration = Duration::from_secs(600);

/// Web pages allowed to use the public API.
#[derive(Clone, Debug, Default)]
pub struct BrowserAccess {
    origins: Arc<BTreeMap<String, HeaderValue>>,
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum BrowserAccessError {
    #[error("browser origin lists may contain at most {MAX_BROWSER_ORIGINS} entries")]
    TooMany,
    #[error("browser origins must not use a wildcard")]
    Wildcard,
    #[error("browser origins must be no longer than {MAX_BROWSER_ORIGIN_BYTES} bytes")]
    TooLong,
    #[error("browser origins must be bare HTTP(S) origins")]
    Invalid,
}

impl BrowserAccess {
    pub fn from_origins(values: Vec<String>) -> Result<Self, BrowserAccessError> {
        if values.len() > MAX_BROWSER_ORIGINS {
            return Err(BrowserAccessError::TooMany);
        }
        let mut origins = BTreeMap::new();
        for value in values {
            let (origin, header) = parse_origin(&value)?;
            origins.insert(origin, header);
        }
        if origins.len() > MAX_BROWSER_ORIGINS {
            return Err(BrowserAccessError::TooMany);
        }
        Ok(Self {
            origins: Arc::new(origins),
        })
    }

    pub fn is_empty(&self) -> bool {
        self.origins.is_empty()
    }

    pub(crate) fn permits(&self, headers: &HeaderMap) -> bool {
        let mut values = headers.get_all(header::ORIGIN).iter();
        let Some(origin) = values.next() else {
            return true;
        };
        values.next().is_none()
            && origin
                .to_str()
                .is_ok_and(|value| self.origins.contains_key(value))
    }

    pub(crate) fn cors_layer(&self) -> CorsLayer {
        let layer = CorsLayer::new()
            .allow_methods([Method::GET, Method::POST])
            .allow_headers([
                header::ACCEPT,
                header::CONTENT_TYPE,
                HeaderName::from_static(HEADER_NONCE),
            ])
            .expose_headers([
                HeaderName::from_static(HEADER_VERSION),
                HeaderName::from_static(HEADER_IDENTITY),
                HeaderName::from_static(HEADER_NONCE),
                HeaderName::from_static(HEADER_HEIGHT),
                HeaderName::from_static(HEADER_SIGNATURE),
            ])
            .max_age(PREFLIGHT_CACHE);
        if self.origins.is_empty() {
            layer
        } else {
            layer.allow_origin(AllowOrigin::list(self.origins.values().cloned()))
        }
    }
}

pub(crate) async fn enforce(
    State(access): State<BrowserAccess>,
    request: Request,
    next: Next,
) -> Response {
    if !access.permits(request.headers()) {
        return Failure::forbidden("this browser origin may not use this node's API")
            .into_response();
    }
    next.run(request).await
}

/// Mining control serves local processes; a request from a web page carries an `Origin`.
pub(crate) async fn refuse_web_pages(request: Request, next: Next) -> Response {
    if request.headers().contains_key(header::ORIGIN) {
        return Failure::forbidden("mining control does not answer web pages").into_response();
    }
    next.run(request).await
}

fn parse_origin(value: &str) -> Result<(String, HeaderValue), BrowserAccessError> {
    if value == "*" {
        return Err(BrowserAccessError::Wildcard);
    }
    if value.len() > MAX_BROWSER_ORIGIN_BYTES {
        return Err(BrowserAccessError::TooLong);
    }
    if value.is_empty() {
        return Err(BrowserAccessError::Invalid);
    }
    let parsed = Url::parse(value).map_err(|_| BrowserAccessError::Invalid)?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(BrowserAccessError::Invalid);
    }
    let origin = parsed.origin().ascii_serialization();
    if origin == "null" {
        return Err(BrowserAccessError::Invalid);
    }
    let header = origin
        .parse::<HeaderValue>()
        .map_err(|_| BrowserAccessError::Invalid)?;
    Ok((origin, header))
}

#[cfg(test)]
#[path = "tests/browser_access.rs"]
mod tests;
