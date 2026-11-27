use super::{
    error::Failure,
    feed::Feed,
    request_limit::{StreamLease, StreamLimiter},
};
use axum::{
    body::{Body, Bytes, HttpBody, to_bytes},
    extract::{ConnectInfo, DefaultBodyLimit, FromRequest, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::{sync::Arc, time::Duration};
use tenrai_auth::api_envelope::{
    ENVELOPE_VERSION, HEADER_HEIGHT, HEADER_IDENTITY, HEADER_NONCE, HEADER_SIGNATURE,
    HEADER_VERSION, REQUEST_NONCE_BYTES, ResponseEnvelope, ResponseSigner, body_digest,
};
use tenrai_client_api::MAX_SIGNED_RESPONSE_BYTES;
use tenrai_primitives::Hash384;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;

const MAX_REQUEST_BODY_BYTES: usize = 128 * 1024;
/// A private statement carries a proof of about a megabyte, twice that as hexadecimal.
pub(crate) const MAX_PRIVATE_REQUEST_BODY_BYTES: usize = 3 << 20;
const REQUEST_BODY_DEADLINE: Duration = Duration::from_secs(30);
const SIGNING_SLOTS: usize = 16;

/// Everything a response signature binds besides the request and response themselves.
#[derive(Clone)]
pub(crate) struct Signing {
    signer: Arc<ResponseSigner>,
    chain_id: Hash384,
    feed: Arc<Feed>,
    slots: Arc<Semaphore>,
    request_bodies: RequestBodyBudget,
}

impl Signing {
    pub(crate) fn new(signer: Arc<ResponseSigner>, chain_id: Hash384, feed: Arc<Feed>) -> Self {
        Self {
            signer,
            chain_id,
            feed,
            slots: Arc::new(Semaphore::new(SIGNING_SLOTS)),
            request_bodies: RequestBodyBudget::new(),
        }
    }

    pub(super) fn request_body_budget(&self) -> RequestBodyBudget {
        self.request_bodies.clone()
    }

    /// Request bodies of its own, so public uploads cannot take those of the mining listener.
    pub(super) fn with_own_request_bodies(&self) -> Self {
        Self {
            request_bodies: RequestBodyBudget::new(),
            ..self.clone()
        }
    }
}

/// Bounds incoming body time and signs with ML-DSA-65 when the request carries a nonce.
pub(crate) async fn sign_responses(
    State(signing): State<Signing>,
    request: Request,
    next: Next,
) -> Response {
    sign_with_body_limit(signing, request, next, MAX_REQUEST_BODY_BYTES).await
}

/// [`sign_responses`] for the routes that take one private statement.
pub(crate) async fn sign_private_responses(
    State(signing): State<Signing>,
    request: Request,
    next: Next,
) -> Response {
    sign_with_body_limit(signing, request, next, MAX_PRIVATE_REQUEST_BODY_BYTES).await
}

async fn sign_with_body_limit(
    signing: Signing,
    request: Request,
    next: Next,
    body_limit: usize,
) -> Response {
    // Upgrades keep their streaming response, even if they carry a nonce.
    let nonce = (!request.headers().contains_key(header::UPGRADE))
        .then(|| requested_nonce(request.headers()))
        .flatten();
    let (parts, request_body) =
        match collect_request(request, body_limit, &signing.request_bodies).await {
            Ok(collected) => collected,
            Err(failure) => return failure.into_response(),
        };
    let body_lease = parts.extensions.get::<BodyLease>().cloned();
    ACTIVE_REQUEST
        .scope(
            body_lease,
            sign_collected(signing, parts, request_body, nonce, next),
        )
        .await
}

async fn sign_collected(
    signing: Signing,
    parts: axum::http::request::Parts,
    request_body: Bytes,
    nonce: Option<[u8; REQUEST_NONCE_BYTES]>,
    next: Next,
) -> Response {
    let Some(nonce) = nonce else {
        // Pass unsigned streams and WebSocket upgrades through without buffering.
        return next
            .run(Request::from_parts(parts, Body::from(request_body)))
            .await;
    };
    let Ok(permit) = Arc::clone(&signing.slots).try_acquire_owned() else {
        return Failure::busy().into_response();
    };
    let method = parts.method.as_str().to_owned();
    let target = parts.uri.path_and_query().map_or_else(
        || parts.uri.path().to_owned(),
        |target| target.as_str().to_owned(),
    );
    let request_digest = body_digest(&request_body);
    let response = next
        .run(Request::from_parts(parts, Body::from(request_body)))
        .await;
    let (mut parts, body) = response.into_parts();
    let Ok(response_body) = to_bytes(body, MAX_SIGNED_RESPONSE_BYTES).await else {
        return Failure::internal().into_response();
    };
    let tip_height = signing
        .feed
        .snapshot()
        .map_or(0, |snapshot| snapshot.head.height());
    let status = parts.status.as_u16();
    let response_digest = body_digest(&response_body);
    let signer = Arc::clone(&signing.signer);
    let chain_id = signing.chain_id;
    let response_lease = super::bulk_response::work_lease();
    let body_lease = request_work_lease();
    let signed = tokio::task::spawn_blocking(move || {
        let _response_lease = response_lease;
        let _body_lease = body_lease;
        let _permit = permit;
        signer.sign(&ResponseEnvelope {
            chain_id,
            method: &method,
            target: &target,
            request_digest,
            status,
            response_digest,
            identity: *signer.identity(),
            nonce,
            tip_height,
        })
    })
    .await;
    let Ok(Ok(signature)) = signed else {
        return Failure::internal().into_response();
    };
    let headers = &mut parts.headers;
    insert(
        headers,
        HEADER_IDENTITY,
        hex::encode(signing.signer.identity()),
    );
    insert(headers, HEADER_NONCE, hex::encode(nonce));
    insert(headers, HEADER_HEIGHT, tip_height.to_string());
    insert(headers, HEADER_SIGNATURE, hex::encode(signature));
    insert(headers, HEADER_VERSION, ENVELOPE_VERSION.to_string());
    Response::from_parts(parts, Body::from(response_body))
}

/// The same network-body bound is used before scarce response admission and by signing.
/// A proof's signer receives only the already collected, bounded in-memory body.
pub(super) async fn collect_request(
    request: Request,
    body_limit: usize,
    budget: &RequestBodyBudget,
) -> Result<(axum::http::request::Parts, Bytes), RequestBodyFailure> {
    let (mut parts, body) = request.into_parts();
    if let Some(collected) = parts.extensions.remove::<CollectedBody>() {
        if collected.0.len() > body_limit {
            return Err(RequestBodyFailure::Rejected(StatusCode::PAYLOAD_TOO_LARGE));
        }
        return Ok((parts, collected.0));
    }
    if !body.is_end_stream() {
        let peer = parts
            .extensions
            .get::<ConnectInfo<std::net::SocketAddr>>()
            .map(|peer| peer.0.ip());
        parts.extensions.insert(budget.acquire(peer)?);
    }
    let mut collection = Request::new(body);
    DefaultBodyLimit::max(body_limit).apply(&mut collection);
    let bytes = match timeout(REQUEST_BODY_DEADLINE, Bytes::from_request(collection, &())).await {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(rejection)) => return Err(RequestBodyFailure::Rejected(rejection.status())),
        Err(_) => return Err(RequestBodyFailure::TimedOut),
    };
    Ok((parts, bytes))
}

pub(super) enum RequestBodyFailure {
    Rejected(StatusCode),
    TimedOut,
    Busy,
}

impl IntoResponse for RequestBodyFailure {
    fn into_response(self) -> Response {
        match self {
            Self::Rejected(status) => Failure::rejected(status).into_response(),
            Self::Busy => Failure::busy().into_response(),
            Self::TimedOut => (
                StatusCode::REQUEST_TIMEOUT,
                axum::Json(Failure::invalid("the request body did not arrive in time").document()),
            )
                .into_response(),
        }
    }
}

const REQUEST_BODY_SLOTS: usize = 32;
const REQUEST_BODY_SLOTS_PER_IP: usize = 4;

#[derive(Clone)]
pub(super) struct RequestBodyBudget {
    global: Arc<Semaphore>,
    per_ip: StreamLimiter,
}

impl RequestBodyBudget {
    pub(super) fn new() -> Self {
        Self {
            global: Arc::new(Semaphore::new(REQUEST_BODY_SLOTS)),
            per_ip: StreamLimiter::new(REQUEST_BODY_SLOTS_PER_IP),
        }
    }

    fn acquire(&self, peer: Option<std::net::IpAddr>) -> Result<BodyLease, RequestBodyFailure> {
        // Take the global permit first to bound the per-address table.
        let global = Arc::clone(&self.global)
            .try_acquire_owned()
            .map_err(|_| RequestBodyFailure::Busy)?;
        // Local gateways, proxies and pools share the global limit.
        let per_ip = peer
            .filter(|peer| !peer.to_canonical().is_loopback())
            .map(|peer| {
                self.per_ip
                    .try_acquire(peer)
                    .ok_or(RequestBodyFailure::Busy)
            })
            .transpose()?;
        Ok(BodyLease {
            _held: Arc::new(HeldBody {
                _global: global,
                _per_ip: per_ip,
            }),
        })
    }

    #[cfg(test)]
    pub(super) fn available(&self) -> usize {
        self.global.available_permits()
    }
}

#[derive(Clone)]
pub(super) struct BodyLease {
    _held: Arc<HeldBody>,
}

struct HeldBody {
    _global: OwnedSemaphorePermit,
    _per_ip: Option<StreamLease>,
}

tokio::task_local! {
    static ACTIVE_REQUEST: Option<BodyLease>;
}

pub(super) fn request_work_lease() -> Option<BodyLease> {
    ACTIVE_REQUEST.try_with(Clone::clone).ok().flatten()
}

#[derive(Clone)]
struct CollectedBody(Bytes);

/// Only this server can mark bytes as collected; request headers cannot create the marker.
pub(super) fn cached_request(mut parts: axum::http::request::Parts, body: Bytes) -> Request {
    parts.extensions.insert(CollectedBody(body.clone()));
    Request::from_parts(parts, Body::from(body))
}

fn requested_nonce(headers: &HeaderMap) -> Option<[u8; REQUEST_NONCE_BYTES]> {
    let text = headers.get(HEADER_NONCE)?.to_str().ok()?;
    if text.len() != REQUEST_NONCE_BYTES * 2 || text.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return None;
    }
    let mut nonce = [0_u8; REQUEST_NONCE_BYTES];
    hex::decode_to_slice(text, &mut nonce).ok()?;
    (nonce != [0; REQUEST_NONCE_BYTES]).then_some(nonce)
}

fn insert(headers: &mut HeaderMap, name: &'static str, value: String) {
    if let Ok(value) = HeaderValue::from_str(&value) {
        headers.insert(name, value);
    }
}

#[cfg(test)]
#[path = "tests/signing_limits.rs"]
mod limits_tests;
