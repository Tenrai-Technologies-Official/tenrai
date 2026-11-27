use super::{EVENTS, Event, State, methods};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{
        ConnectInfo, State as Shared, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tenrai_primitives::params::wallet::DAEMON_MAX_REQUEST_BYTES;
use tenrai_wallet::printable;
use tokio::sync::{OwnedSemaphorePermit, broadcast};
use tower_http::limit::RequestBodyLimitLayer;

const SOCKET_PING: Duration = Duration::from_secs(30);
const MAX_SUBSCRIPTIONS: usize = 16;
const MAX_AGENT_CHARS: usize = 80;
/// Calls that can move coins; each one is logged with its caller and outcome.
const SPENDS: [&str; 14] = [
    "send",
    "send_many",
    "sweep",
    "burn",
    "compound",
    "stake",
    "unstake",
    "withdraw",
    "native_sweep",
    "private_register",
    "private_enter",
    "private_retry",
    "private_transfer",
    "private_exit",
];

pub(super) fn router(state: Arc<State>) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/v1/rpc", post(rpc))
        .route("/v1/ws", get(socket))
        .layer(RequestBodyLimitLayer::new(DAEMON_MAX_REQUEST_BYTES))
        .with_state(state)
}

async fn health(Shared(state): Shared<Arc<State>>) -> Json<Value> {
    Json(json!({
        "status": "ok",
        "live": state.live.load(std::sync::atomic::Ordering::Relaxed),
    }))
}

fn authorized(state: &State, headers: &HeaderMap) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .is_some_and(|token| bool::from(token.as_bytes().ct_eq(state.token.as_bytes())))
}

fn unauthorized() -> Response {
    let mut response = (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "a valid bearer token is required" })),
    )
        .into_response();
    response
        .headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    response
}

async fn rpc(
    Shared(state): Shared<Arc<State>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !authorized(&state, &headers) {
        tracing::warn!("refused an API call from {peer} without a valid token");
        return unauthorized();
    }
    Json(answer(&state, &body, None, &caller(peer, &headers)).await).into_response()
}

async fn socket(
    Shared(state): Shared<Arc<State>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Response {
    if !authorized(&state, &headers) {
        tracing::warn!("refused an API socket from {peer} without a valid token");
        return unauthorized();
    }
    let Ok(permit) = Arc::clone(&state.clients).try_acquire_owned() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "too many API sockets are open",
        )
            .into_response();
    };
    let caller = format!("socket {}", caller(peer, &headers));
    upgrade
        .max_message_size(DAEMON_MAX_REQUEST_BYTES)
        .on_upgrade(move |socket| serve(state, socket, permit, caller))
}

/// Connection address and user agent for request logs.
fn caller(peer: SocketAddr, headers: &HeaderMap) -> String {
    let agent = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(|agent| {
            printable(agent)
                .chars()
                .take(MAX_AGENT_CHARS)
                .collect::<String>()
        })
        .unwrap_or_else(|| "no user agent".to_owned());
    format!("{peer} ({agent})")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    jsonrpc: String,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Option<Value>,
}

#[derive(Default)]
struct Subscriptions {
    next: u64,
    active: BTreeMap<u64, Option<BTreeSet<&'static str>>>,
    events: Option<broadcast::Receiver<Event>>,
}

async fn answer(
    state: &State,
    body: &[u8],
    subscriptions: Option<&mut Subscriptions>,
    caller: &str,
) -> Value {
    let call = match serde_json::from_slice::<Call>(body) {
        Ok(call) => call,
        Err(error) => {
            let code = if serde_json::from_slice::<Value>(body).is_ok() {
                -32600
            } else {
                -32700
            };
            return failure(
                Value::Null,
                code,
                &format!("not a JSON-RPC 2.0 call: {error}"),
            );
        }
    };
    let id = match call.id {
        Some(id @ (Value::String(_) | Value::Number(_))) => id,
        _ => {
            return failure(
                Value::Null,
                -32600,
                "every call needs a string or number id",
            );
        }
    };
    if call.jsonrpc != "2.0" {
        return failure(id, -32600, "jsonrpc must be \"2.0\"");
    }
    let params = match call.params {
        None | Some(Value::Null) => Value::Object(Map::new()),
        Some(params @ Value::Object(_)) => params,
        Some(_) => return failure(id, -32602, "params must be an object"),
    };
    let spends =
        SPENDS.contains(&call.method.as_str()) && params.get("dry_run") != Some(&Value::Bool(true));
    let manages = matches!(
        call.method.as_str(),
        "refund_watch_register"
            | "refund_watch_cancel"
            | "refund_watch_forget"
            | "wallet_lock"
            | "wallet_unlock"
    );
    let started = Instant::now();
    let result = match (call.method.as_str(), subscriptions) {
        ("subscribe", Some(subscriptions)) => subscribe(state, subscriptions, params),
        ("unsubscribe", Some(subscriptions)) => unsubscribe(subscriptions, params),
        ("subscribe" | "unsubscribe", None) => Err(methods::Fault::new(
            -32601,
            "subscriptions need the WebSocket at /v1/ws",
        )),
        (method, _) => methods::call(state, method, params).await,
    };
    let millis = started.elapsed().as_millis();
    match result {
        Ok(result) => {
            if spends {
                let sent = result
                    .get("transactions")
                    .and_then(Value::as_array)
                    .map_or(1, Vec::len);
                tracing::info!(
                    "{} from {caller} sent {sent} transactions in {millis} ms",
                    call.method
                );
            } else if manages {
                tracing::info!("{} from {caller} completed in {millis} ms", call.method);
            } else {
                tracing::debug!("{} answered in {millis} ms", call.method);
            }
            json!({ "jsonrpc": "2.0", "id": id, "result": result })
        }
        Err(fault) => {
            if spends || manages {
                tracing::warn!(
                    "{} from {caller} failed in {millis} ms with {}: {}",
                    call.method,
                    fault.code,
                    fault.message
                );
            } else {
                tracing::debug!("{} failed in {millis} ms: {}", call.method, fault.message);
            }
            json!({ "jsonrpc": "2.0", "id": id, "error": fault.to_json() })
        }
    }
}

fn failure(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": methods::Fault::new(code, message).to_json(),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubscribeParams {
    #[serde(default)]
    events: Option<Vec<String>>,
}

fn subscribe(
    state: &State,
    subscriptions: &mut Subscriptions,
    params: Value,
) -> Result<Value, methods::Fault> {
    let params: SubscribeParams = methods::params(params)?;
    if subscriptions.active.len() >= MAX_SUBSCRIPTIONS {
        return Err(methods::Fault::new(
            -32602,
            "this socket has too many subscriptions",
        ));
    }
    let filter = match params.events {
        None => None,
        Some(names) => {
            let mut wanted = BTreeSet::new();
            for name in &names {
                let known = EVENTS
                    .iter()
                    .find(|known| **known == name.as_str())
                    .ok_or_else(|| {
                        methods::Fault::new(
                            -32602,
                            &format!("unknown event {name:?}; known are {}", EVENTS.join(", ")),
                        )
                    })?;
                wanted.insert(*known);
            }
            Some(wanted)
        }
    };
    subscriptions.next += 1;
    let id = subscriptions.next;
    subscriptions.active.insert(id, filter);
    subscriptions
        .events
        .get_or_insert_with(|| state.events.subscribe());
    Ok(json!({ "subscription": id }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UnsubscribeParams {
    subscription: u64,
}

fn unsubscribe(subscriptions: &mut Subscriptions, params: Value) -> Result<Value, methods::Fault> {
    let params: UnsubscribeParams = methods::params(params)?;
    let removed = subscriptions.active.remove(&params.subscription).is_some();
    if subscriptions.active.is_empty() {
        subscriptions.events = None;
    }
    Ok(json!({ "unsubscribed": removed }))
}

async fn next_event(
    subscriptions: &mut Subscriptions,
) -> Result<Event, broadcast::error::RecvError> {
    match subscriptions.events.as_mut() {
        Some(events) => events.recv().await,
        None => std::future::pending().await,
    }
}

async fn serve(
    state: Arc<State>,
    mut socket: WebSocket,
    _permit: OwnedSemaphorePermit,
    caller: String,
) {
    tracing::debug!("an API socket opened: {caller}");
    let mut subscriptions = Subscriptions::default();
    let mut ping = tokio::time::interval(SOCKET_PING);
    ping.tick().await;
    loop {
        let outgoing = tokio::select! {
            message = socket.recv() => match message {
                Some(Ok(Message::Text(text))) => {
                    vec![answer(&state, text.as_bytes(), Some(&mut subscriptions), &caller).await]
                }
                Some(Ok(Message::Binary(_))) => {
                    vec![failure(Value::Null, -32600, "send calls as text frames")]
                }
                Some(Ok(_)) => continue,
                Some(Err(_)) | None => break,
            },
            event = next_event(&mut subscriptions) => match event {
                Ok(event) => subscriptions
                    .active
                    .iter()
                    .filter(|(_, filter)| filter.as_ref().is_none_or(|wanted| wanted.contains(event.kind)))
                    .map(|(id, _)| notification(*id, event.kind, &event.data))
                    .collect(),
                Err(broadcast::error::RecvError::Lagged(missed)) => subscriptions
                    .active
                    .keys()
                    .map(|id| notification(*id, "resync_required", &json!({ "missed": missed })))
                    .collect(),
                Err(broadcast::error::RecvError::Closed) => break,
            },
            _ = ping.tick() => {
                if socket.send(Message::Ping(Bytes::new())).await.is_err() {
                    break;
                }
                continue;
            }
        };
        for message in outgoing {
            if socket
                .send(Message::Text(message.to_string().into()))
                .await
                .is_err()
            {
                tracing::debug!("an API socket closed");
                return;
            }
        }
    }
    tracing::debug!("an API socket closed");
}

fn notification(subscription: u64, kind: &str, data: &Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "method": "event",
        "params": { "subscription": subscription, "type": kind, "data": data },
    })
}
