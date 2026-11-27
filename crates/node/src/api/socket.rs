use super::{error::Failure, socket_topics::Subscriptions, state::ApiState};
use crate::chain::{
    api_limits::RpcLane,
    stream::{HEARTBEAT, PongDeadline, WRITE_TIMEOUT, send_ping},
};
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{
        ConnectInfo,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::Request,
    response::{IntoResponse, Response},
};
use futures_util::{SinkExt, StreamExt, stream::SplitSink};
use serde_json::Value;
use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tenrai_client_api::{
    ClientFrame, MAX_SOCKET_PATH_BYTES, NODE_API_PROTOCOL, PingRequest, ServerFrame, SocketFailure,
    SocketRequest, SocketResponse,
};
use tokio::{
    sync::{Semaphore, mpsc},
    time::{MissedTickBehavior, interval, sleep_until, timeout},
};
use tower::ServiceExt;

pub(super) const MAX_CLIENT_FRAME_BYTES: usize = 64 * 1024;
pub(crate) const MAX_SOCKET_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_OUTBOUND_FRAME_BYTES: usize = 384 * 1024;
pub(super) const MAX_IN_FLIGHT: usize = 8;
const OUTBOUND_BUFFER: usize = 4;
pub(super) const REQUESTS_PER_SECOND: u32 = 100;
const WRITE_BUFFER_BYTES: usize = 16 * 1024;
const MAX_WRITE_BUFFER_BYTES: usize = 512 * 1024;

pub(crate) async fn handler(
    state: ApiState,
    routes: Router,
    peer: SocketAddr,
    upgrade: WebSocketUpgrade,
) -> Response {
    let stream_lease = match state.admit_stream(peer.ip()) {
        Ok(lease) => lease,
        Err(failure) => return failure.into_response(),
    };
    let permit = match state.admit_now(RpcLane::EventStream) {
        Ok(permit) => permit,
        Err(failure) => return failure.into_response(),
    };
    upgrade
        .protocols([NODE_API_PROTOCOL])
        .max_message_size(MAX_CLIENT_FRAME_BYTES)
        .max_frame_size(MAX_CLIENT_FRAME_BYTES)
        .write_buffer_size(WRITE_BUFFER_BYTES)
        .max_write_buffer_size(MAX_WRITE_BUFFER_BYTES)
        .on_upgrade(move |socket| async move {
            let _permit = permit;
            let _stream_lease = stream_lease;
            Session::new(state, routes, peer).serve(socket).await;
        })
        .into_response()
}

struct Session {
    state: ApiState,
    routes: Router,
    peer: SocketAddr,
    in_flight: Arc<Semaphore>,
    subscriptions: Subscriptions,
    frames: FrameBudget,
    frame_rate_exhausted: bool,
}

struct FrameBudget {
    window_started: Instant,
    window_requests: u32,
}

#[derive(Debug)]
enum FrameFailure {
    Invalid,
    RateLimited,
}

impl FrameBudget {
    fn new() -> Self {
        Self {
            window_started: Instant::now(),
            window_requests: 0,
        }
    }

    fn decode_at(&mut self, text: &str, now: Instant) -> Result<ClientFrame, FrameFailure> {
        if now.saturating_duration_since(self.window_started) >= Duration::from_secs(1) {
            self.window_started = now;
            self.window_requests = 0;
        }
        if self.window_requests >= REQUESTS_PER_SECOND {
            return Err(FrameFailure::RateLimited);
        }
        self.window_requests += 1;
        serde_json::from_str(text).map_err(|_| FrameFailure::Invalid)
    }
}

impl Session {
    fn new(state: ApiState, routes: Router, peer: SocketAddr) -> Self {
        Self {
            state,
            routes,
            peer,
            in_flight: Arc::new(Semaphore::new(MAX_IN_FLIGHT)),
            subscriptions: Subscriptions::default(),
            frames: FrameBudget::new(),
            frame_rate_exhausted: false,
        }
    }

    async fn serve(mut self, socket: WebSocket) {
        let (mut sink, mut incoming) = socket.split();
        let (outbound, mut queued) = mpsc::channel::<ServerFrame>(OUTBOUND_BUFFER);
        let mut events = self.state.feed.subscribe();
        let mut heartbeat = interval(HEARTBEAT);
        heartbeat.set_missed_tick_behavior(MissedTickBehavior::Delay);
        heartbeat.tick().await;
        let mut pong_deadline = PongDeadline::default();

        loop {
            tokio::select! {
                frame = queued.recv() => match frame {
                    Some(frame) => {
                        if send(&mut sink, &frame).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                },
                event = events.recv() => {
                    let frames = match event {
                        Ok(event) => self.subscriptions.notifications(&event),
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            self.subscriptions.resync_all()
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    };
                    let mut failed = false;
                    for frame in frames {
                        if send(&mut sink, &frame).await.is_err() {
                            failed = true;
                            break;
                        }
                    }
                    if failed {
                        break;
                    }
                },
                _ = heartbeat.tick() => {
                    if send_ping(&mut sink).await.is_err() {
                        break;
                    }
                },
                _ = sleep_until(pong_deadline.expires()) => break,
                message = incoming.next() => match message {
                    Some(Ok(Message::Text(text))) => {
                        if let Some(reply) = self.handle(text.as_str(), &outbound).await {
                            if send(&mut sink, &reply).await.is_err() {
                                break;
                            }
                            self.subscriptions.start_after_ack(&reply);
                        }
                        // Close after one refusal to bound responses to a flood.
                        if self.frame_rate_exhausted {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => pong_deadline.received(),
                    Some(Ok(Message::Ping(_))) => {}
                    Some(Ok(Message::Binary(_))) => {
                        let reply = failure_frame(None, Failure::invalid("frames are JSON text"));
                        let _ = send(&mut sink, &reply).await;
                        break;
                    }
                    Some(Ok(Message::Close(_))) => {
                        let _ = timeout(WRITE_TIMEOUT, sink.flush()).await;
                        break;
                    }
                    Some(Err(_)) | None => break,
                },
            }
        }
        self.subscriptions.close();
    }

    async fn handle(
        &mut self,
        text: &str,
        outbound: &mpsc::Sender<ServerFrame>,
    ) -> Option<ServerFrame> {
        // Charge every text frame before parsing, including malformed JSON.
        let frame = match self.frames.decode_at(text, Instant::now()) {
            Ok(frame) => frame,
            Err(FrameFailure::Invalid) => {
                return Some(failure_frame(
                    None,
                    Failure::invalid("the frame is not a valid node API frame"),
                ));
            }
            Err(FrameFailure::RateLimited) => {
                self.frame_rate_exhausted = true;
                return Some(failure_frame(
                    None,
                    Failure::unavailable("the socket frame rate is exhausted"),
                ));
            }
        };
        match frame {
            ClientFrame::Ping(PingRequest { id }) => Some(ServerFrame::Pong(PingRequest { id })),
            ClientFrame::Request(request) => self.request(request, outbound),
            ClientFrame::Subscribe(request) => Some(
                self.subscriptions
                    .subscribe(&self.state, request, outbound)
                    .await,
            ),
            ClientFrame::Unsubscribe(request) => Some(self.subscriptions.unsubscribe(request)),
        }
    }

    fn request(
        &mut self,
        request: SocketRequest,
        outbound: &mpsc::Sender<ServerFrame>,
    ) -> Option<ServerFrame> {
        if !routable(&request.path) {
            return Some(failure_frame(
                Some(request.id),
                Failure::invalid("socket request frames are limited to public read routes"),
            ));
        }
        let Ok(permit) = Arc::clone(&self.in_flight).try_acquire_owned() else {
            return Some(failure_frame(Some(request.id), Failure::busy()));
        };
        let routes = self.routes.clone();
        let peer = self.peer;
        let outbound = outbound.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let frame = route(routes, peer, request).await;
            let _ = outbound.send(frame).await;
        });
        None
    }
}

/// Socket requests carry advisory reads only.
pub(crate) fn routable(path: &str) -> bool {
    path.len() <= MAX_SOCKET_PATH_BYTES
        && path.starts_with("/v1/")
        && !path.contains("..")
        && !path.contains('#')
        && !path.starts_with("/v1/ws")
        && !path.starts_with("/v1/events")
        && !path
            .split('?')
            .next()
            .unwrap_or_default()
            .ends_with("/stream")
}

pub(super) async fn route(routes: Router, peer: SocketAddr, request: SocketRequest) -> ServerFrame {
    let id = request.id;
    let Ok(mut http) = Request::get(request.path.as_str()).body(Body::empty()) else {
        return failure_frame(Some(id), Failure::invalid("the path is not a valid URI"));
    };
    http.extensions_mut().insert(ConnectInfo(peer));
    let Ok(response) = routes.oneshot(http).await;
    let status = response.status();
    let body = match to_bytes(response.into_body(), MAX_SOCKET_RESPONSE_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return failure_frame(
                Some(id),
                Failure::invalid("the response is too large for this socket"),
            );
        }
    };
    ServerFrame::Response(SocketResponse {
        id,
        status: status.as_u16(),
        body: response_body(&body),
    })
}

fn response_body(body: &[u8]) -> Value {
    if body.is_empty() {
        return Value::Null;
    }
    serde_json::from_slice(body).unwrap_or_else(|_| {
        Value::String(String::from_utf8_lossy(body).chars().take(512).collect())
    })
}

pub(crate) fn failure_frame(id: Option<u64>, failure: Failure) -> ServerFrame {
    ServerFrame::Error(SocketFailure {
        id,
        error: failure.document(),
    })
}

async fn send(sink: &mut SplitSink<WebSocket, Message>, frame: &ServerFrame) -> Result<(), ()> {
    let text = serde_json::to_string(frame).map_err(|_| ())?;
    if text.len() > MAX_OUTBOUND_FRAME_BYTES {
        return Err(());
    }
    timeout(WRITE_TIMEOUT, sink.send(Message::Text(text.into())))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())
}

#[cfg(test)]
#[path = "tests/socket_limits.rs"]
mod limits_tests;
