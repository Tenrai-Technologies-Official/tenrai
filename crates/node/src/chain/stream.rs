use super::{
    api_limits::{RpcAdmission, RpcLane},
    events::{EVENT_PROTOCOL, EventResyncReason, NodeEvent, ResyncRequiredEvent, stored_event},
};
use crate::api::request_limit::StreamLease;
use crate::p2p::host::NodeHost;
use axum::{
    extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade, close_code},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use futures_util::{SinkExt, StreamExt, stream::SplitSink};
use std::time::Duration;
use tenrai_primitives::params::node::EVENT_REPLAY_WINDOW;
use tokio::{
    sync::{OwnedSemaphorePermit, broadcast},
    time::{Instant, MissedTickBehavior, interval, sleep_until, timeout},
};

pub(super) const MAX_CLIENT_MESSAGE_BYTES: usize = 4 * 1024;
/// A cut may pay 256 blocks, and its event lists every reward: about 72 KiB at most.
pub(super) const MAX_JSON_BYTES: usize = 128 * 1024;
pub(super) const WRITE_BUFFER_BYTES: usize = 8 * 1024;
pub(super) const MAX_WRITE_BUFFER_BYTES: usize = 256 * 1024;
pub(crate) const HEARTBEAT: Duration = Duration::from_secs(20);
pub(crate) const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const REPLAY_BATCH: u64 = 64;
pub(crate) const PONG_TIMEOUT: Duration = Duration::from_secs(50);

/// Only a control pong confirms that the peer still receives our heartbeat.
pub(crate) struct PongDeadline {
    expires: Instant,
}

impl Default for PongDeadline {
    fn default() -> Self {
        Self {
            expires: Instant::now() + PONG_TIMEOUT,
        }
    }
}

impl PongDeadline {
    pub(crate) fn received(&mut self) {
        self.expires = Instant::now() + PONG_TIMEOUT;
    }

    pub(crate) fn expires(&self) -> Instant {
        self.expires
    }
}

pub(crate) async fn send_ping(sink: &mut SplitSink<WebSocket, Message>) -> Result<(), ()> {
    timeout(WRITE_TIMEOUT, sink.send(Message::Ping(Vec::new().into())))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())
}

/// Holds a replay slot until the backlog above `after` is sent.
struct Resume {
    after: u64,
    slot: OwnedSemaphorePermit,
}

enum Replay {
    Done,
    Unavailable,
    Closed,
}

pub async fn handler(
    node: NodeHost,
    admission: RpcAdmission,
    stream_lease: StreamLease,
    after_height: Option<u64>,
    ws: WebSocketUpgrade,
) -> Response {
    let Ok(permit) = admission.try_acquire(RpcLane::EventStream) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let resume = match after_height {
        Some(after) => match admission.try_acquire(RpcLane::EventReplay) {
            Ok(slot) => Some(Resume { after, slot }),
            Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        },
        None => None,
    };
    ws.protocols([EVENT_PROTOCOL])
        .max_message_size(MAX_CLIENT_MESSAGE_BYTES)
        .max_frame_size(MAX_CLIENT_MESSAGE_BYTES)
        .write_buffer_size(WRITE_BUFFER_BYTES)
        .max_write_buffer_size(MAX_WRITE_BUFFER_BYTES)
        .on_upgrade(move |socket| async move {
            let _permit = permit;
            let _stream_lease = stream_lease;
            serve(node, socket, resume).await;
        })
        .into_response()
}

async fn serve(node: NodeHost, socket: WebSocket, resume: Option<Resume>) {
    let reader = node.clone();
    let subscription = tokio::task::spawn_blocking(move || {
        let shared = reader.shared_engine();
        let engine = shared.read().ok()?;
        engine.subscribe_events().ok()
    })
    .await;
    let Ok(Some((checkpoint, mut events))) = subscription else {
        return;
    };

    let (mut sink, mut incoming) = socket.split();
    // Skip replayed cuts and cuts below a client already ahead of this node.
    let mut sent = checkpoint.finalized.height;
    if send_json(&mut sink, &NodeEvent::Checkpoint(checkpoint))
        .await
        .is_err()
    {
        return;
    }
    if let Some(Resume { after, slot }) = resume {
        match replay(&node, &mut sink, after, sent).await {
            Replay::Done => {}
            Replay::Unavailable => {
                let _ = send_resync(&mut sink, EventResyncReason::HistoryUnavailable).await;
                close(sink, close_code::NORMAL, "history unavailable").await;
                return;
            }
            Replay::Closed => return,
        }
        drop(slot);
        sent = sent.max(after);
    }

    let mut heartbeat = interval(HEARTBEAT);
    heartbeat.set_missed_tick_behavior(MissedTickBehavior::Delay);
    heartbeat.tick().await;
    let mut pong_deadline = PongDeadline::default();

    loop {
        tokio::select! {
            received = events.recv() => match received {
                Ok(NodeEvent::CutFinalized(event)) => {
                    if event.cut.height <= sent {
                        continue;
                    }
                    sent = event.cut.height;
                    if send_json(&mut sink, &NodeEvent::CutFinalized(event)).await.is_err() {
                        return;
                    }
                }
                Ok(_) => {}
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    let _ = send_resync(&mut sink, EventResyncReason::StreamLagged).await;
                    close(sink, close_code::AGAIN, "stream lagged").await;
                    return;
                }
                Err(broadcast::error::RecvError::Closed) => {
                    let _ = send_resync(&mut sink, EventResyncReason::StreamRestarted).await;
                    close(sink, close_code::AWAY, "stream restarted").await;
                    return;
                }
            },
            _ = heartbeat.tick() => {
                if send_ping(&mut sink).await.is_err() {
                    return;
                }
            },
            _ = sleep_until(pong_deadline.expires()) => return,
            client = incoming.next() => match client {
                // The stream is one-way; anything but a pong closes it.
                Some(Ok(Message::Pong(_))) => pong_deadline.received(),
                Some(Ok(Message::Close(_))) | None => return,
                Some(Ok(_)) => {
                    close(sink, close_code::UNSUPPORTED, "the event stream is read only").await;
                    return;
                }
                Some(Err(_)) => return,
            },
        }
    }
}

async fn replay(
    node: &NodeHost,
    sink: &mut SplitSink<WebSocket, Message>,
    after: u64,
    head: u64,
) -> Replay {
    if after >= head {
        return Replay::Done;
    }
    let Ok(chain) = node.chain_store() else {
        return Replay::Unavailable;
    };
    let interval = chain
        .rules()
        .at(head)
        .operating_work()
        .rate()
        .target_cut_interval_millis();
    // The window is a duration, so faster networks replay more cuts.
    let window = EVENT_REPLAY_WINDOW
        .as_millis()
        .checked_div(u128::from(interval))
        .unwrap_or(0);
    if u128::from(head - after) > window {
        return Replay::Unavailable;
    }
    let mut next = after + 1;
    while next <= head {
        let last = head.min(next.saturating_add(REPLAY_BATCH - 1));
        let store = chain.clone();
        let batch = tokio::task::spawn_blocking(move || {
            (next..=last)
                .map(|height| stored_event(&store, height))
                .collect::<Option<Vec<_>>>()
        })
        .await
        .ok()
        .flatten();
        let Some(batch) = batch else {
            return Replay::Unavailable;
        };
        for event in batch {
            if send_json(sink, &NodeEvent::CutFinalized(event))
                .await
                .is_err()
            {
                return Replay::Closed;
            }
        }
        next = last + 1;
    }
    Replay::Done
}

pub(super) async fn send_json<T: serde::Serialize>(
    sink: &mut SplitSink<WebSocket, Message>,
    value: &T,
) -> Result<(), ()> {
    let body = serde_json::to_string(value).map_err(|_| ())?;
    if body.len() > MAX_JSON_BYTES {
        return Err(());
    }
    timeout(WRITE_TIMEOUT, sink.send(Message::Text(body.into())))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())
}

async fn send_resync(
    sink: &mut SplitSink<WebSocket, Message>,
    reason: EventResyncReason,
) -> Result<(), ()> {
    send_json(
        sink,
        &NodeEvent::ResyncRequired(ResyncRequiredEvent {
            api_version: tenrai_client_api::ApiVersion::V1,
            reason,
        }),
    )
    .await
}

pub(super) async fn close(mut sink: SplitSink<WebSocket, Message>, code: u16, reason: &str) {
    let _ = timeout(
        WRITE_TIMEOUT,
        sink.send(Message::Close(Some(CloseFrame {
            code,
            reason: reason.into(),
        }))),
    )
    .await;
}
