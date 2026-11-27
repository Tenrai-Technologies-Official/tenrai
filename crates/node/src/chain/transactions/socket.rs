use super::api_limits::RpcLane;
use super::stream::{
    HEARTBEAT, MAX_CLIENT_MESSAGE_BYTES, MAX_WRITE_BUFFER_BYTES, PongDeadline, WRITE_BUFFER_BYTES,
    close, send_json, send_ping,
};
use super::transaction_status_events::TransactionStatusSubscription;
use crate::api::ApiState;
use crate::api::request_limit::StreamLease;
use axum::{
    extract::ws::{Message, WebSocket, WebSocketUpgrade, close_code},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use futures_util::{StreamExt, stream::SplitSink};
use tenrai_client_api::{
    ApiVersion, EventResyncReason, Hash384Hex, TRANSACTION_STATUS_PROTOCOL,
    TransactionStatusResyncRequired, TransactionStatusStreamFrame,
};
use tenrai_primitives::Hash384;
use tokio::{
    sync::broadcast,
    time::{MissedTickBehavior, interval, sleep_until},
};

pub async fn handler(
    state: ApiState,
    transaction_id: Hash384,
    stream_lease: StreamLease,
    ws: WebSocketUpgrade,
) -> Response {
    let Ok(permit) = state
        .admission
        .try_acquire(RpcLane::TransactionStatusStream)
    else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let subscription = match state.subscribe_transaction_status(transaction_id).await {
        Ok(subscription) => subscription,
        Err(failure) => return failure.into_response(),
    };
    ws.protocols([TRANSACTION_STATUS_PROTOCOL])
        .max_message_size(MAX_CLIENT_MESSAGE_BYTES)
        .max_frame_size(MAX_CLIENT_MESSAGE_BYTES)
        .write_buffer_size(WRITE_BUFFER_BYTES)
        .max_write_buffer_size(MAX_WRITE_BUFFER_BYTES)
        .on_upgrade(move |socket| async move {
            let _permit = permit;
            let _stream_lease = stream_lease;
            serve(subscription, socket).await;
        })
        .into_response()
}

async fn serve(subscription: TransactionStatusSubscription, socket: WebSocket) {
    let transaction_id = subscription.snapshot.transaction_id;
    let settled = subscription.snapshot.is_terminal();
    let (mut sink, mut incoming) = socket.split();
    if send_json(
        &mut sink,
        &TransactionStatusStreamFrame::Snapshot(subscription.snapshot),
    )
    .await
    .is_err()
    {
        return;
    }
    if settled {
        return;
    }
    let mut updates = subscription.updates;

    let mut heartbeat = interval(HEARTBEAT);
    heartbeat.set_missed_tick_behavior(MissedTickBehavior::Delay);
    heartbeat.tick().await;
    let mut pong_deadline = PongDeadline::default();

    loop {
        tokio::select! {
            update = updates.recv() => match update {
                Ok(status) => {
                    let settled = status.is_terminal();
                    if send_json(&mut sink, &TransactionStatusStreamFrame::Update(status))
                        .await
                    .is_err()
                    {
                        return;
                    }
                    if settled {
                        return;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    let _ = send_resync(&mut sink, transaction_id, EventResyncReason::StreamLagged).await;
                    close(sink, close_code::AGAIN, "status stream lagged").await;
                    return;
                }
                Err(broadcast::error::RecvError::Closed) => {
                    let _ = send_resync(&mut sink, transaction_id, EventResyncReason::StreamRestarted).await;
                    close(sink, close_code::AWAY, "status stream restarted").await;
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
                Some(Ok(Message::Pong(_))) => pong_deadline.received(),
                Some(Ok(Message::Close(_))) | None => return,
                Some(Ok(_)) => {
                    close(sink, close_code::UNSUPPORTED, "the status stream is read only").await;
                    return;
                }
                Some(Err(_)) => return,
            },
        }
    }
}

async fn send_resync(
    sink: &mut SplitSink<WebSocket, Message>,
    transaction_id: Hash384Hex,
    reason: EventResyncReason,
) -> Result<(), ()> {
    send_json(
        sink,
        &TransactionStatusStreamFrame::ResyncRequired(TransactionStatusResyncRequired {
            api_version: ApiVersion::V1,
            transaction_id,
            reason,
        }),
    )
    .await
}
