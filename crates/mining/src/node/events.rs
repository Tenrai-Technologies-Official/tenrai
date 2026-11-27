use super::origin::endpoint;
use futures_util::{SinkExt, StreamExt};
use std::{sync::Arc, time::Duration};
use tenrai_client_api::{EventCheckpoint, FinalizedCut, NODE_EVENT_PROTOCOL, NodeEvent};
use tokio::{
    sync::mpsc,
    time::{sleep, timeout},
};
use tokio_tungstenite::{
    Connector, connect_async_tls_with_config,
    tungstenite::{
        Message,
        client::IntoClientRequest,
        http::{HeaderValue, header},
        protocol::WebSocketConfig,
    },
};
use url::Url;

const MAX_EVENT_MESSAGE_BYTES: usize = 128 * 1024;
const EVENT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const EVENT_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const MAX_RECONNECT_DELAY: Duration = Duration::from_secs(30);

type Result<T> = std::result::Result<T, String>;

/// Signals `refreshes` whenever the node finalizes a cut, and after every reconnect.
pub async fn watch_cuts(node: Url, refreshes: mpsc::Sender<()>) {
    let endpoint = event_url(&node);
    let mut delay = Duration::from_secs(1);
    loop {
        match watch_once(&endpoint, &refreshes).await {
            Ok(()) => delay = Duration::from_secs(1),
            Err(error) => {
                tracing::debug!(
                    "node event stream lost ({error}), reconnecting in {}s",
                    delay.as_secs()
                );
                delay = delay.saturating_mul(2).min(MAX_RECONNECT_DELAY);
            }
        }
        if refreshes.is_closed() {
            return;
        }
        request_refresh(&refreshes);
        sleep(delay).await;
    }
}

fn event_url(node: &Url) -> Url {
    let mut events = endpoint(node, "v1/events");
    let scheme = if events.scheme() == "https" {
        "wss"
    } else {
        "ws"
    };
    events
        .set_scheme(scheme)
        .expect("HTTP origins map onto WebSocket schemes");
    events
}

async fn watch_once(endpoint: &Url, refreshes: &mpsc::Sender<()>) -> Result<()> {
    let mut request = endpoint
        .as_str()
        .into_client_request()
        .map_err(|error| error.to_string())?;
    request.headers_mut().insert(
        header::SEC_WEBSOCKET_PROTOCOL,
        HeaderValue::from_static(NODE_EVENT_PROTOCOL),
    );
    let config = WebSocketConfig::default()
        .read_buffer_size(4 * 1024)
        .write_buffer_size(4 * 1024)
        .max_write_buffer_size(64 * 1024)
        .max_message_size(Some(MAX_EVENT_MESSAGE_BYTES))
        .max_frame_size(Some(MAX_EVENT_MESSAGE_BYTES));
    let connector = Connector::Rustls(Arc::new(
        tenrai_transport::webpki_client_config(Vec::new())
            .map_err(|error| format!("post-quantum TLS configuration failed: {error}"))?,
    ));
    let (mut socket, response) = timeout(
        EVENT_CONNECT_TIMEOUT,
        connect_async_tls_with_config(request, Some(config), true, Some(connector)),
    )
    .await
    .map_err(|_| "connection timed out".to_owned())?
    .map_err(|error| error.to_string())?;
    let protocol = response
        .headers()
        .get(header::SEC_WEBSOCKET_PROTOCOL)
        .and_then(|value| value.to_str().ok());
    if protocol != Some(NODE_EVENT_PROTOCOL) {
        return Err("node did not select the Tenrai event protocol".into());
    }

    let mut state = StreamState::default();
    loop {
        let message = timeout(EVENT_IDLE_TIMEOUT, socket.next())
            .await
            .map_err(|_| "stream timed out".to_owned())?
            .ok_or_else(|| "stream closed".to_owned())?
            .map_err(|error| error.to_string())?;
        match message {
            Message::Text(text) => {
                if text.len() > MAX_EVENT_MESSAGE_BYTES {
                    return Err("event exceeds the size limit".into());
                }
                let event: NodeEvent = serde_json::from_str(&text)
                    .map_err(|error| format!("malformed event: {error}"))?;
                validate_event(event, &mut state)?;
                request_refresh(refreshes);
            }
            Message::Ping(payload) => socket
                .send(Message::Pong(payload))
                .await
                .map_err(|error| error.to_string())?,
            Message::Pong(_) | Message::Frame(_) => {}
            Message::Close(_) => return Ok(()),
            Message::Binary(_) => return Err("unexpected binary message".into()),
        }
    }
}

fn request_refresh(sender: &mpsc::Sender<()>) {
    let _ = sender.try_send(());
}

#[derive(Default)]
struct StreamState {
    finalized: Option<FinalizedCut>,
}

fn validate_event(event: NodeEvent, state: &mut StreamState) -> Result<()> {
    match event {
        NodeEvent::Checkpoint(checkpoint) => state.start(checkpoint),
        NodeEvent::CutFinalized(event) => state.advance(event.cut),
        NodeEvent::ResyncRequired(_) if state.finalized.is_none() => {
            Err("node requested resynchronization before its stream checkpoint".into())
        }
        NodeEvent::ResyncRequired(_) => Ok(()),
    }
}

impl StreamState {
    fn start(&mut self, checkpoint: EventCheckpoint) -> Result<()> {
        if self.finalized.is_some() {
            return Err("node event checkpoint appeared after the stream greeting".into());
        }
        self.finalized = Some(checkpoint.finalized);
        Ok(())
    }

    fn advance(&mut self, cut: FinalizedCut) -> Result<()> {
        let previous = self
            .finalized
            .ok_or("node event arrived before the stream checkpoint")?;
        if previous.height.checked_add(1) != Some(cut.height) {
            return Err("node event skipped or repeated a finalized height".into());
        }
        self.finalized = Some(cut);
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/events.rs"]
mod tests;
