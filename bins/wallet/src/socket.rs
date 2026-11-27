use anyhow::{Context, Result, bail};
use futures_util::{FutureExt, SinkExt, StreamExt, future::select_all};
use std::{sync::Arc, time::Duration};
use tenrai_client_api::{
    ClientFrame, Hash384Hex, MAX_ADDRESS_BATCH, MAX_SOCKET_ADDRESSES, NODE_API_PROTOCOL,
    PingRequest, ServerFrame, SocketTopic, SubscribeRequest,
};
use tenrai_primitives::{Hash384, params::wallet::MAX_TRACKED_ADDRESSES};
use tokio::net::TcpStream;
use tokio_tungstenite::{
    Connector, MaybeTlsStream, WebSocketStream, connect_async_tls_with_config,
    tungstenite::{
        Message,
        client::IntoClientRequest,
        http::{HeaderValue, header},
        protocol::WebSocketConfig,
    },
};
use url::Url;

const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
const OPEN_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_FEED_SOCKETS: usize = MAX_TRACKED_ADDRESSES.div_ceil(MAX_SOCKET_ADDRESSES);
const MAX_READY_FRAMES: usize = 1_024;

pub(crate) struct Socket {
    stream: WebSocketStream<MaybeTlsStream<TcpStream>>,
    next_id: u64,
}

impl Socket {
    pub(crate) async fn open(url: &Url) -> Result<Self> {
        let mut request = url.as_str().into_client_request()?;
        request.headers_mut().insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            HeaderValue::from_static(NODE_API_PROTOCOL),
        );
        let config = WebSocketConfig::default()
            .max_message_size(Some(MAX_FRAME_BYTES))
            .max_frame_size(Some(MAX_FRAME_BYTES));
        let connector = Connector::Rustls(Arc::new(tenrai_transport::webpki_client_config(
            Vec::new(),
        )?));
        let (stream, _) = tokio::time::timeout(
            OPEN_TIMEOUT,
            connect_async_tls_with_config(request, Some(config), false, Some(connector)),
        )
        .await
        .context("the socket did not open in time")??;
        Ok(Self { stream, next_id: 1 })
    }

    fn id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    async fn send(&mut self, frame: &ClientFrame) -> Result<()> {
        self.stream
            .send(Message::Text(serde_json::to_string(frame)?.into()))
            .await?;
        Ok(())
    }

    pub(crate) async fn subscribe(&mut self, topic: SocketTopic) -> Result<u64> {
        self.subscribe_with(topic, None, Vec::new()).await
    }

    pub(crate) async fn watch_transaction(&mut self, transaction: Hash384) -> Result<u64> {
        self.subscribe_with(SocketTopic::Transaction, Some(transaction), Vec::new())
            .await
    }

    pub(crate) async fn watch_addresses(&mut self, addresses: &[String]) -> Result<()> {
        for group in addresses.chunks(MAX_ADDRESS_BATCH) {
            self.subscribe_with(SocketTopic::Addresses, None, group.to_vec())
                .await?;
        }
        Ok(())
    }

    async fn subscribe_with(
        &mut self,
        topic: SocketTopic,
        transaction: Option<Hash384>,
        addresses: Vec<String>,
    ) -> Result<u64> {
        let id = self.id();
        let request = SubscribeRequest {
            id,
            topic,
            transaction_id: transaction.map(Hash384Hex::new),
            addresses,
        };
        self.send(&ClientFrame::Subscribe(request)).await?;
        Ok(id)
    }

    pub(crate) async fn ping(&mut self) -> Result<()> {
        let id = self.id();
        self.send(&ClientFrame::Ping(PingRequest { id })).await
    }

    pub(crate) async fn next(&mut self) -> Result<Option<ServerFrame>> {
        while let Some(message) = self.stream.next().await {
            match message? {
                Message::Text(text) => {
                    if let Ok(frame) = serde_json::from_str::<ServerFrame>(text.as_str()) {
                        return Ok(Some(frame));
                    }
                }
                Message::Close(_) => return Ok(None),
                _ => {}
            }
        }
        Ok(None)
    }

    pub(crate) async fn close(mut self) {
        let _ = self.stream.close(None).await;
    }
}

/// The node caps addresses per socket, so a large account needs several.
pub(crate) struct Feed {
    url: Url,
    sockets: Vec<(Socket, usize)>,
}

impl Feed {
    pub(crate) async fn open(url: &Url, addresses: &[String]) -> Result<Self> {
        let mut first = Socket::open(url).await?;
        first.subscribe(SocketTopic::Cuts).await?;
        let mut feed = Self {
            url: url.clone(),
            sockets: vec![(first, 0)],
        };
        feed.watch(addresses).await?;
        Ok(feed)
    }

    pub(crate) async fn watch(&mut self, addresses: &[String]) -> Result<()> {
        for group in addresses.chunks(MAX_ADDRESS_BATCH) {
            let slot = match self
                .sockets
                .iter()
                .position(|(_, load)| load + group.len() <= MAX_SOCKET_ADDRESSES)
            {
                Some(slot) => slot,
                None if self.sockets.len() < MAX_FEED_SOCKETS => {
                    self.sockets.push((Socket::open(&self.url).await?, 0));
                    self.sockets.len() - 1
                }
                None => {
                    bail!("this account has more addresses than the node lets one wallet watch")
                }
            };
            let (socket, load) = &mut self.sockets[slot];
            socket.watch_addresses(group).await?;
            *load += group.len();
        }
        Ok(())
    }

    pub(crate) fn sockets(&self) -> usize {
        self.sockets.len()
    }

    pub(crate) async fn ping(&mut self) -> Result<()> {
        for (socket, _) in &mut self.sockets {
            socket.ping().await?;
        }
        Ok(())
    }

    pub(crate) async fn next(&mut self) -> Result<Option<ServerFrame>> {
        let waiting = self
            .sockets
            .iter_mut()
            .map(|(socket, _)| Box::pin(socket.next()));
        let (frame, _, _) = select_all(waiting).await;
        frame
    }

    pub(crate) fn ready(&mut self) -> (Vec<ServerFrame>, bool) {
        let mut frames = Vec::new();
        for (socket, _) in &mut self.sockets {
            while frames.len() < MAX_READY_FRAMES {
                match socket.next().now_or_never() {
                    Some(Ok(Some(frame))) => frames.push(frame),
                    Some(Ok(None) | Err(_)) => return (frames, true),
                    None => break,
                }
            }
        }
        (frames, false)
    }

    pub(crate) async fn close(self) {
        for (socket, _) in self.sockets {
            socket.close().await;
        }
    }
}
