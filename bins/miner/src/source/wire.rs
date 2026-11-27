use anyhow::{Context, Result};
use futures_util::{SinkExt, StreamExt};
use std::time::Duration;
use tenrai_mining::stratum::{
    ClientMessage, MAX_LINE_BYTES, Protocol, ServerMessage,
    v2::{ClientCodec, ClientEvent},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::timeout,
};
use tokio_util::codec::{Framed, LinesCodec};

const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// The connection to a stratum server in the URL's wire format.
pub(super) enum Wire<S> {
    V1(Framed<S, LinesCodec>),
    V2(Framed<S, ClientCodec>),
}

impl<S> Wire<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    pub(super) fn new(stream: S, protocol: Protocol) -> Self {
        match protocol {
            Protocol::V1 => Self::V1(Framed::new(
                stream,
                LinesCodec::new_with_max_length(MAX_LINE_BYTES),
            )),
            Protocol::V2 => Self::V2(Framed::new(stream, ClientCodec::default())),
        }
    }

    pub(super) async fn send(&mut self, message: ClientMessage) -> Result<()> {
        timeout(WRITE_TIMEOUT, async {
            match self {
                Self::V1(framed) => framed.send(message.to_line()).await?,
                Self::V2(framed) => framed.send(message).await?,
            }
            Ok(())
        })
        .await
        .context("Stratum write timed out")?
    }

    /// `None` once the server closed the connection.
    pub(super) async fn next(&mut self) -> Option<Result<ClientEvent>> {
        match self {
            Self::V1(framed) => loop {
                let line = match framed.next().await? {
                    Ok(line) => line,
                    Err(error) => return Some(Err(error.into())),
                };
                if !line.trim().is_empty() {
                    return Some(
                        ServerMessage::parse(&line)
                            .map(ClientEvent::Message)
                            .map_err(Into::into),
                    );
                }
            },
            Self::V2(framed) => Some(framed.next().await?.map_err(Into::into)),
        }
    }
}
