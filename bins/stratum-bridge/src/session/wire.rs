use anyhow::Result;
use futures_util::{SinkExt, StreamExt};
use tenrai_mining::stratum::{
    ClientMessage, MAX_LINE_BYTES, Protocol, ServerMessage,
    v2::{CodecError, Message, ServerCodec},
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Error as WebError, Message as WebMessage, error::CapacityError},
};
use tokio_util::codec::{Framed, LinesCodec, LinesCodecError};

/// The connection in the miner's wire format; the session logic sees the same messages for all.
pub(super) enum Wire<S> {
    V1(Framed<S, LinesCodec>),
    V2(Framed<S, ServerCodec>),
    /// V1 from a web page: each line is one WebSocket text message.
    Web(WebSocketStream<S>),
}

pub(super) enum Inbound {
    Line(String),
    Message(ClientMessage),
    /// A WebSocket ping or pong; it counts against the request budget like a request.
    Control,
    /// Breaks the protocol; the reason counts against the address.
    Junk(String),
}

impl<S> Wire<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    pub(super) fn new(socket: S, protocol: Protocol) -> Self {
        match protocol {
            Protocol::V1 => Self::V1(Framed::new(
                socket,
                LinesCodec::new_with_max_length(MAX_LINE_BYTES),
            )),
            Protocol::V2 => Self::V2(Framed::new(socket, ServerCodec::default())),
        }
    }

    /// `None` once the miner closed the connection.
    pub(super) async fn next(&mut self) -> Option<Result<Inbound>> {
        Some(match self {
            Self::V1(framed) => match framed.next().await? {
                Ok(line) => Ok(Inbound::Line(line)),
                Err(LinesCodecError::MaxLineLengthExceeded) => {
                    Ok(Inbound::Junk("sent a line over the size limit".into()))
                }
                Err(LinesCodecError::Io(error)) => Err(error.into()),
            },
            Self::V2(framed) => match framed.next().await? {
                Ok(message) => Ok(Inbound::Message(message)),
                Err(CodecError::Oversized(_)) => {
                    Ok(Inbound::Junk("sent a frame over the size limit".into()))
                }
                Err(CodecError::Malformed(what)) => {
                    Ok(Inbound::Junk(format!("sent a malformed request ({what})")))
                }
                Err(CodecError::Io(error)) => Err(error.into()),
            },
            Self::Web(stream) => loop {
                match stream.next().await? {
                    Ok(WebMessage::Text(text)) => {
                        break Ok(Inbound::Line(text.as_str().to_owned()));
                    }
                    Ok(WebMessage::Binary(_)) => {
                        break Ok(Inbound::Junk("sent a binary WebSocket message".into()));
                    }
                    Ok(WebMessage::Close(_)) => return None,
                    Ok(WebMessage::Ping(_) | WebMessage::Pong(_)) => break Ok(Inbound::Control),
                    Ok(_) => continue,
                    Err(WebError::Capacity(CapacityError::MessageTooLong { .. })) => {
                        break Ok(Inbound::Junk("sent a message over the size limit".into()));
                    }
                    Err(error) => break Err(error.into()),
                }
            },
        })
    }

    pub(super) async fn send(&mut self, message: ServerMessage) -> Result<()> {
        match self {
            Self::V1(framed) => framed.send(message.to_line()).await?,
            Self::V2(framed) => framed.send(message).await?,
            Self::Web(stream) => stream.send(WebMessage::text(message.to_line())).await?,
        }
        Ok(())
    }

    /// Asks a V2 miner to come back to this server later, then closes; TLS ends with close_notify.
    pub(super) async fn goodbye(&mut self) -> Result<()> {
        match self {
            Self::V1(framed) => framed.get_mut().shutdown().await?,
            Self::Web(stream) => stream.close(None).await?,
            Self::V2(framed) => {
                framed
                    .send(Message::Reconnect {
                        host: String::new(),
                        port: 0,
                    })
                    .await?;
                framed.get_mut().shutdown().await?;
            }
        }
        Ok(())
    }
}
