use anyhow::{Context, Result};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use std::time::Duration;
use tenrai_mining::stratum::{
    ClientMessage, JobNotice, MAX_LINE_BYTES, Protocol, ServerMessage,
    v2::{ClientCodec, ClientEvent},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::timeout,
};
use tokio_util::codec::{Framed, LinesCodec};

const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) enum Event {
    Standard(ClientEvent),
    Standby(StandbyNotice),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StandbyNotice {
    pub replaces: String,
    pub job: JobNotice,
}

#[derive(Deserialize)]
struct StandbyFrame {
    params: StandbyNotice,
}

fn parse_v1(line: &str) -> Result<Event> {
    let message = ServerMessage::parse(line)?;
    if matches!(&message, ServerMessage::Other(method) if method == "mining.standby")
        && let Ok(frame) = serde_json::from_str::<StandbyFrame>(line)
    {
        return Ok(Event::Standby(frame.params));
    }
    Ok(Event::Standard(ClientEvent::Message(message)))
}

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

    pub(super) async fn enable_standby(&mut self, id: u64, window: usize) -> Result<()> {
        let Self::V1(framed) = self else {
            anyhow::bail!("prepared jobs require Stratum V1");
        };
        let params: Vec<_> = (window > 1).then_some(window).into_iter().collect();
        let line =
            serde_json::json!({"id": id, "method": "mining.enable_standby", "params": params});
        timeout(WRITE_TIMEOUT, framed.send(line.to_string()))
            .await
            .context("Stratum write timed out")??;
        Ok(())
    }

    /// `None` once the server closed the connection.
    pub(super) async fn next(&mut self) -> Option<Result<Event>> {
        match self {
            Self::V1(framed) => loop {
                let line = match framed.next().await? {
                    Ok(line) => line,
                    Err(error) => return Some(Err(error.into())),
                };
                if !line.trim().is_empty() {
                    return Some(parse_v1(&line));
                }
            },
            Self::V2(framed) => Some(
                framed
                    .next()
                    .await?
                    .map(Event::Standard)
                    .map_err(Into::into),
            ),
        }
    }
}
