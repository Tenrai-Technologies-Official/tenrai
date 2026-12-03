use anyhow::{Context, Result};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{Value, json};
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
    EmptyBurst(JobNotice),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StandbyNotice {
    pub replaces: String,
    pub job: JobNotice,
    #[serde(default)]
    pub batchable: bool,
}

#[derive(Deserialize)]
struct StandbyFrame {
    params: StandbyNotice,
}

pub(super) fn parse_v1(line: &str) -> Result<Event> {
    let message = ServerMessage::parse(line)?;
    if matches!(&message, ServerMessage::Other(method) if method == "mining.standby")
        && let Ok(frame) = serde_json::from_str::<StandbyFrame>(line)
    {
        return Ok(Event::Standby(frame.params));
    }
    if let ServerMessage::Notify(notice) = message {
        if notice.single_block
            && serde_json::from_str::<Value>(line)?
                .pointer("/params/block_quota")
                .and_then(Value::as_u64)
                == Some(2)
        {
            return Ok(Event::EmptyBurst(notice));
        }
        return Ok(Event::Standard(ClientEvent::Message(
            ServerMessage::Notify(notice),
        )));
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

    pub(super) async fn enable_standby(
        &mut self,
        id: u64,
        window: usize,
        batch: bool,
    ) -> Result<()> {
        let params = if batch {
            json!([window, true])
        } else if window > 1 {
            json!([window])
        } else {
            json!([])
        };
        self.extension(id, "mining.enable_standby", params).await
    }

    pub(super) async fn enable_empty_burst(&mut self, id: u64) -> Result<()> {
        self.extension(id, "mining.enable_empty_burst", json!([]))
            .await
    }

    pub(super) async fn submit_batch(&mut self, submissions: Vec<ClientMessage>) -> Result<()> {
        let mut params = Vec::with_capacity(submissions.len());
        for submit in submissions {
            let ClientMessage::Submit {
                id, job_id, nonce, ..
            } = submit
            else {
                anyhow::bail!("only proofs can be submitted in a batch");
            };
            params.push(json!([id, job_id, nonce]));
        }
        let id = params
            .first()
            .and_then(|row| row[0].as_u64())
            .context("empty proof batch")?;
        self.extension(id, "mining.submit_batch", Value::Array(params))
            .await
    }

    async fn extension(&mut self, id: u64, method: &str, params: Value) -> Result<()> {
        let Self::V1(framed) = self else {
            anyhow::bail!("prepared jobs require Stratum V1");
        };
        let line = json!({"id": id, "method": method, "params": params});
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
