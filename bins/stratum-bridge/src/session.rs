mod shares;
mod web;
mod wire;
mod work;

pub(crate) use web::WebOrigins;

use crate::{
    Bridge, bans::ShareJudge, clients::ClientLease, jobs::JobBook, rate_limit::TokenBucket,
    templates::WorkRequest, vardiff::Vardiff,
};
use anyhow::{Result, anyhow, bail};
use serde_json::Value;
use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tenrai_mining::stratum::{
    ClientMessage, Protocol, RejectReason, ServerMessage, ShareDifficulty, SubscribeResult,
    join_login, split_login,
};
use tenrai_primitives::{
    Address, Hash384,
    params::mining::{SESSION_MESSAGE_BURST, SESSION_MESSAGES_PER_SECOND, SESSION_SHARE_BURST},
};
use tenrai_traidag::RewardLock;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    time::{Instant as TokioInstant, MissedTickBehavior, interval, sleep_until, timeout},
};
use tokio_rustls::TlsAcceptor;
use wire::{Inbound, Wire};
use work::PreparedWork;

const AUTH_TIMEOUT: Duration = Duration::from_secs(15);
const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const WRITE_TIMEOUT: Duration = Duration::from_secs(15);
const GOODBYE_TIMEOUT: Duration = Duration::from_secs(1);
const TICK: Duration = Duration::from_secs(1);
const MAX_AGENT_CHARS: usize = 64;

struct Session<'a, S> {
    wire: Wire<S>,
    protocol: Protocol,
    bridge: &'a Arc<Bridge>,
    peer: SocketAddr,
    prefix: [u8; 2],
    agent: String,
    subscribed: bool,
    tag: String,
    miner: Option<Miner>,
    jobs: JobBook,
    work: Option<crate::jobs::Job>,
    work_since: Instant,
    current_job_id: Option<Hash384>,
    pending_work: Option<WorkRequest>,
    pending_successor: Option<(Hash384, Instant)>,
    successor: Option<PreparedWork>,
    found_block: bool,
    /// The template without transactions this session found its last block on; it gets no other
    /// block from it, so one empty template cannot fill block after block.
    spent_empty: Option<Hash384>,
    vardiff: Vardiff,
    shares: TokenBucket,
    checks: TokenBucket,
    requests: TokenBucket,
    judge: ShareJudge,
    /// Only unproven workers spend the guessing budget.
    proven: bool,
    ended: Option<String>,
}

#[derive(Clone)]
pub(crate) enum Transport {
    Plain,
    Tls(TlsAcceptor),
    Web(WebOrigins),
}

/// The authorized login; every block of this session pays `payout`.
struct Miner {
    payout: RewardLock,
    login: String,
    address: String,
    worker: String,
    label: String,
}

pub(crate) async fn run(
    socket: TcpStream,
    peer: SocketAddr,
    lease: ClientLease,
    protocol: Protocol,
    transport: Transport,
    bridge: Arc<Bridge>,
) {
    let prefix = lease.prefix();
    bridge.stats.opened(protocol);
    match transport {
        Transport::Tls(acceptor) => {
            match tenrai_transport::accept(&acceptor, socket, protocol.alpn()).await {
                Ok(stream) => {
                    serve(Wire::new(stream, protocol), peer, prefix, protocol, &bridge).await
                }
                Err(error) => tracing::debug!("{peer}: {error}"),
            }
        }
        Transport::Web(origins) => match web::accept(socket, &origins, false).await {
            Ok((stream, _)) => serve(Wire::Web(stream), peer, prefix, protocol, &bridge).await,
            Err(error) => tracing::debug!("{peer}: {error}"),
        },
        Transport::Plain => {
            serve(Wire::new(socket, protocol), peer, prefix, protocol, &bridge).await
        }
    }
    bridge.stats.closed(protocol);
    drop(lease);
}

/// A page behind a proxy on this machine: admitted by the address the proxy forwards, once the
/// handshake named it, so the limits and bans apply to the page's address instead of the proxy's.
pub(crate) async fn run_proxied(
    socket: TcpStream,
    proxy: SocketAddr,
    protocol: Protocol,
    origins: WebOrigins,
    bridge: Arc<Bridge>,
) {
    let Ok(permit) = Arc::clone(&bridge.handshakes).try_acquire_owned() else {
        tracing::debug!("{proxy} refused: too many WebSocket handshakes at once");
        return;
    };
    let (stream, forwarded) = match web::accept(socket, &origins, true).await {
        Ok(accepted) => accepted,
        Err(error) => {
            tracing::debug!("{proxy}: {error}");
            return;
        }
    };
    drop(permit);
    let peer = SocketAddr::new(forwarded.unwrap_or(proxy.ip()), proxy.port());
    let Some(lease) = bridge.lease(peer) else {
        return;
    };
    let prefix = lease.prefix();
    bridge.stats.opened(protocol);
    serve(Wire::Web(stream), peer, prefix, protocol, &bridge).await;
    bridge.stats.closed(protocol);
    drop(lease);
}

async fn serve<S>(
    wire: Wire<S>,
    peer: SocketAddr,
    prefix: [u8; 2],
    protocol: Protocol,
    bridge: &Arc<Bridge>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut tick = interval(TICK);
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let opened_at = TokioInstant::now();
    let mut last_inbound = opened_at;
    let mut ticked = Instant::now();
    let mut stop = bridge.stop.subscribe();
    let mut session = Session::new(wire, peer, prefix, protocol, bridge);
    tracing::debug!(
        "{peer} connected over {} with nonce prefix {}",
        protocol.label(),
        hex::encode(prefix)
    );
    loop {
        let deadline = session_deadline(opened_at, last_inbound, session.ready());
        let step = tokio::select! {
            inbound = session.wire.next() => match inbound {
                Some(Ok(inbound)) => {
                    last_inbound = TokioInstant::now();
                    session.receive(inbound).await
                }
                Some(Err(error)) => Err(error),
                None => break,
            },
            work = next_work(&mut session.pending_work) => session.assign_work(work).await,
            _ = tick.tick() => {
                // Refill the request quota for elapsed time, including delayed ticks.
                let now = Instant::now();
                session.requests.stalled(now.duration_since(ticked).saturating_sub(TICK));
                ticked = now;
                session.tick().await
            }
            _ = sleep_until(deadline) => {
                session.ended = Some(session_timeout_reason(session.ready()).to_owned());
                break;
            }
            _ = stop.changed() => {
                let _ = timeout(GOODBYE_TIMEOUT, session.wire.goodbye()).await;
                session.ended = Some("the bridge stops".to_owned());
                break;
            }
        };
        if let Err(error) = step {
            session.ended = Some(format!("{error:#}"));
            break;
        }
    }
}

async fn next_work(request: &mut Option<WorkRequest>) -> Result<crate::jobs::Job, String> {
    match request {
        Some(request) => request.wait().await,
        None => std::future::pending().await,
    }
}

impl<'a, S> Session<'a, S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    fn new(
        wire: Wire<S>,
        peer: SocketAddr,
        prefix: [u8; 2],
        protocol: Protocol,
        bridge: &'a Arc<Bridge>,
    ) -> Self {
        let now = Instant::now();
        Self {
            wire,
            protocol,
            bridge,
            peer,
            prefix,
            agent: String::new(),
            subscribed: false,
            tag: String::new(),
            miner: None,
            jobs: JobBook::new(),
            work: None,
            work_since: now,
            current_job_id: None,
            pending_work: None,
            pending_successor: None,
            successor: None,
            found_block: false,
            spent_empty: None,
            vardiff: Vardiff::new(bridge.vardiff.clone(), now),
            checks: bridge.admission.session_checks(),
            shares: TokenBucket::per_minute(
                &bridge.vardiff.shares_per_minute(),
                SESSION_SHARE_BURST,
            )
            .expect("validated session share budget"),
            requests: TokenBucket::per_minute_count(
                u64::from(SESSION_MESSAGES_PER_SECOND) * 60,
                SESSION_MESSAGE_BURST,
            )
            .expect("fixed session request budget"),
            judge: ShareJudge::default(),
            proven: false,
            ended: None,
        }
    }

    async fn receive(&mut self, inbound: Inbound) -> Result<()> {
        let message = match screen(inbound, &mut self.requests) {
            Screened::Junk(reason) => return Err(self.junk(&reason)),
            Screened::Nothing => return Ok(()),
            Screened::Line(line) => match ClientMessage::parse(&line) {
                Ok(message) => message,
                Err(_) => return Err(self.junk("sent a malformed request")),
            },
            Screened::Message(message) => message,
        };
        self.handle(message).await
    }

    async fn handle(&mut self, message: ClientMessage) -> Result<()> {
        match message {
            ClientMessage::Subscribe {
                id,
                agent,
                tag,
                pow_algorithm_id,
                spec_revision,
            } => {
                self.subscribe(id, &agent, tag, pow_algorithm_id, spec_revision)
                    .await
            }
            ClientMessage::Authorize {
                id,
                login,
                password,
            } => self.authorize(id, &login, &password).await,
            ClientMessage::Submit {
                id, job_id, nonce, ..
            } if self.ready() => self.submit(id, &job_id, &nonce).await,
            ClientMessage::Submit { id, .. } => {
                self.send(ServerMessage::reject(id, RejectReason::Unauthorized))
                    .await
            }
            ClientMessage::EnableStandby { id, .. } => {
                self.send(ServerMessage::reject(id, RejectReason::Unsupported))
                    .await
            }
            ClientMessage::SubmitBatch(proofs) => {
                for proof in proofs {
                    self.send(ServerMessage::reject(proof.id, RejectReason::Unsupported))
                        .await?;
                }
                Ok(())
            }
            ClientMessage::Unknown { id, method } => {
                tracing::debug!(
                    "{} sent unsupported method {}",
                    self.peer,
                    printable(&method, MAX_AGENT_CHARS)
                );
                self.send(ServerMessage::reject(id, RejectReason::Unsupported))
                    .await
            }
        }
    }

    async fn subscribe(
        &mut self,
        id: Value,
        agent: &str,
        tag: String,
        pow_algorithm_id: u8,
        spec_revision: u32,
    ) -> Result<()> {
        if pow_algorithm_id != tenrai_traidag::TENQ_ALGORITHM_ID
            || spec_revision != tenrai_traidag::TENQ_SPEC_REVISION
        {
            return self
                .send(ServerMessage::reject(id, RejectReason::Unsupported))
                .await;
        }
        if tenrai_mining::parse_tag(&tag).is_err() {
            tracing::warn!("{} sent a miner tag that is not allowed", self.peer);
            self.strike("sent a miner tag that is not allowed");
            return self
                .send(ServerMessage::reject(id, RejectReason::InvalidTag))
                .await;
        }
        if self.subscribed {
            return self.send(ServerMessage::reply(id, Value::Bool(true))).await;
        }
        self.subscribed = true;
        self.tag = tag;
        self.agent = printable(agent, MAX_AGENT_CHARS);
        let result = SubscribeResult {
            protocol: self.protocol.id().to_owned(),
            pow_algorithm_id: tenrai_traidag::TENQ_ALGORITHM_ID,
            spec_revision: tenrai_traidag::TENQ_SPEC_REVISION,
            chain_id: self.bridge.chain_id.to_hex(),
            nonce_prefix: hex::encode(self.prefix),
            pool_address: None,
        };
        self.send(ServerMessage::reply(id, serde_json::to_value(result)?))
            .await?;
        self.request_work();
        Ok(())
    }

    async fn authorize(&mut self, id: Value, login: &str, password: &str) -> Result<()> {
        if !self.subscribed {
            return self
                .send(ServerMessage::reject(id, RejectReason::Unauthorized))
                .await;
        }
        let (password, difficulty) = split_password(password);
        if !self.bridge.password_matches(password) {
            tracing::warn!("{} sent a wrong password", self.peer);
            self.strike("sent a wrong password");
            self.send(ServerMessage::reject(id, RejectReason::Unauthorized))
                .await?;
            bail!("wrong password");
        }
        if self.miner.is_some() {
            return self
                .send(ServerMessage::reject(id, RejectReason::Unauthorized))
                .await;
        }
        let (address, worker) = split_login(login);
        let Some(payout) = Address::parse_for_network(address, self.bridge.network)
            .ok()
            .filter(|payout| {
                payout.lock().auth_profile() != tenrai_primitives::AuthProfile::NativeV1
            })
        else {
            tracing::warn!(
                "{} logged in without a direct or threshold {} mining address",
                self.peer,
                self.bridge.network_name
            );
            self.strike("logged in without a valid address");
            return self
                .send(ServerMessage::reject(id, RejectReason::InvalidAddress))
                .await;
        };
        if let Some(difficulty) = &difficulty {
            self.vardiff.fix(difficulty);
        }
        let miner = Miner::new(payout.lock(), address, worker);
        let agent = match self.agent.as_str() {
            "" => String::new(),
            agent => format!(" ({agent})"),
        };
        tracing::info!(
            "worker {} connected from {} over {}{agent}",
            miner.label,
            self.peer,
            self.protocol.label()
        );
        self.bridge.stats.connected(
            &miner.login,
            &miner.address,
            &miner.worker,
            &self.agent,
            self.protocol,
        );
        self.miner = Some(miner);
        self.send(ServerMessage::reply(id, Value::Bool(true)))
            .await?;
        self.request_work();
        Ok(())
    }

    const fn ready(&self) -> bool {
        self.subscribed && self.miner.is_some()
    }

    fn strike(&self, reason: &str) -> bool {
        self.bridge.bans.strike(self.peer.ip(), reason)
    }

    /// Counts a protocol violation and returns the error that closes the connection.
    fn junk(&self, reason: &str) -> anyhow::Error {
        self.strike(reason);
        anyhow!("{reason}")
    }

    async fn send(&mut self, message: ServerMessage) -> Result<()> {
        timeout(WRITE_TIMEOUT, self.wire.send(message))
            .await
            .map_err(|_| anyhow!("peer write timed out"))??;
        Ok(())
    }
}

impl Miner {
    fn new(payout: RewardLock, address: &str, worker: String) -> Self {
        Self {
            payout,
            login: join_login(address, &worker),
            label: format!("{worker} ({}..)", &address[..address.len().min(14)]),
            address: address.to_owned(),
            worker,
        }
    }
}

impl<S> Drop for Session<'_, S> {
    fn drop(&mut self) {
        let reason = self
            .ended
            .as_deref()
            .map(|reason| format!(": {reason}"))
            .unwrap_or_default();
        match &self.miner {
            Some(miner) => {
                self.bridge.stats.disconnected(&miner.login);
                tracing::info!("worker {} disconnected{reason}", miner.label);
            }
            None => tracing::debug!("{} disconnected{reason}", self.peer),
        }
    }
}

fn session_deadline(
    opened_at: TokioInstant,
    last_inbound: TokioInstant,
    authenticated: bool,
) -> TokioInstant {
    if authenticated {
        last_inbound + SESSION_IDLE_TIMEOUT
    } else {
        opened_at + AUTH_TIMEOUT
    }
}

fn session_timeout_reason(authenticated: bool) -> &'static str {
    if authenticated {
        "session idle timeout"
    } else {
        "authorization timeout"
    }
}

/// `secret`, `d=65536` or `secret,d=65536`: an optional fixed share difficulty after the password.
fn split_password(field: &str) -> (&str, Option<ShareDifficulty>) {
    let (password, option) = field.rsplit_once(',').unwrap_or(("", field));
    match option
        .strip_prefix("d=")
        .and_then(|value| value.parse::<ShareDifficulty>().ok())
    {
        Some(difficulty) => (password, Some(difficulty)),
        None => (field, None),
    }
}

enum Screened {
    Junk(String),
    Nothing,
    Line(String),
    Message(ClientMessage),
}

/// Charge the session budget for every accepted frame, including empty lines and pings.
fn screen(inbound: Inbound, requests: &mut TokenBucket) -> Screened {
    if let Inbound::Junk(reason) = inbound {
        return Screened::Junk(reason);
    }
    if !requests.allow() {
        return Screened::Junk("sent requests too fast".to_owned());
    }
    match inbound {
        Inbound::Line(line) if line.trim().is_empty() => Screened::Nothing,
        Inbound::Line(line) => Screened::Line(line),
        Inbound::Message(message) => Screened::Message(message),
        Inbound::Control | Inbound::Junk(_) => Screened::Nothing,
    }
}

/// Miner text for the log: printable ASCII only.
fn printable(text: &str, limit: usize) -> String {
    text.chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(limit)
        .collect()
}

#[cfg(test)]
#[path = "tests/session.rs"]
mod tests;
