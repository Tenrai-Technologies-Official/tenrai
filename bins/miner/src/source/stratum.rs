use super::{
    build_threads, prepare, release, retire_epoch, short,
    wire::{Event, StandbyNotice, Wire},
};
use crate::{
    cli::{Pool, StratumSettings},
    devices::dropped,
    job::{BLOCK_TRACE_TARGET, Job, Solution, SolutionReceiver, Work, candidate_block_id},
    stats::{Link, Outcome, Stats},
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use serde_json::{Value, json};
use socket2::{SockRef, TcpKeepalive};
use std::{
    collections::{BTreeMap, VecDeque},
    fmt, io,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use tenrai_mining::{
    TenQContext, TenQMode, epoch_for_height,
    node::{NodeOutage, Outage, consensus_network, waited},
    nonce::MAX_PREFIX_BYTES,
    profile_for,
    stratum::{
        ClientMessage, JobNotice, Protocol, RejectReason, ServerMessage, SubscribeResult,
        difficulty_of, format_difficulty, v2::ClientEvent,
    },
};
use tenrai_primitives::{
    Address, AddressNetwork, Hash384,
    params::mining::{JOB_MAX_AGE, SESSION_JOBS, WAIT_REMINDER},
};
use tenrai_traidag::{
    Network, PAYLOAD_COLLECTION_DOMAIN, TENQ_ALGORITHM_ID, TENQ_SPEC_REVISION, WORK_HEADER_BYTES,
    WorkHeader, collection_root, require_mainnet_chain_anchor,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::{TlsConnector, rustls::pki_types::ServerName};

mod batch;
use batch::BatchCollection;

const AGENT: &str = concat!("tenrai-miner/", env!("CARGO_PKG_VERSION"));
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const TCP_KEEPALIVE_IDLE: Duration = Duration::from_secs(15);
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5);
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
const TCP_KEEPALIVE_PROBES: u32 = 3;
const SUBSCRIBE_ID: u64 = 1;
const AUTHORIZE_ID: u64 = 2;
const ENABLE_STANDBY_ID: u64 = 3;
const ENABLE_EMPTY_BURST_ID: u64 = 4;
const MAX_STANDBY_WINDOW: usize = 6;
const MAX_STANDBY_FINDS: usize = 64;
const MAX_PENDING: usize = 1_024;
const MAX_PENDING_WITH_SHARES: usize = 8;
/// Bridges and pools close a connection above 100 requests a second; blocks go before shares.
const SHARES_PER_SECOND: usize = 50;
const SUBMITS_PER_SECOND: usize = 90;
const SUBMIT_INTERVAL: Duration = Duration::from_secs(1);

pub(crate) struct Shared<'a> {
    pub settings: &'a StratumSettings,
    pub tenq_mode: TenQMode,
    pub tenq_prefetch: bool,
    pub work: &'a Work,
    pub stats: &'a Stats,
}

/// A job the session may still get finds for.
struct Recent {
    id: String,
    serial: u64,
    height: u64,
    received: Instant,
    single_block: bool,
    burst_remaining: Option<u8>,
    status: JobStatus,
    notice: Option<JobNotice>,
}

impl Recent {
    fn block_id(&self, nonce: [u8; 32]) -> Option<Hash384> {
        let mut bytes = [0; WORK_HEADER_BYTES];
        hex::decode_to_slice(&self.notice.as_ref()?.header, &mut bytes).ok()?;
        candidate_block_id(bytes, nonce)
    }
}

struct PendingSubmit {
    device: usize,
    block: bool,
    height: u64,
    block_id: Option<Hash384>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JobStatus {
    Active,
    QueuedBlock,
    Submitted(u64),
    Revoked,
}

#[derive(PartialEq, Eq)]
enum ExtensionSupport {
    Disabled,
    Offered,
    Requested,
    Enabled,
}

struct CheckedJob {
    header: WorkHeader,
    network: Network,
    epoch: u32,
    share_target: [u8; 32],
    block_target: [u8; 32],
}

struct StandbyJob {
    replaces: String,
    notice: JobNotice,
    work: Job,
    received: Instant,
    batchable: bool,
}

struct PromotedJob {
    predecessor: u64,
    serial: u64,
    batchable: bool,
}

struct Session<'a> {
    shared: &'a Shared<'a>,
    pool: &'a Pool,
    tenq: &'a mut Option<TenQContext>,
    prefix: Option<Vec<u8>>,
    chain_id: Option<Hash384>,
    pool_address: Option<String>,
    notice: Option<JobNotice>,
    authorized: bool,
    empty_burst: ExtensionSupport,
    burst_offered_for_job: bool,
    standby_support: ExtensionSupport,
    standby_window: usize,
    standby_batch: bool,
    batch: Option<BatchCollection>,
    standby: VecDeque<StandbyJob>,
    promoted: VecDeque<PromotedJob>,
    held: VecDeque<Solution>,
    /// The last jobs, for late finds.
    recent: VecDeque<Recent>,
    pending: BTreeMap<u64, PendingSubmit>,
    sent: VecDeque<Instant>,
    next_id: u64,
    /// When the job being mined arrived.
    job_at: Option<Instant>,
    /// Since when mining waits because the server sent no newer job.
    idle_since: Option<Instant>,
}

/// A server's request to connect again, possibly on another port.
#[derive(Debug)]
struct Reconnect {
    host: String,
    port: u16,
}

impl fmt::Display for Reconnect {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the server asked the miner to reconnect")
    }
}

impl std::error::Error for Reconnect {}

/// A pool's blocks pay the pool, so the miner works for one only with --pool.
#[derive(Debug)]
pub(crate) struct PoolRefused {
    url: String,
    pays: String,
}

impl fmt::Display for PoolRefused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} is a pool: its blocks pay the pool's address {}, and the pool pays you for your shares. To mine for it, start the miner with --pool or set \"pool\": true in tenrai-miner.json",
            self.url, self.pays
        )
    }
}

impl std::error::Error for PoolRefused {}

/// Every server of the list is a pool the miner may not work for: trying again changes nothing.
fn only_refusing_pools(refused: usize, servers: usize) -> bool {
    refused > 0 && refused == servers
}

struct Connectors {
    v1: TlsConnector,
    v2: TlsConnector,
}

/// The TenQ context outlives a connection, so a reconnect does not build the dataset again.
pub(crate) async fn run(
    shared: &Shared<'_>,
    found: &mut SolutionReceiver,
    once: bool,
) -> Result<()> {
    let settings = shared.settings;
    let connectors = Connectors::new(settings.tls_ca.as_deref())?;
    let mut tenq = None;
    shared.stats.link(|link| {
        link.mode = "stratum";
        link.address = Some(settings.mining_address.clone());
        link.verification_words = tenrai_mining::verification_words(&settings.mining_address);
        link.worker = Some(settings.worker.clone());
    });
    // Log an outage once, then at most once a minute across retries.
    let mut outage = NodeOutage::new(Duration::ZERO, WAIT_REMINDER);
    loop {
        let mut refused = 0;
        let mut last = None;
        for pool in &settings.pools {
            let mut next = Some(pool.clone());
            while let Some(pool) = next.take() {
                let quiet = outage.is_paused();
                let result =
                    connect(shared, &pool, &connectors, &mut tenq, found, once, quiet).await;
                let mut served = false;
                shared.stats.link(|link| served = link.connected);
                shared.work.publish(None);
                shared.stats.link(Link::disconnect);
                found.drain();
                if served {
                    outage.recovered();
                }
                let error = match result {
                    Ok(()) => return Ok(()),
                    Err(error) => error,
                };
                if error.downcast_ref::<PoolRefused>().is_some() {
                    refused += 1;
                    if only_refusing_pools(refused, settings.pools.len()) {
                        return Err(error);
                    }
                    tracing::warn!("{error:#}");
                    continue;
                }
                match error
                    .downcast_ref::<Reconnect>()
                    .map(|to| pool.moved(&to.host, to.port))
                {
                    Some(Ok(moved)) => {
                        tracing::info!(
                            "{} asked the miner to reconnect to {} in {}s",
                            pool.url,
                            moved.url,
                            settings.retry_delay.as_secs()
                        );
                        tokio::time::sleep(settings.retry_delay).await;
                        next = Some(moved);
                    }
                    Some(Err(refused)) => tracing::warn!("{refused:#}"),
                    None => {
                        let failure = format!("{}: {error:#}", pool.url);
                        if outage.is_paused() {
                            tracing::debug!("{failure}");
                        } else {
                            tracing::warn!("{failure}");
                        }
                        last = Some(failure);
                    }
                }
            }
        }
        let every = settings.retry_delay.as_secs();
        match outage.failed() {
            Outage::Paused => {
                tracing::info!("no server of the list answered; trying again every {every}s");
            }
            Outage::Lasting(failed) => tracing::info!(
                "still no server of the list after {}: {}",
                waited(failed),
                last.as_deref().unwrap_or("no answer")
            ),
            Outage::Brief | Outage::Quiet => {
                tracing::debug!("no server of the list answered, trying again in {every}s");
            }
        }
        tokio::time::sleep(settings.retry_delay).await;
    }
}

async fn connect(
    shared: &Shared<'_>,
    pool: &Pool,
    connectors: &Connectors,
    tenq: &mut Option<TenQContext>,
    found: &mut SolutionReceiver,
    once: bool,
    quiet: bool,
) -> Result<()> {
    if quiet {
        tracing::debug!("connecting to {}", pool.url);
    } else {
        tracing::info!("connecting to {}", pool.url);
    }
    let socket = open_socket(&pool.host, pool.port).await?;
    let session = Session {
        shared,
        pool,
        tenq,
        prefix: None,
        chain_id: None,
        pool_address: None,
        notice: None,
        authorized: false,
        empty_burst: ExtensionSupport::Disabled,
        burst_offered_for_job: false,
        standby_support: ExtensionSupport::Disabled,
        standby_window: 1,
        standby_batch: false,
        batch: None,
        standby: VecDeque::new(),
        promoted: VecDeque::new(),
        held: VecDeque::new(),
        recent: VecDeque::new(),
        pending: BTreeMap::new(),
        sent: VecDeque::new(),
        next_id: ENABLE_EMPTY_BURST_ID + 1,
        job_at: None,
        idle_since: None,
    };
    if pool.tls {
        let name = ServerName::try_from(pool.host.clone())?;
        let stream = timeout(
            CONNECT_TIMEOUT,
            connectors.get(pool.protocol).connect(name, socket),
        )
        .await
        .context("Stratum TLS handshake timed out")??;
        let alpn = pool.protocol.alpn();
        ensure!(
            pool.protocol == Protocol::V1 || stream.get_ref().1.alpn_protocol() == Some(alpn),
            "the server did not agree on {}",
            String::from_utf8_lossy(alpn)
        );
        session.run(stream, found, once).await
    } else {
        session.run(socket, found, once).await
    }
}

async fn open_socket(host: &str, port: u16) -> Result<TcpStream> {
    let socket = timeout(CONNECT_TIMEOUT, TcpStream::connect((host, port)))
        .await
        .map_err(|_| anyhow!("connection timed out"))??;
    socket.set_nodelay(true)?;
    if let Err(error) = enable_keepalive(&socket) {
        tracing::debug!(%error, "could not enable Stratum TCP keepalive");
    }
    Ok(socket)
}

fn enable_keepalive(stream: &TcpStream) -> io::Result<()> {
    let socket = SockRef::from(stream);
    let keepalive = TcpKeepalive::new().with_time(TCP_KEEPALIVE_IDLE);
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    let keepalive = keepalive.with_interval(TCP_KEEPALIVE_INTERVAL);
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    if socket
        .set_tcp_keepalive(&keepalive.clone().with_retries(TCP_KEEPALIVE_PROBES))
        .is_ok()
    {
        return Ok(());
    }
    socket.set_tcp_keepalive(&keepalive)
}

impl Connectors {
    fn new(extra_ca: Option<&Path>) -> Result<Self> {
        let mut roots = tenrai_transport::webpki_root_store();
        if let Some(path) = extra_ca {
            for certificate in tenrai_transport::read_certificates(path)? {
                roots.add(certificate)?;
            }
        }
        let connector = |protocol: Protocol| -> Result<TlsConnector> {
            let config =
                tenrai_transport::client_config(roots.clone(), vec![protocol.alpn().to_vec()])
                    .context("cannot configure post-quantum Stratum TLS")?;
            Ok(TlsConnector::from(Arc::new(config)))
        };
        Ok(Self {
            v1: connector(Protocol::V1)?,
            v2: connector(Protocol::V2)?,
        })
    }

    const fn get(&self, protocol: Protocol) -> &TlsConnector {
        match protocol {
            Protocol::V1 => &self.v1,
            Protocol::V2 => &self.v2,
        }
    }
}

impl Session<'_> {
    async fn run<S>(mut self, stream: S, found: &mut SolutionReceiver, once: bool) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let settings = self.shared.settings;
        let mut wire = Wire::new(stream, self.pool.protocol);
        wire.send(ClientMessage::Subscribe {
            id: json!(SUBSCRIBE_ID),
            agent: AGENT.to_owned(),
            tag: settings.tag.clone(),
            pow_algorithm_id: TENQ_ALGORITHM_ID,
            spec_revision: TENQ_SPEC_REVISION,
        })
        .await?;
        wire.send(ClientMessage::Authorize {
            id: json!(AUTHORIZE_ID),
            login: settings.login.clone(),
            password: settings.password.clone(),
        })
        .await?;
        loop {
            let job_ends = self.job_at.map(|at| at + JOB_MAX_AGE);
            let batch_ends = self.batch.as_ref().map(|batch| batch.deadline);
            let retry_at = self
                .next_confirmed_find()
                .and_then(|index| self.confirmed_block_retry_at(index));
            tokio::select! {
                () = tokio::time::sleep_until(job_ends.unwrap_or_else(Instant::now).into()), if job_ends.is_some() => {
                    self.wait_for_work();
                }
                () = tokio::time::sleep_until(batch_ends.unwrap_or_else(Instant::now).into()), if batch_ends.is_some() => {
                    self.flush_batch(&mut wire, true).await?;
                }
                () = tokio::time::sleep_until(retry_at.unwrap_or_else(Instant::now).into()), if retry_at.is_some() && batch_ends.is_none() => {
                    self.flush_confirmed(&mut wire, true).await?;
                }
                event = timeout(IDLE_TIMEOUT, wire.next()) => {
                    let event = event
                        .map_err(|_| anyhow!("no message for {} seconds", IDLE_TIMEOUT.as_secs()))?
                        .context("the bridge closed the connection")??;
                    match event {
                        Event::Standard(ClientEvent::Message(message)) => {
                            if self.batch.is_some() && matches!(message, ServerMessage::Notify(_)) {
                                self.flush_batch(&mut wire, false).await?;
                            }
                            if self.handle(message).await? && once {
                                return Ok(());
                            }
                            self.flush_confirmed(&mut wire, true).await?;
                            if self.authorized && self.standby_support == ExtensionSupport::Offered {
                                self.standby_batch &= !once;
                                wire.enable_standby(ENABLE_STANDBY_ID, self.standby_window, self.standby_batch).await?;
                                self.standby_support = ExtensionSupport::Requested;
                            }
                            if !once && self.authorized && self.empty_burst == ExtensionSupport::Offered {
                                wire.enable_empty_burst(ENABLE_EMPTY_BURST_ID).await?;
                                self.empty_burst = ExtensionSupport::Requested;
                            }
                        }
                        Event::EmptyBurst(notice) => {
                            if self.batch.is_some() {
                                self.flush_batch(&mut wire, false).await?;
                            }
                            self.handle_notice(notice, self.empty_burst == ExtensionSupport::Enabled).await?;
                            self.flush_confirmed(&mut wire, true).await?;
                        }
                        Event::Standard(ClientEvent::Reconnect { host, port }) => {
                            return Err(Reconnect { host, port }.into());
                        }
                        Event::Standby(notice) => self.cache_standby(notice),
                        Event::Standard(ClientEvent::Standby { replaces, job, batchable }) => {
                            self.cache_standby(StandbyNotice { replaces, job, batchable });
                        }
                    }
                }
                Some(solution) = found.recv() => {
                    self.send_solution(&mut wire, solution).await?;
                }
            }
        }
    }

    /// The server sent no newer job in time, as while its node catches up: the old one is no
    /// longer mined, and mining goes on with the next job.
    fn wait_for_work(&mut self) {
        let Some(since) = self.job_at.take() else {
            return;
        };
        self.shared.work.publish(None);
        self.revoke_standby();
        self.idle_since = Some(since);
        tracing::warn!(
            "{} sent no new work for {} s; mining waits for it",
            self.pool.url,
            JOB_MAX_AGE.as_secs()
        );
    }

    /// Returns true when a share was accepted.
    async fn handle(&mut self, message: ServerMessage) -> Result<bool> {
        match message {
            ServerMessage::Response { id, outcome } => match (response_id(&id), outcome) {
                (_, Err((code, message)))
                    if RejectReason::from_code(code) == RejectReason::Banned =>
                {
                    bail!("{} banned this rig: {message}", self.pool.url)
                }
                (Some(SUBSCRIBE_ID), Ok(result)) => {
                    let burst_offered = self.prefix.is_none()
                        && self.pool.protocol == Protocol::V1
                        && result.get("empty_burst_v1") == Some(&Value::Bool(true));
                    let (standby_key, batch_key) = match self.pool.protocol {
                        Protocol::V1 => ("standby_v1", "standby_batch_v1"),
                        Protocol::V2 => ("standby_v2", "standby_batch_v2"),
                    };
                    let standby_offered = self.prefix.is_none()
                        && result.get(standby_key) == Some(&Value::Bool(true));
                    let standby_window = result
                        .get("standby_window")
                        .and_then(Value::as_u64)
                        .unwrap_or(1)
                        .clamp(1, MAX_STANDBY_WINDOW as u64)
                        as usize;
                    let standby_batch =
                        standby_window > 1 && result.get(batch_key) == Some(&Value::Bool(true));
                    let result: SubscribeResult = serde_json::from_value(result)?;
                    let expected = self.pool.protocol.id();
                    ensure!(
                        result.protocol == expected,
                        "the bridge speaks {}, not {expected}",
                        result.protocol
                    );
                    ensure!(
                        result.pow_algorithm_id == TENQ_ALGORITHM_ID
                            && result.spec_revision == TENQ_SPEC_REVISION,
                        "the server uses unsupported TenQ work rules"
                    );
                    let chain_id = Hash384::from_hex(&result.chain_id)
                        .context("the server sent an invalid chain ID")?;
                    ensure!(chain_id != Hash384::ZERO, "the server sent a zero chain ID");
                    if let Some(pinned) = self.shared.settings.chain_id {
                        ensure!(
                            pinned == chain_id,
                            "the server serves another chain than --chain-id"
                        );
                    }
                    let payout = Address::parse(&self.shared.settings.mining_address)?;
                    if payout.network == AddressNetwork::Mainnet {
                        require_mainnet_chain_anchor(Network::Mainnet, chain_id)?;
                    }
                    let prefix = hex::decode(&result.nonce_prefix)?;
                    ensure!(
                        prefix.len() <= MAX_PREFIX_BYTES,
                        "the nonce prefix is too long"
                    );
                    if let Some(pool) = &result.pool_address {
                        if !self.shared.settings.allow_pool {
                            return Err(PoolRefused {
                                url: self.pool.url.clone(),
                                pays: pool.clone(),
                            }
                            .into());
                        }
                        tracing::info!(
                            "{} is a pool: blocks pay {pool}, shares count for {}",
                            self.pool.url,
                            self.shared.settings.mining_address
                        );
                    }
                    self.pool_address = result.pool_address;
                    self.chain_id = Some(chain_id);
                    self.prefix = Some(prefix);
                    if burst_offered {
                        self.empty_burst = ExtensionSupport::Offered;
                    }
                    if standby_offered {
                        self.standby_window = standby_window;
                        self.standby_batch = standby_batch;
                        self.standby_support = ExtensionSupport::Offered;
                    }
                    let protocol = self.pool.protocol.name();
                    self.shared.stats.link(|link| {
                        link.connect(&self.pool.url);
                        link.protocol = Some(protocol);
                    });
                    self.publish().await?;
                }
                (Some(AUTHORIZE_ID), Ok(Value::Bool(false))) => bail!("authorization refused"),
                (Some(AUTHORIZE_ID), Ok(_)) => {
                    self.authorized = true;
                    let tls = if self.pool.tls {
                        format!(", {}", tenrai_transport::TLS_POLICY)
                    } else {
                        String::new()
                    };
                    tracing::info!(
                        "authorized on {} as {} ({}{tls})",
                        self.pool.url,
                        self.shared.settings.login,
                        self.pool.protocol.label()
                    );
                }
                (Some(SUBSCRIBE_ID | AUTHORIZE_ID), Err((_, message))) => {
                    bail!("refused: {message}")
                }
                (Some(ENABLE_EMPTY_BURST_ID), outcome) => {
                    if self.empty_burst == ExtensionSupport::Requested {
                        self.empty_burst = if outcome == Ok(Value::Bool(true)) {
                            ExtensionSupport::Enabled
                        } else {
                            ExtensionSupport::Disabled
                        };
                    }
                }
                (Some(ENABLE_STANDBY_ID), outcome) => {
                    if self.standby_support == ExtensionSupport::Requested {
                        self.standby_support = if outcome == Ok(Value::Bool(true)) {
                            ExtensionSupport::Enabled
                        } else {
                            ExtensionSupport::Disabled
                        };
                    }
                }
                (Some(id), outcome) => return Ok(self.settle(id, outcome)),
                (None, _) => {}
            },
            ServerMessage::SetTarget(target) => {
                let target = decode32(&target)?;
                tracing::debug!(
                    "share difficulty {}",
                    format_difficulty(&difficulty_of(&target))
                );
            }
            ServerMessage::Notify(notice) => self.handle_notice(notice, false).await?,
            ServerMessage::Other(method) => {
                tracing::debug!("{} sent {method}, which this miner ignores", self.pool.url);
            }
        }
        Ok(false)
    }

    async fn handle_notice(&mut self, notice: JobNotice, burst: bool) -> Result<()> {
        if let Some(job) = self.recent.iter().rev().find(|job| {
            job.notice.as_ref() == Some(&notice)
                && (job.burst_remaining.is_some()
                    || self.standby_support == ExtensionSupport::Enabled
                        && (matches!(job.status, JobStatus::QueuedBlock | JobStatus::Submitted(_))
                            || self.shared.work.is_current_serial(job.serial)))
        }) {
            self.promoted.retain(|pending| pending.serial != job.serial);
            return Ok(());
        }
        self.revoke_standby();
        self.burst_offered_for_job = burst;
        self.notice = Some(notice);
        self.publish().await
    }

    fn settle(&mut self, id: u64, outcome: Result<Value, (i64, String)>) -> bool {
        let Some(PendingSubmit {
            device,
            block,
            height,
            block_id,
        }) = self.pending.remove(&id)
        else {
            return false;
        };
        let outcome = match outcome {
            Ok(Value::Bool(true)) => Outcome::Accepted {
                block,
                height: Some(height),
            },
            Err((code, _)) if RejectReason::from_code(code) == RejectReason::StaleJob => {
                Outcome::Stale
            }
            Err((_, message)) => Outcome::Rejected(message),
            Ok(other) => Outcome::Rejected(other.to_string()),
        };
        tracing::debug!("share answered: {outcome:?}");
        if let Some(block_id) = block_id {
            let result = match &outcome {
                Outcome::Accepted { .. } => "accepted",
                Outcome::Rejected(_) => "rejected",
                Outcome::Stale | Outcome::Lost => "stale",
            };
            tracing::debug!(
                target: BLOCK_TRACE_TARGET,
                request_id = id,
                %block_id,
                result,
                device,
                template_height = height,
                "Stratum block candidate acknowledged"
            );
        }
        let accepted = matches!(outcome, Outcome::Accepted { .. });
        if !accepted
            && self.promoted.iter().any(|pending| {
                self.recent.iter().any(|job| {
                    job.serial == pending.predecessor && job.status == JobStatus::Submitted(id)
                })
            })
        {
            self.revoke_standby();
        }
        self.shared.stats.record(device, block, outcome);
        accepted
    }

    fn check_job(&self, notice: &JobNotice) -> Result<CheckedJob> {
        let header = WorkHeader::from_bytes(&hex::decode(&notice.header)?)
            .map_err(|_| anyhow!("the bridge sent a malformed header"))?;
        ensure!(
            Some(header.chain_id()) == self.chain_id,
            "the job belongs to another chain than the subscribe result"
        );
        let network = consensus_network(
            notice
                .network
                .parse()
                .map_err(|_| anyhow!("the bridge names an unknown network {}", notice.network))?,
        );
        require_mainnet_chain_anchor(network, header.chain_id())?;
        let address = &self.shared.settings.mining_address;
        let own = Address::parse_for_network(address, network.address_network()).map_err(|_| {
            anyhow!(
                "{address} is not an address of the {} network this bridge mines",
                notice.network
            )
        })?;
        if header.reward_lock() != own.lock() {
            let pool = self
                .pool_address
                .as_deref()
                .context("the bridge sent work that pays another address; refusing it")?;
            let pool =
                Address::parse_for_network(pool, network.address_network()).map_err(|_| {
                    anyhow!(
                        "the pool announced {pool}, which is not an address of the {} network",
                        notice.network
                    )
                })?;
            ensure!(
                header.reward_lock() == pool.lock(),
                "the pool sent work that pays another address than it announced; refusing it"
            );
        }
        Ok(CheckedJob {
            header,
            network,
            epoch: epoch_for_height(notice.registration_height)?,
            share_target: decode32(&notice.share_target)?,
            block_target: decode32(&notice.target)?,
        })
    }

    async fn publish(&mut self) -> Result<()> {
        let Some(prefix) = self.prefix.clone() else {
            return Ok(());
        };
        let Some(notice) = self.notice.take() else {
            return Ok(());
        };
        let CheckedJob {
            header,
            network,
            epoch,
            share_target,
            block_target,
        } = self.check_job(&notice)?;
        let reusable = self.tenq.as_ref().is_some_and(|tenq| {
            tenq.profile_id() == profile_for(network) && tenq.chain_id() == header.chain_id()
        });
        let tenq = match self.tenq.take() {
            Some(tenq) if reusable => {
                if tenq.epoch() != Some(epoch) {
                    retire_epoch(self.shared.work).await;
                }
                tenq
            }
            old => {
                if let Some(old) = old {
                    retire_epoch(self.shared.work).await;
                    release(old).await;
                }
                TenQContext::new(network, header.chain_id(), self.shared.tenq_mode)?
                    .with_build_threads(build_threads())
                    .with_prefetch(self.shared.tenq_prefetch)
            }
        };
        let tenq = prepare(tenq, notice.registration_height).await?;
        *self.tenq = Some(tenq.clone());
        let job = Job::new(
            notice.job_id.clone(),
            header.pow_preimage(),
            Some(share_target),
            block_target,
            prefix,
            tenq,
        );
        let burst = std::mem::take(&mut self.burst_offered_for_job)
            && header.payload_root()
                == collection_root(PAYLOAD_COLLECTION_DOMAIN, &[]).expect("empty payload root");
        self.install_job(notice, job, Instant::now(), burst);
        Ok(())
    }

    fn install_job(
        &mut self,
        notice: JobNotice,
        mut job: Job,
        received: Instant,
        burst: bool,
    ) -> u64 {
        tracing::debug!(
            "job {} at height {}, share difficulty {}",
            short(&job.id),
            notice.registration_height - 1,
            format_difficulty(&difficulty_of(&job.share_target))
        );
        let epoch = job.tenq.epoch();
        let light = job.tenq.dataset().is_none();
        let share_difficulty = difficulty_of(&job.share_target).as_f64();
        let network_difficulty = difficulty_of(&job.block_target).as_f64();
        job.single_block = notice.single_block;
        job.set_empty_burst(burst);
        let serial = self.shared.work.publish(Some(job));
        self.job_at = Some(received);
        if let Some(since) = self.idle_since.take() {
            tracing::info!(
                "{} sends work again after {}; mining resumes",
                self.pool.url,
                waited(since.elapsed())
            );
        }
        self.recent.retain(|job| job.id != notice.job_id);
        self.recent.push_back(Recent {
            id: notice.job_id.clone(),
            serial,
            height: notice.registration_height - 1,
            received,
            single_block: notice.single_block,
            burst_remaining: burst.then_some(1),
            status: JobStatus::Active,
            notice: Some(notice.clone()),
        });
        if self.recent.len() > SESSION_JOBS {
            self.recent.pop_front();
        }
        self.shared.stats.link(|link| {
            link.network = Some(notice.network.clone());
            link.height = Some(notice.registration_height - 1);
            link.epoch = epoch;
            link.light = light;
            link.share_difficulty = Some(share_difficulty);
            link.network_difficulty = Some(network_difficulty);
        });
        self.notice = Some(notice);
        serial
    }

    fn revoke_standby(&mut self) {
        self.batch = None;
        self.standby.clear();
        self.held.clear();
        let latest = self.recent.back().map(|job| job.serial);
        for promoted in self.promoted.drain(..) {
            if let Some(job) = self
                .recent
                .iter_mut()
                .find(|job| job.serial == promoted.serial)
            {
                job.status = JobStatus::Revoked;
            }
            if latest == Some(promoted.serial) {
                self.shared.work.publish(None);
                self.job_at = None;
                self.notice = None;
            }
        }
    }

    fn cache_standby(
        &mut self,
        StandbyNotice {
            replaces,
            job,
            batchable,
        }: StandbyNotice,
    ) {
        if self.standby_support != ExtensionSupport::Enabled
            || self.standby.len() >= self.standby_window
            || self.job_at.is_none_or(|at| at.elapsed() >= JOB_MAX_AGE)
        {
            return;
        }
        let (Some(current), Some(active), Some(tenq), Some(prefix)) = (
            &self.notice,
            self.recent.back(),
            self.tenq.as_ref(),
            &self.prefix,
        ) else {
            return;
        };
        let parent = self.standby.back().map_or(current, |tail| &tail.notice);
        if active.id != current.job_id
            || replaces != parent.job_id
            || !parent.single_block
            || !job.single_block
            || self.recent.iter().any(|seen| seen.id == job.job_id)
            || self
                .standby
                .iter()
                .any(|seen| seen.notice.job_id == job.job_id)
            || job.registration_height != parent.registration_height
            || job.network != parent.network
        {
            return;
        }
        let (Ok(checked), Ok(previous)) = (self.check_job(&job), self.check_job(parent)) else {
            return;
        };
        if checked.header.work_ref() != previous.header.work_ref()
            || checked.header.version() != previous.header.version()
            || checked.header.extranonce() == previous.header.extranonce()
            || checked.header.reward_lock() != previous.header.reward_lock()
            || checked.block_target != previous.block_target
            || checked.share_target != previous.share_target
            || tenq.epoch() != Some(checked.epoch)
            || tenq.chain_id() != checked.header.chain_id()
            || tenq.profile_id() != profile_for(checked.network)
        {
            return;
        }
        let work = Job::new(
            job.job_id.clone(),
            checked.header.pow_preimage(),
            Some(checked.share_target),
            checked.block_target,
            prefix.clone(),
            tenq.clone(),
        );
        self.standby.push_back(StandbyJob {
            replaces,
            notice: job,
            work,
            received: Instant::now(),
            batchable,
        });
        if let Some(job) = self.recent.back()
            && (job.status == JobStatus::QueuedBlock
                || matches!(job.status, JobStatus::Submitted(id) if self.pending.contains_key(&id)))
        {
            self.activate_standby(job.serial);
        }
    }

    fn hold_find(&mut self, solution: Solution) {
        let Some(job) = self.recent.iter_mut().find(|job| {
            job.serial == solution.serial
                && job.id == solution.job_id
                && job.status == JobStatus::Active
        }) else {
            return;
        };
        if !solution.block || !job.single_block {
            if self.held.len() < MAX_STANDBY_FINDS {
                self.held.push_back(solution);
            }
            return;
        }
        let serial = solution.serial;
        self.held.retain(|find| find.serial != serial);
        if self.held.len() == MAX_STANDBY_FINDS {
            let Some(index) = self.held.iter().rposition(|find| !find.block) else {
                return;
            };
            self.held.remove(index);
        }
        self.held.push_front(solution);
        job.status = JobStatus::QueuedBlock;
        self.shared.work.consume_current(serial);
        self.activate_standby(serial);
    }

    fn next_confirmed_find(&self) -> Option<usize> {
        self.held
            .iter()
            .position(|find| !self.promoted.iter().any(|job| job.serial == find.serial))
    }

    fn confirmed_block_retry_at(&self, index: usize) -> Option<Instant> {
        (self.held[index].block && self.sent.len() >= SUBMITS_PER_SECOND)
            .then(|| self.sent[0] + SUBMIT_INTERVAL)
    }

    async fn flush_confirmed<S>(&mut self, wire: &mut Wire<S>, allow_batch: bool) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        if self.batch.is_some() {
            return Ok(());
        }
        if self.job_at.is_some_and(|at| at.elapsed() >= JOB_MAX_AGE) {
            self.wait_for_work();
            return Ok(());
        }
        while let Some(index) = self.next_confirmed_find() {
            let find = &self.held[index];
            if find.block
                && self
                    .recent
                    .iter()
                    .any(|job| job.serial == find.serial && job.received.elapsed() >= JOB_MAX_AGE)
            {
                self.wait_for_work();
                break;
            }
            self.prune_sent(Instant::now());
            if self.confirmed_block_retry_at(index).is_some() {
                break;
            }
            if allow_batch && self.resume_batch(self.held[index].serial) {
                break;
            }
            let solution = self.held.remove(index).expect("located a confirmed find");
            if solution.block
                && let Some(job) = self
                    .recent
                    .iter_mut()
                    .find(|job| job.serial == solution.serial)
                && job.status == JobStatus::QueuedBlock
            {
                job.status = JobStatus::Active;
            }
            self.send_confirmed(wire, solution).await?;
        }
        Ok(())
    }

    async fn send_solution<S>(&mut self, wire: &mut Wire<S>, solution: Solution) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.start_batch(&solution);
        if self
            .promoted
            .iter()
            .any(|job| job.serial == solution.serial)
            || self
                .batch
                .as_ref()
                .is_some_and(|batch| batch.head == solution.serial)
        {
            self.hold_find(solution);
            if self
                .batch
                .as_ref()
                .is_some_and(|batch| self.batch_ready(batch))
            {
                self.flush_batch(wire, true).await?;
            }
            return Ok(());
        }
        self.send_confirmed(wire, solution).await
    }

    async fn send_confirmed<S>(&mut self, wire: &mut Wire<S>, solution: Solution) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let block = solution.block.then_some(solution.serial);
        let id = self.next_id;
        if let Some(message) = self.submit(solution) {
            wire.send(message).await?;
            if let Some(serial) = block {
                self.trace_submission(id);
                self.activate_standby(serial);
            }
        }
        Ok(())
    }

    fn trace_submission(&self, id: u64) {
        if let Some(pending) = self.pending.get(&id)
            && let Some(block_id) = pending.block_id
        {
            tracing::debug!(
                target: BLOCK_TRACE_TARGET,
                request_id = id,
                %block_id,
                device = pending.device,
                template_height = pending.height,
                "Stratum block candidate submitted"
            );
        }
    }

    fn activate_standby(&mut self, predecessor: u64) {
        if self.promoted.len() >= self.standby_window
            || !self.recent.back().is_some_and(|job| {
                job.serial == predecessor
                    && matches!(job.status, JobStatus::QueuedBlock | JobStatus::Submitted(_))
                    && self
                        .standby
                        .front()
                        .is_some_and(|next| next.replaces == job.id)
            })
        {
            return;
        }
        let Some(standby) = self.standby.pop_front() else {
            return;
        };
        if standby.received.elapsed() >= JOB_MAX_AGE
            || self.job_at.is_none_or(|at| at.elapsed() >= JOB_MAX_AGE)
        {
            self.standby.clear();
            return;
        }
        let serial = self.install_job(standby.notice, standby.work, standby.received, false);
        self.promoted.push_back(PromotedJob {
            predecessor,
            serial,
            batchable: standby.batchable,
        });
    }

    fn prune_sent(&mut self, now: Instant) {
        while self
            .sent
            .front()
            .is_some_and(|at| now.duration_since(*at) >= SUBMIT_INTERVAL)
        {
            self.sent.pop_front();
        }
    }

    fn submit(&mut self, solution: Solution) -> Option<ClientMessage> {
        let now = Instant::now();
        self.prune_sent(now);
        let job = self
            .recent
            .iter_mut()
            .find(|job| job.id == solution.job_id && job.serial == solution.serial)?;
        if job.status != JobStatus::Active
            || (job.burst_remaining.is_some()
                && (!self.shared.work.is_current_serial(job.serial)
                    || job.received.elapsed() >= JOB_MAX_AGE))
        {
            tracing::debug!("a find of spent job {} stays here", short(&job.id));
            return None;
        }
        let (height, serial, single_block) = (job.height, job.serial, job.single_block);
        if !solution.block
            && self.standby_batch
            && self.standby_support == ExtensionSupport::Enabled
            && self.pending.len() >= MAX_PENDING_WITH_SHARES
        {
            dropped(0, 1);
            return None;
        }
        let limit = if solution.block {
            SUBMITS_PER_SECOND
        } else {
            SHARES_PER_SECOND
        };
        if self.sent.len() >= limit {
            dropped(u64::from(solution.block), u64::from(!solution.block));
            return None;
        }
        let block_id = if solution.block
            && tracing::enabled!(target: BLOCK_TRACE_TARGET, tracing::Level::DEBUG)
        {
            job.block_id(solution.nonce)
        } else {
            None
        };
        self.sent.push_back(now);
        let id = self.next_id;
        self.next_id += 1;
        if solution.block && single_block {
            match &mut job.burst_remaining {
                Some(remaining) if *remaining > 0 => {
                    *remaining -= 1;
                    self.shared.work.note_first_burst_submission(serial);
                }
                _ => {
                    job.status = JobStatus::Submitted(id);
                    self.shared.work.consume_current(serial);
                }
            }
        }
        if self.pending.len() >= MAX_PENDING {
            self.pending.pop_first();
        }
        self.pending.insert(
            id,
            PendingSubmit {
                device: solution.device,
                block: solution.block,
                height,
                block_id,
            },
        );
        Some(ClientMessage::Submit {
            id: json!(id),
            worker: self.shared.settings.worker.clone(),
            job_id: solution.job_id,
            nonce: hex::encode(solution.nonce),
        })
    }
}

/// Other bridges may echo numeric ids as strings.
fn response_id(id: &Value) -> Option<u64> {
    id.as_u64().or_else(|| id.as_str()?.parse().ok())
}

fn decode32(text: &str) -> Result<[u8; 32]> {
    hex::decode(text)?
        .try_into()
        .map_err(|_| anyhow!("expected 32 bytes of hexadecimal"))
}

#[cfg(test)]
#[path = "../tests/stratum.rs"]
mod tests;
