mod api;
mod bans;
mod candidates;
mod cidr;
mod cli;
mod clients;
mod config;
mod jobs;
mod metrics;
mod rate_limit;
mod report;
mod session;
mod stats;
mod templates;
mod vardiff;

pub use cli::{Cli, parse_cli};
pub use config::BridgeConfig;

use anyhow::{Context, Result, bail};
use candidates::CandidateQueue;
use cidr::IpRange;
use clients::{ClientAdmission, ClientLease, ClientLimits, Refusal};
use config::ListenerConfig;
use session::Transport;
use stats::{BridgeInfo, ListenerInfo, Stats};
use std::{
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use templates::{AllocatorStatus, TemplateAllocator, TemplateSource};
use tenrai_mining::{
    console::{Finds, TALLY_EVERY, Tally},
    node::{NodeChain, NodeClient},
    stratum::{Protocol, ShareDifficulty, format_difficulty},
};
use tenrai_primitives::{
    AddressNetwork, Hash384, params::mining::SESSION_SHARE_BURST, sha384_domain_hash,
};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
};
use vardiff::VardiffSettings;

const PASSWORD_DOMAIN: &[u8] = b"TRAI_STRATUM_PASSWORD_V1";
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);
const FULL_WARNING_EVERY: Duration = Duration::from_secs(60);
const STOP_GRACE: Duration = Duration::from_millis(300);

struct Bridge {
    network: AddressNetwork,
    chain_id: Hash384,
    network_name: String,
    tag: Option<String>,
    password: Option<Hash384>,
    allow: Vec<IpRange>,
    found: Arc<Tally>,
    candidates: Arc<CandidateQueue>,
    verification: Arc<Semaphore>,
    verification_budget: rate_limit::CheckBudget,
    admission: Arc<ClientAdmission>,
    /// WebSocket handshakes from a local proxy, admitted only once they name the page's address.
    handshakes: Arc<Semaphore>,
    bans: Arc<bans::Bans>,
    templates: Arc<TemplateAllocator>,
    stats: Arc<Stats>,
    vardiff: VardiffSettings,
    full_warned: Mutex<Option<Instant>>,
    stop: watch::Sender<bool>,
}

pub async fn run(config: BridgeConfig) -> Result<()> {
    let mut listeners = Vec::with_capacity(config.listeners.len());
    for listener in &config.listeners {
        let socket = TcpListener::bind(listener.address)
            .await
            .with_context(|| format!("cannot listen on {}", listener.address))?;
        listeners.push((socket, *listener));
    }
    serve(listeners, config).await
}

async fn serve(listeners: Vec<(TcpListener, ListenerConfig)>, config: BridgeConfig) -> Result<()> {
    tracing::info!("tenrai-stratum-bridge {}", env!("CARGO_PKG_VERSION"));
    let node = NodeClient::new(&config.node)?;
    let chain = node.wait_for_chain(config.chain_id).await?;
    tracing::info!(
        "node {} serves the {} chain {} at height {}",
        node.url(),
        chain.network,
        chain.chain_id,
        chain.height
    );
    let admission = ClientAdmission::new(
        ClientLimits {
            total: config.max_clients,
            per_ip: config.max_clients_per_ip,
        },
        &config.vardiff.shares_per_minute(),
    )
    .context("the client limits do not fit the share rate")?;
    let bans = Arc::new(bans::Bans::new(config.ban.clone()));
    let stats = Arc::new(Stats::new(bridge_info(&config, &chain, &listeners)?));
    let templates = TemplateAllocator::start(TemplateSource {
        node: node.clone(),
        chain,
        tenq_mode: config.tenq_mode,
        tenq_prefetch: config.tenq_prefetch,
    })?;
    let mut allocator_status = templates.status();
    tokio::spawn(report::follow_network(
        Arc::clone(&stats),
        templates.latest(),
        node.clone(),
    ));
    tokio::spawn(report::log_every(
        config.stats_interval,
        Arc::clone(&stats),
        Arc::clone(&admission),
        Arc::clone(&bans),
    ));
    if let Some(bind) = config.api_bind {
        let state = api::ApiState {
            stats: Arc::clone(&stats),
            admission: Arc::clone(&admission),
            bans: Arc::clone(&bans),
            explorer: config.explorer_url.clone(),
        };
        let address = api::serve(bind, state, config.dashboard)
            .await
            .with_context(|| format!("cannot serve statistics on {bind}"))?;
        if config.dashboard {
            tracing::info!("dashboard on http://{address}/, statistics under /v1/");
        } else {
            tracing::info!("statistics on http://{address}/v1/stats");
        }
    }
    if let Some(bind) = config.metrics_bind {
        let (stats, admission, bans) = (
            Arc::clone(&stats),
            Arc::clone(&admission),
            Arc::clone(&bans),
        );
        let address = tenrai_metrics::serve(bind, move || {
            metrics::render(
                &stats.summary(admission.connections(), bans.active()),
                &stats.workers(),
            )
        })
        .await
        .with_context(|| format!("cannot serve metrics on {bind}"))?;
        tracing::info!("metrics on http://{address}/metrics");
    }
    let found = Arc::new(Tally::new(Finds::Blocks));
    let candidates = CandidateQueue::start(
        node.clone(),
        Arc::clone(&found),
        Arc::clone(&stats),
        templates.registration_height_source(),
        config.candidate_concurrency,
        config.candidate_queue,
    );
    let verification_per_minute = config
        .vardiff
        .shares_per_minute()
        .checked_mul_u64(u64::from(config.max_clients))
        .context("the share rate is too high for this many clients")?;
    let verification_burst = u32::try_from(config.verify_concurrency.saturating_mul(2))
        .unwrap_or(u32::MAX)
        .clamp(
            SESSION_SHARE_BURST,
            SESSION_SHARE_BURST.saturating_mul(config.max_clients),
        );
    let bridge = Arc::new(Bridge {
        network: chain.network.address_network(),
        chain_id: chain.chain_id,
        network_name: chain.network.to_string(),
        tag: config.tag.clone(),
        password: config.password.as_deref().map(password_digest),
        allow: config.allow.clone(),
        found,
        candidates,
        verification: Arc::new(Semaphore::new(config.verify_concurrency)),
        verification_budget: rate_limit::CheckBudget::new(
            &verification_per_minute,
            verification_burst,
            config.verify_concurrency,
        )
        .context("the share rate is too high for this many clients")?,
        admission,
        handshakes: Arc::new(Semaphore::new(config.max_clients as usize)),
        bans,
        templates,
        stats,
        vardiff: config.vardiff.clone(),
        full_warned: Mutex::new(None),
        stop: watch::channel(false).0,
    });
    log_settings(&config);
    for (listener, settings) in listeners {
        let protocol = settings.protocol;
        let transport = config.transport(&settings);
        let (scheme, security) = match &transport {
            Transport::Tls(_) => (
                protocol.scheme(true),
                format!(", {}", tenrai_transport::TLS_POLICY),
            ),
            Transport::Web(_) => ("ws", ", for web pages".to_owned()),
            Transport::Plain => (protocol.scheme(false), String::new()),
        };
        tracing::info!(
            "listening on {scheme}://{} ({}{security})",
            listener.local_addr()?,
            protocol.label()
        );
        tokio::spawn(accept(listener, protocol, transport, Arc::clone(&bridge)));
    }
    let reporter = Arc::clone(&bridge);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(TALLY_EVERY);
        loop {
            ticker.tick().await;
            reporter.found.log();
        }
    });
    loop {
        tokio::select! {
            changed = allocator_status.changed() => {
                if changed.is_err() {
                    bail!("the template allocator status channel closed");
                }
                if let AllocatorStatus::Stopped(reason) = allocator_status.borrow().clone() {
                    bail!("template allocator stopped: {reason}");
                }
            }
            _ = tenrai_platform::stop_requested() => {
                tracing::info!("stopping");
                bridge.stop.send_replace(true);
                tokio::time::sleep(STOP_GRACE).await;
                bridge.found.log();
                return Ok(());
            }
        }
    }
}

async fn accept(
    listener: TcpListener,
    protocol: Protocol,
    transport: Transport,
    bridge: Arc<Bridge>,
) {
    loop {
        let (socket, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                tracing::warn!("cannot accept a connection: {error}");
                tokio::time::sleep(ACCEPT_BACKOFF).await;
                continue;
            }
        };
        if let Err(error) = socket.set_nodelay(true) {
            tracing::debug!("{peer} refused: cannot enable TCP_NODELAY: {error}");
            continue;
        }
        if let Transport::Web(origins) = &transport
            && peer.ip().is_loopback()
        {
            tokio::spawn(session::run_proxied(
                socket,
                peer,
                protocol,
                origins.clone(),
                Arc::clone(&bridge),
            ));
            continue;
        }
        let Some(lease) = bridge.lease(peer) else {
            continue;
        };
        tokio::spawn(session::run(
            socket,
            peer,
            lease,
            protocol,
            transport.clone(),
            Arc::clone(&bridge),
        ));
    }
}

impl Bridge {
    /// Admits a miner by --allow, bans and the connection limits; a refusal is counted and logged.
    fn lease(&self, peer: std::net::SocketAddr) -> Option<ClientLease> {
        if let Err(reason) = self.admit(peer.ip()) {
            tracing::debug!("{peer} refused: {reason}");
            self.stats.refused();
            return None;
        }
        match self.admission.try_admit(peer.ip()) {
            Ok(lease) => Some(lease),
            Err(refusal) => {
                self.refused(peer, refusal);
                None
            }
        }
    }

    fn admit(&self, ip: IpAddr) -> Result<(), &'static str> {
        if !self.allow.is_empty() && !self.allow.iter().any(|range| range.contains(ip)) {
            return Err("the address is not in --allow");
        }
        if self.bans.is_banned(ip) {
            return Err("banned");
        }
        Ok(())
    }

    fn refused(&self, peer: std::net::SocketAddr, refusal: Refusal) {
        self.stats.refused();
        match refusal {
            Refusal::Full => {
                let now = Instant::now();
                let Ok(mut warned) = self.full_warned.lock() else {
                    return;
                };
                if warned.is_none_or(|at| now.duration_since(at) >= FULL_WARNING_EVERY) {
                    *warned = Some(now);
                    tracing::warn!("refusing miners: all --max-clients connections are in use");
                }
            }
            Refusal::PerIp => tracing::debug!("{peer} refused: --max-clients-per-ip reached"),
            Refusal::TooFast => tracing::debug!("{peer} refused: reconnecting too fast"),
        }
    }

    fn password_matches(&self, given: &str) -> bool {
        self.password.as_ref().is_none_or(|expected| {
            bool::from(expected.as_bytes().ct_eq(password_digest(given).as_bytes()))
        })
    }
}

fn password_digest(password: &str) -> Hash384 {
    sha384_domain_hash(PASSWORD_DOMAIN, &[password.as_bytes()])
}

fn bridge_info(
    config: &BridgeConfig,
    chain: &NodeChain,
    listeners: &[(TcpListener, ListenerConfig)],
) -> Result<BridgeInfo> {
    let listeners = listeners
        .iter()
        .map(|(listener, settings)| {
            Ok(ListenerInfo {
                port: listener.local_addr()?.port(),
                tls: settings.tls,
                protocol: settings.protocol.name(),
                web: settings.web,
            })
        })
        .collect::<std::io::Result<_>>()?;
    Ok(BridgeInfo {
        network: chain.network.to_string(),
        chain_id: chain.chain_id.to_hex(),
        listeners,
        password: config.password.is_some(),
        tag: config.tag.clone(),
        start_difficulty: config.vardiff.start.as_f64(),
        min_difficulty: config.vardiff.min.as_f64(),
        max_difficulty: config.vardiff.max.as_ref().map(ShareDifficulty::as_f64),
        share_interval: config.vardiff.share_interval.as_secs(),
    })
}

fn log_settings(config: &BridgeConfig) {
    let vardiff = &config.vardiff;
    let max = match (&vardiff.max, vardiff.allow_above_network) {
        (Some(limit), true) => format_difficulty(limit),
        (Some(limit), false) => format!(
            "the lower of {} and the network difficulty",
            format_difficulty(limit)
        ),
        (None, false) => "the network difficulty".to_owned(),
        (None, true) => "the maximum representable difficulty".to_owned(),
    };
    tracing::info!(
        "share difficulty starts at {}, stays between {} and {max}, aiming at one share every {} s",
        format_difficulty(&vardiff.start),
        format_difficulty(&vardiff.min),
        vardiff.share_interval.as_secs()
    );
    let password = if config.password.is_some() {
        "required"
    } else {
        "not required"
    };
    tracing::info!(
        "up to {} miners, {} per address; password {password}",
        config.max_clients,
        config.max_clients_per_ip
    );
    if !config.allow.is_empty() {
        let ranges: Vec<_> = config.allow.iter().map(ToString::to_string).collect();
        tracing::info!("accepting miners only from {}", ranges.join(", "));
    }
    match &config.ban {
        Some(ban) => tracing::info!(
            "autoban on: {}s for {}% invalid shares in a batch of {}, or {} bad requests",
            ban.duration.as_secs(),
            ban.invalid_percent,
            ban.check_shares,
            ban.strikes
        ),
        None => tracing::info!("autoban off"),
    }
    if let Some(tag) = &config.tag {
        tracing::info!("every block is tagged \"{tag}\"");
    }
}
