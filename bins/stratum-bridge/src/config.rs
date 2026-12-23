use crate::{
    bans::BanPolicy,
    cidr::IpRange,
    cli::{Cli, TenQExecution},
    session::{Transport, WebOrigins},
    vardiff::VardiffSettings,
};
use anyhow::{Context, Result, bail};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};
use tenrai_mining::{
    TenQMode,
    stratum::{Protocol, ShareDifficulty},
};
use tenrai_primitives::{
    Hash384,
    net::{bind_address, http_origin},
    params::{
        mining::{BAN_STRIKES, CLIENT_LIMIT},
        network::Ports,
    },
};
use tokio_rustls::TlsAcceptor;

const MAX_VERIFY_CONCURRENCY: usize = 64;
const MAX_CANDIDATE_CONCURRENCY: usize = 32;
const MAX_CANDIDATE_QUEUE: usize = 4_096;
const MAX_URL_CHARS: usize = 512;
const OWN_CERTIFICATE: &str = "tenrai-stratum-bridge.crt";
const OWN_KEY: &str = "tenrai-stratum-bridge.key";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ListenerConfig {
    pub(crate) address: SocketAddr,
    pub(crate) tls: bool,
    pub(crate) protocol: Protocol,
    pub(crate) web: bool,
}

pub struct BridgeConfig {
    pub(crate) node: String,
    pub(crate) chain_id: Option<Hash384>,
    pub(crate) listeners: Vec<ListenerConfig>,
    pub(crate) tls_v1: Option<TlsAcceptor>,
    pub(crate) tls_v2: Option<TlsAcceptor>,
    pub(crate) web_origins: WebOrigins,
    pub(crate) password: Option<String>,
    pub(crate) allow: Vec<IpRange>,
    pub(crate) max_clients: u32,
    pub(crate) max_clients_per_ip: u32,
    pub(crate) tag: Option<String>,
    pub(crate) tenq_mode: TenQMode,
    pub(crate) tenq_prefetch: bool,
    pub(crate) vardiff: VardiffSettings,
    pub(crate) verify_concurrency: usize,
    pub(crate) candidate_concurrency: usize,
    pub(crate) candidate_queue: usize,
    pub(crate) ban: Option<BanPolicy>,
    pub(crate) api_bind: Option<SocketAddr>,
    pub(crate) dashboard: bool,
    pub(crate) explorer_url: Option<String>,
    pub(crate) metrics_bind: Option<SocketAddr>,
    pub(crate) stats_interval: Duration,
}

impl BridgeConfig {
    pub fn from_cli(cli: &Cli) -> Result<Self> {
        let program = tenrai_mining::config::default_path(OWN_CERTIFICATE);
        Self::build(cli, program.as_deref().and_then(Path::parent))
    }

    /// `folder` takes the certificate the bridge creates when TLS listeners come without one.
    pub(crate) fn build(cli: &Cli, folder: Option<&Path>) -> Result<Self> {
        let ports = cli.network.ports();
        let listeners = listeners(cli, ports)?;
        let password = cli
            .password_file
            .as_deref()
            .map(read_password)
            .transpose()?;
        for listener in &listeners {
            let remote = !listener.address.ip().is_loopback();
            if remote && !listener.tls {
                bail!(
                    "plain listener on {} must use loopback; use TLS or put a TLS proxy in front of a loopback listener",
                    listener.address
                );
            }
            if remote && password.is_none() && cli.allow.is_empty() && !cli.public {
                bail!(
                    "{} would accept miners from anywhere; set --password-file or --allow, or pass --public",
                    listener.address
                );
            }
        }
        let encrypted = listeners.iter().any(|listener| listener.tls);
        if !encrypted && (cli.tls_cert.is_some() || !cli.tls_name.is_empty()) {
            bail!(
                "--tls-cert, --tls-key and --tls-name need a --listen-tls or --listen-v2-tls listener"
            );
        }
        let files = match (&cli.tls_cert, &cli.tls_key) {
            (Some(cert), Some(key)) => Some((cert.clone(), key.clone())),
            _ if encrypted => Some(own_certificate(cli, &listeners, folder)?),
            _ => None,
        };
        let acceptor = |protocol: Protocol| -> Result<Option<TlsAcceptor>> {
            let Some((cert, key)) = &files else {
                return Ok(None);
            };
            if !listeners
                .iter()
                .any(|listener| listener.tls && listener.protocol == protocol)
            {
                return Ok(None);
            }
            tenrai_transport::acceptor(cert, key, protocol.alpn())
                .context("cannot configure post-quantum Stratum TLS")
                .map(Some)
        };
        let (tls_v1, tls_v2) = (acceptor(Protocol::V1)?, acceptor(Protocol::V2)?);
        if cli.max_clients == 0 || cli.max_clients > CLIENT_LIMIT {
            bail!("--max-clients must be between 1 and {CLIENT_LIMIT}");
        }
        if cli.max_clients_per_ip == 0 || cli.max_clients_per_ip > cli.max_clients {
            bail!("--max-clients-per-ip must be between 1 and --max-clients");
        }
        let vardiff = vardiff(cli)?;
        let verify_concurrency = concurrency(
            cli.verify_concurrency,
            MAX_VERIFY_CONCURRENCY,
            "verify concurrency",
        )?;
        let candidate_concurrency = concurrency(
            cli.candidate_concurrency,
            MAX_CANDIDATE_CONCURRENCY,
            "candidate concurrency",
        )?;
        if cli.candidate_queue == 0 || cli.candidate_queue > MAX_CANDIDATE_QUEUE {
            bail!("candidate queue must be between 1 and {MAX_CANDIDATE_QUEUE} entries");
        }
        Ok(Self {
            node: http_origin(cli.node.as_deref().unwrap_or("127.0.0.1"), ports.mining),
            chain_id: cli.chain_id,
            listeners,
            tls_v1,
            tls_v2,
            web_origins: WebOrigins::parse(&cli.ws_origin)?,
            password,
            allow: cli.allow.clone(),
            max_clients: cli.max_clients,
            max_clients_per_ip: cli.max_clients_per_ip,
            tag: cli.tag.clone(),
            tenq_prefetch: !cli.no_tenq_prefetch,
            tenq_mode: match cli.tenq_mode {
                TenQExecution::Full => TenQMode::Full,
                TenQExecution::Light => TenQMode::Light,
            },
            vardiff,
            verify_concurrency,
            candidate_concurrency,
            candidate_queue: cli.candidate_queue,
            ban: ban_policy(cli)?,
            api_bind: match (&cli.api_bind, cli.no_api) {
                (_, true) => None,
                (Some(value), false) => Some(bind(value, ports.stratum_api, "--api-bind")?),
                (None, false) => Some(SocketAddr::from(([127, 0, 0, 1], ports.stratum_api))),
            },
            dashboard: !cli.no_dashboard,
            explorer_url: explorer_url(&cli.explorer_url)?,
            metrics_bind: cli.metrics_bind,
            stats_interval: Duration::from_secs(cli.stats_interval.max(5)),
        })
    }
}

impl BridgeConfig {
    pub(crate) fn transport(&self, listener: &ListenerConfig) -> Transport {
        let acceptor = match (listener.tls, listener.protocol) {
            (false, _) => None,
            (true, Protocol::V1) => self.tls_v1.clone(),
            (true, Protocol::V2) => self.tls_v2.clone(),
        };
        match acceptor {
            _ if listener.web => Transport::Web(self.web_origins.clone()),
            Some(acceptor) => Transport::Tls(acceptor),
            None => Transport::Plain,
        }
    }
}

fn bind(value: &str, default_port: u16, option: &str) -> Result<SocketAddr> {
    bind_address(value, default_port)
        .with_context(|| format!("{option} {value} is neither an IP nor IP:PORT"))
}

/// Creates the local bridge certificate on first TLS startup, including listener addresses and `--tls-name` values.
fn own_certificate(
    cli: &Cli,
    listeners: &[ListenerConfig],
    folder: Option<&Path>,
) -> Result<(PathBuf, PathBuf)> {
    let Some(folder) = folder else {
        bail!("cannot tell the program's folder; pass --tls-cert and --tls-key");
    };
    let mut names = vec![
        "localhost".to_owned(),
        "127.0.0.1".to_owned(),
        "::1".to_owned(),
    ];
    names.extend(
        listeners
            .iter()
            .filter(|listener| listener.tls && !listener.address.ip().is_unspecified())
            .map(|listener| listener.address.ip().to_string()),
    );
    for name in &cli.tls_name {
        let name = name.trim();
        let plain = name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'));
        if name.is_empty() || name.len() > 253 || !plain {
            bail!("--tls-name takes a host name or an IP address");
        }
        names.push(name.to_owned());
    }
    let mut kept: Vec<String> = Vec::new();
    for name in names {
        if !kept.contains(&name) {
            kept.push(name);
        }
    }
    let (cert, key) = (folder.join(OWN_CERTIFICATE), folder.join(OWN_KEY));
    let created = tenrai_transport::create_self_signed(&cert, &key, &kept).with_context(|| {
        format!(
            "cannot create the bridge's certificate in {}; pass --tls-cert and --tls-key",
            folder.display()
        )
    })?;
    if created {
        tracing::info!(
            "created the certificate {} for {}; miners trust it with --tls-ca",
            cert.display(),
            kept.join(", ")
        );
    }
    Ok((cert, key))
}

fn listeners(cli: &Cli, ports: Ports) -> Result<Vec<ListenerConfig>> {
    let v1_given = !cli.listen.is_empty() || !cli.listen_tls.is_empty();
    if cli.no_v1 && v1_given {
        bail!("--no-v1 cannot be combined with --listen or --listen-tls");
    }
    if cli.no_v1 && cli.listen_v2_tls.is_empty() {
        bail!("--no-v1 needs a --listen-v2-tls listener");
    }
    let groups = [
        (
            &cli.listen,
            "--listen",
            ports.stratum,
            Protocol::V1,
            false,
            false,
        ),
        (
            &cli.listen_tls,
            "--listen-tls",
            ports.stratum_tls,
            Protocol::V1,
            true,
            false,
        ),
        (
            &cli.listen_v2_tls,
            "--listen-v2-tls",
            ports.stratum_v2,
            Protocol::V2,
            true,
            false,
        ),
        (
            &cli.listen_ws,
            "--listen-ws",
            ports.stratum_ws,
            Protocol::V1,
            false,
            true,
        ),
    ];
    let mut listeners = Vec::new();
    for (values, option, port, protocol, tls, web) in groups {
        for value in values {
            listeners.push(ListenerConfig {
                address: bind(value, port, option)?,
                tls,
                protocol,
                web,
            });
        }
    }
    if !cli.no_v1 && !v1_given {
        listeners.insert(
            0,
            ListenerConfig {
                address: SocketAddr::from(([127, 0, 0, 1], ports.stratum)),
                tls: false,
                protocol: Protocol::V1,
                web: false,
            },
        );
    }
    for (index, listener) in listeners.iter().enumerate() {
        if listeners[..index]
            .iter()
            .any(|other| other.address == listener.address)
        {
            bail!("{} is listed twice", listener.address);
        }
    }
    Ok(listeners)
}

fn vardiff(cli: &Cli) -> Result<VardiffSettings> {
    if cli.min_difficulty < ShareDifficulty::one() || cli.start_difficulty < cli.min_difficulty {
        bail!("--start-difficulty must not be below --min-difficulty, and both at least 1");
    }
    if cli
        .max_difficulty
        .as_ref()
        .is_some_and(|max| max < &cli.start_difficulty)
    {
        bail!("--max-difficulty must not be below --start-difficulty");
    }
    if !(1..=3_600).contains(&cli.share_interval) {
        bail!("--share-interval must be between 1 and 3600 seconds");
    }
    Ok(VardiffSettings {
        public: cli.public,
        start: cli.start_difficulty.clone(),
        min: cli.min_difficulty.clone(),
        max: cli.max_difficulty.clone(),
        share_interval: Duration::from_secs(cli.share_interval),
        allow_above_network: cli.allow_share_difficulty_above_network,
    })
}

fn ban_policy(cli: &Cli) -> Result<Option<BanPolicy>> {
    if !cli.autoban {
        return Ok(None);
    }
    if cli.ban_time == 0 {
        bail!("--ban-time must be at least 1 second");
    }
    if !(1..=100).contains(&cli.ban_invalid_percent) {
        bail!("--ban-invalid-percent must be between 1 and 100");
    }
    if cli.ban_check_shares == 0 {
        bail!("--ban-check-shares must be at least 1");
    }
    Ok(Some(BanPolicy {
        duration: Duration::from_secs(cli.ban_time),
        invalid_percent: cli.ban_invalid_percent,
        check_shares: cli.ban_check_shares,
        strikes: BAN_STRIKES,
    }))
}

fn explorer_url(text: &str) -> Result<Option<String>> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    let web = text.starts_with("https://") || text.starts_with("http://");
    let unsafe_char = |c: char| c.is_whitespace() || c.is_control() || "?#\"'<>\\`".contains(c);
    if !web || text.len() > MAX_URL_CHARS || text.chars().any(unsafe_char) {
        bail!("--explorer-url must be an http or https URL without a query or fragment");
    }
    Ok(Some(if text.ends_with('/') {
        text.to_owned()
    } else {
        format!("{text}/")
    }))
}

fn concurrency(requested: usize, maximum: usize, label: &str) -> Result<usize> {
    let value = if requested == 0 {
        std::thread::available_parallelism().map_or(1, |count| count.get().min(maximum))
    } else {
        requested
    };
    if value > maximum {
        bail!("{label} must not exceed {maximum}");
    }
    Ok(value)
}

fn read_password(path: &Path) -> Result<String> {
    let value =
        std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    let value = value.trim_end_matches(['\r', '\n']).to_owned();
    if value.is_empty() {
        bail!("the password file is empty");
    }
    Ok(value)
}

#[cfg(test)]
#[path = "tests/config.rs"]
mod tests;
