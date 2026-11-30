use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, ValueEnum};
use std::{ffi::OsString, net::SocketAddr, path::PathBuf, time::Duration};
use tenrai_mining::{
    TenQMode,
    stratum::{Protocol, join_login, parse_worker, worker_name},
};
use tenrai_primitives::{
    Address, AddressNetwork, Hash384,
    net::{Host, bind_address, host_port, http_origin},
    params::{
        mining::{MINER_CPU_THREADS, STRATUM_RETRY_SECONDS},
        network::{MINER_METRICS_PORT, Ports},
    },
};
use tenrai_traidag::Network;

#[derive(Parser, Debug)]
#[command(
    name = "tenrai-miner",
    version,
    about = "TenQ miner for Tenrai: GPUs (OpenCL, CUDA) and CPUs, solo on a node or through a stratum bridge",
    args_override_self = true
)]
pub(crate) struct Cli {
    #[arg(
        long,
        value_name = "FILE",
        help = "JSON file with the same options; the command line wins"
    )]
    pub config: Option<PathBuf>,
    #[arg(
        short = 'a',
        long,
        env = "TENRAI_MINING_ADDRESS",
        value_parser = tenrai_mining::parse_address,
        help = "Payout address (stratum: login prefix)"
    )]
    pub mining_address: Option<String>,
    #[arg(
        short = 's',
        long,
        alias = "node-address",
        value_name = "HOST[:PORT]",
        help = "Mining control of the node, or its URL [default: 127.0.0.1 on the port of the address's network]"
    )]
    pub node: Option<String>,
    #[arg(
        long,
        value_name = "URL",
        value_delimiter = ',',
        help = "Mine through these servers, in failover order: HOST[:PORT] defaults to TLS; plain stratum+tcp:// is local-only"
    )]
    pub stratum: Vec<String>,
    #[arg(
        short = 'w',
        long,
        value_parser = parse_worker,
        help = "Worker name [default: host name]"
    )]
    pub worker: Option<String>,
    #[arg(short = 'p', long, env = "TENRAI_STRATUM_PASSWORD", default_value = "")]
    pub password: String,
    #[arg(
        long,
        requires = "stratum",
        help = "Mine for a pool: accept work that pays the pool address the server announces"
    )]
    pub pool: bool,
    #[arg(
        long,
        value_name = "FILE",
        help = "Extra PEM certificate to trust for stratum+tls and stratum2+tls"
    )]
    pub tls_ca: Option<PathBuf>,
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = STRATUM_RETRY_SECONDS,
        help = "Wait after every bridge in the list failed"
    )]
    pub retry_delay: u64,
    #[arg(long, value_name = "HEX", value_parser = Hash384::from_hex, help = "Refuse a node that serves another chain")]
    pub chain_id: Option<Hash384>,
    #[arg(
        long,
        value_parser = tenrai_mining::parse_tag,
        default_value = concat!("Tenrai Ref v", env!("CARGO_PKG_VERSION")),
        help = "Tag written into your blocks; a bridge may replace it with its pool name; empty for none"
    )]
    pub tag: String,
    #[arg(long, conflicts_with = "gpu_only")]
    pub cpu_only: bool,
    #[arg(long)]
    pub gpu_only: bool,
    #[arg(
        short = 't',
        long,
        value_parser = parse_threads,
        help = format!("CPU threads: a number, or all for every thread but the one or two that feed the GPUs [default: {MINER_CPU_THREADS}]")
    )]
    pub threads: Option<Threads>,
    #[arg(
        long,
        value_name = "THREADS",
        conflicts_with = "threads",
        help = "Mine on every CPU thread but this many, which stay free to feed the GPUs; 0 uses them all"
    )]
    pub reserve_threads: Option<usize>,
    #[arg(
        long,
        value_enum,
        default_value_t = GpuBackend::Auto,
        help = "GPU backend to start with; auto: CUDA 12.4 where NVRTC is installed, else OpenCL 3.0 or 2.0 with sub-groups where the card has them, then OpenCL 1.2"
    )]
    pub backend: GpuBackend,
    #[arg(long, help = "Do not try another backend when the chosen one fails")]
    pub no_fallback: bool,
    #[arg(
        short = 'g',
        long,
        value_delimiter = ',',
        help = "GPU indexes to use, see --list-devices"
    )]
    pub devices: Vec<usize>,
    #[arg(
        short = 'i',
        long,
        value_delimiter = ',',
        help = "Hashes per GPU launch, one value or one per GPU [default: tuned]"
    )]
    pub intensity: Vec<u32>,
    #[arg(
        long,
        value_name = "1-100",
        value_parser = clap::value_parser!(u8).range(1..=100),
        default_value_t = 100,
        help = "Target percentage of time spent running GPU mining batches"
    )]
    pub gpu_duty_cycle: u8,
    #[arg(
        long,
        value_name = "N,...",
        value_delimiter = ',',
        help = "Hashes per CPU batch, one value or one per thread [default: tuned]"
    )]
    pub cpu_batch: Vec<u32>,
    #[arg(
        long,
        help = "Do not tune each GPU and CPU thread for its hashrate; keep the standard batch sizes"
    )]
    pub no_autotune: bool,
    #[arg(
        long,
        value_name = "CELSIUS",
        help = "Pause a GPU at this temperature, resume 5 degrees below"
    )]
    pub temp_limit: Option<u32>,
    #[arg(
        long,
        value_enum,
        default_value_t = TenQExecution::Full,
        help = "light keeps only the TenQ cache instead of the 2 GiB dataset; CPU and GPU compute dataset nodes from it, far slower"
    )]
    pub tenq_mode: TenQExecution,
    #[arg(
        long,
        help = "Do not build the next epoch's dataset ahead of time; saves memory, but mining pauses while it is built"
    )]
    pub no_tenq_prefetch: bool,
    #[arg(long)]
    pub list_devices: bool,
    #[arg(long, value_name = "NETWORK", num_args = 0..=1, default_missing_value = "mainnet", help = "Measure the hashrate on a synthetic job")]
    pub benchmark: Option<BenchmarkNetwork>,
    #[arg(
        long,
        value_name = "IP[:PORT]",
        help = "Address of the dashboard and the JSON statistics [default: 127.0.0.1 on the port of the address's network]"
    )]
    pub api_bind: Option<String>,
    #[arg(long, help = "Serve neither the dashboard nor the JSON statistics")]
    pub no_api: bool,
    #[arg(long, help = "Serve the JSON statistics without the dashboard")]
    pub no_dashboard: bool,
    #[arg(
        long,
        value_name = "IP[:PORT]",
        value_parser = |value: &str| bind(value, MINER_METRICS_PORT),
        help = "Serve Prometheus metrics at /metrics on this address; off unless given"
    )]
    pub metrics_bind: Option<SocketAddr>,
    #[arg(long, value_name = "SECONDS", default_value_t = 30)]
    pub report_interval: u64,
    #[arg(long, help = "Exit after the first accepted block or share")]
    pub once: bool,
    #[arg(short = 'd', long)]
    pub debug: bool,
    #[arg(long)]
    pub log_file: Option<PathBuf>,
    #[arg(long)]
    pub no_color: bool,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum TenQExecution {
    Full,
    Light,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub(crate) enum GpuBackend {
    Auto,
    #[value(name = "opencl-3.0")]
    OpenCl30,
    #[value(name = "opencl-1.2")]
    OpenCl12,
    Cuda,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum BenchmarkNetwork {
    Development,
    Mainnet,
}

/// CPU threads to mine on: a number, or all but the ones kept free for the GPUs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Threads {
    All,
    Count(usize),
}

fn parse_threads(value: &str) -> Result<Threads, String> {
    match value {
        "all" => Ok(Threads::All),
        number => number
            .parse()
            .ok()
            .filter(|count| *count > 0)
            .map(Threads::Count)
            .ok_or_else(|| "expected a number of threads from 1, or all".to_owned()),
    }
}

/// How a GPU or a CPU thread picks its batch size.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Tuning {
    Auto,
    Standard,
    Fixed(u32),
}

pub(crate) struct Settings {
    pub mode: Mode,
    pub tenq_mode: TenQMode,
    pub tenq_prefetch: bool,
    pub cpu: bool,
    pub gpu: bool,
    pub threads: Option<Threads>,
    pub reserve_threads: Option<usize>,
    pub backend: GpuBackend,
    pub fallback: bool,
    pub devices: Vec<usize>,
    pub intensity: Vec<u32>,
    pub gpu_duty_cycle: u8,
    pub cpu_batch: Vec<u32>,
    pub autotune: bool,
    pub temp_limit: Option<u32>,
    pub api_bind: Option<SocketAddr>,
    pub dashboard: bool,
    pub metrics_bind: Option<SocketAddr>,
    pub report_interval: Duration,
    pub once: bool,
}

pub(crate) enum Mode {
    Node(NodeSettings),
    Stratum(StratumSettings),
    Benchmark(Network),
}

pub(crate) struct NodeSettings {
    pub url: String,
    pub mining_address: String,
    pub tag: String,
    pub chain_id: Option<Hash384>,
}

pub(crate) struct StratumSettings {
    pub pools: Vec<Pool>,
    pub chain_id: Option<Hash384>,
    pub mining_address: String,
    pub tag: String,
    pub login: String,
    pub worker: String,
    pub password: String,
    pub allow_pool: bool,
    pub tls_ca: Option<PathBuf>,
    pub retry_delay: Duration,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Pool {
    pub url: String,
    pub host: String,
    pub port: u16,
    pub tls: bool,
    pub protocol: Protocol,
}

fn bind(value: &str, default_port: u16) -> Result<SocketAddr, String> {
    bind_address(value, default_port).ok_or_else(|| "expected an IP or IP:PORT".into())
}

pub(crate) fn parse(args: Vec<OsString>) -> Result<Cli> {
    let cli = Cli::try_parse_from(&args)?;
    let path = match &cli.config {
        Some(path) => path.clone(),
        None => match default_config() {
            Some(path) => path,
            None => return Ok(cli),
        },
    };
    let mut cli = Cli::try_parse_from(tenrai_mining::config::merge(args, &path)?)?;
    cli.config = Some(path);
    Ok(cli)
}

fn default_config() -> Option<PathBuf> {
    let path = tenrai_mining::config::default_path("tenrai-miner.json")?;
    match tenrai_mining::config::create_default(&path, &<Cli as clap::CommandFactory>::command()) {
        Ok(true) => eprintln!("created {} with the default settings", path.display()),
        Ok(false) => {}
        Err(_) if path.is_file() => {}
        Err(_) => return None,
    }
    Some(path)
}

impl Settings {
    pub(crate) fn from_cli(cli: Cli) -> Result<Self> {
        let ports = cli
            .mining_address
            .as_deref()
            .and_then(|address| Address::parse(address).ok())
            .map_or(AddressNetwork::Mainnet, |parsed| parsed.network)
            .ports();
        let api_bind = match (&cli.api_bind, cli.no_api) {
            (_, true) => None,
            (Some(value), false) => Some(
                bind_address(value, ports.miner_api)
                    .with_context(|| format!("--api-bind {value} is neither an IP nor IP:PORT"))?,
            ),
            (None, false) => Some(SocketAddr::from(([127, 0, 0, 1], ports.miner_api))),
        };
        let worker = cli.worker.clone().unwrap_or_else(host_name);
        let mode = if let Some(network) = cli.benchmark {
            Mode::Benchmark(match network {
                BenchmarkNetwork::Development => Network::Development,
                BenchmarkNetwork::Mainnet => Network::Mainnet,
            })
        } else if cli.stratum.is_empty() {
            Mode::Node(NodeSettings {
                url: http_origin(cli.node.as_deref().unwrap_or("127.0.0.1"), ports.mining),
                mining_address: cli
                    .mining_address
                    .with_context(|| crate::ask::missing(cli.config.as_deref()))?,
                tag: cli.tag,
                chain_id: cli.chain_id,
            })
        } else {
            let mining_address = cli
                .mining_address
                .with_context(|| crate::ask::missing(cli.config.as_deref()))?;
            if let Some(chain_id) = cli.chain_id
                && Address::parse(&mining_address)
                    .is_ok_and(|parsed| parsed.network == AddressNetwork::Mainnet)
            {
                tenrai_traidag::require_mainnet_chain_anchor(Network::Mainnet, chain_id)?;
            }
            Mode::Stratum(StratumSettings {
                chain_id: cli.chain_id,
                pools: cli
                    .stratum
                    .iter()
                    .map(|url| Pool::parse(url, ports))
                    .collect::<Result<_>>()?,
                login: join_login(&mining_address, &worker),
                mining_address,
                tag: cli.tag,
                worker,
                password: cli.password,
                allow_pool: cli.pool,
                tls_ca: cli.tls_ca,
                retry_delay: Duration::from_secs(cli.retry_delay.max(1)),
            })
        };
        ensure!(
            !cli.intensity.contains(&0),
            "--intensity values must be positive"
        );
        ensure!(
            !cli.cpu_batch.contains(&0),
            "--cpu-batch values must be positive"
        );
        let tenq_mode = match cli.tenq_mode {
            TenQExecution::Full => TenQMode::Full,
            TenQExecution::Light => TenQMode::Light,
        };
        Ok(Self {
            mode,
            tenq_mode,
            tenq_prefetch: !cli.no_tenq_prefetch,
            cpu: !cli.gpu_only,
            gpu: !cli.cpu_only,
            threads: cli.threads,
            reserve_threads: cli.reserve_threads,
            backend: cli.backend,
            fallback: !cli.no_fallback,
            devices: cli.devices,
            intensity: cli.intensity,
            gpu_duty_cycle: cli.gpu_duty_cycle,
            cpu_batch: cli.cpu_batch,
            autotune: !cli.no_autotune,
            temp_limit: cli.temp_limit,
            api_bind,
            dashboard: !cli.no_dashboard,
            metrics_bind: cli.metrics_bind,
            report_interval: Duration::from_secs(cli.report_interval.max(5)),
            once: cli.once,
        })
    }

    pub(crate) fn gpu_tuning(&self, position: usize) -> Tuning {
        self.tuning(&self.intensity, position)
    }

    pub(crate) fn cpu_tuning(&self, thread: usize) -> Tuning {
        self.tuning(&self.cpu_batch, thread)
    }

    /// One value holds for every device, a list for the devices it names; the rest are tuned.
    fn tuning(&self, fixed: &[u32], position: usize) -> Tuning {
        let fixed = match fixed {
            [] => None,
            [all] => Some(*all),
            values => values.get(position).copied(),
        };
        match fixed {
            Some(batch) => Tuning::Fixed(batch),
            None if self.autotune => Tuning::Auto,
            None => Tuning::Standard,
        }
    }
}

impl Pool {
    pub(crate) fn parse(url: &str, ports: Ports) -> Result<Self> {
        let (scheme, rest) = url.split_once("://").unwrap_or(("stratum+tls", url));
        let (protocol, tls) = match scheme {
            "stratum+tcp" | "stratum" => (Protocol::V1, false),
            "stratum+tls" | "stratum+ssl" => (Protocol::V1, true),
            "stratum2+tls" => (Protocol::V2, true),
            "stratum2+tcp" | "stratum2" => bail!("V2 runs over TLS only; use stratum2+tls://"),
            other => bail!(
                "unsupported stratum scheme {other}; use stratum+tcp, stratum+tls or stratum2+tls"
            ),
        };
        let default_port = match (protocol, tls) {
            (Protocol::V2, _) => ports.stratum_v2,
            (Protocol::V1, true) => ports.stratum_tls,
            (Protocol::V1, false) => ports.stratum,
        };
        let (host, port) =
            host_port(rest.trim_end_matches('/'), default_port).with_context(|| {
                format!(
                    "stratum URL {url} needs a host, and a port from 1 to 65535 if it names one"
                )
            })?;
        if !tls && !local_plain_host(host) {
            bail!(
                "plain Stratum is only allowed on localhost; use stratum+tls:// with the remote TLS port"
            );
        }
        let host = match host {
            Host::Ip(ip) => ip.to_string(),
            Host::Name(name) => name.to_owned(),
        };
        let authority = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        Ok(Self {
            url: format!("{}://{authority}:{port}", protocol.scheme(tls)),
            host,
            port,
            tls,
            protocol,
        })
    }

    /// Where a server's reconnect request leads: the same host, perhaps another port.
    pub(crate) fn moved(&self, host: &str, port: u16) -> Result<Self> {
        ensure!(
            host.is_empty() || host.eq_ignore_ascii_case(&self.host),
            "{} asked to move to {host}, another host; not following",
            self.url
        );
        let port = if port == 0 { self.port } else { port };
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        Ok(Self {
            url: format!("{}://{host}:{port}", self.protocol.scheme(self.tls)),
            port,
            ..self.clone()
        })
    }
}

fn local_plain_host(host: Host<'_>) -> bool {
    match host {
        Host::Ip(ip) => ip.is_loopback(),
        Host::Name(name) => name.eq_ignore_ascii_case("localhost"),
    }
}

fn host_name() -> String {
    ["COMPUTERNAME", "HOSTNAME"]
        .iter()
        .find_map(|name| std::env::var(name).ok())
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .map(|name| name.trim().to_owned())
        .filter(|name| !name.is_empty())
        .map_or_else(|| "rig".to_owned(), |name| worker_name(&name))
}

#[cfg(test)]
#[path = "tests/cli.rs"]
mod tests;
