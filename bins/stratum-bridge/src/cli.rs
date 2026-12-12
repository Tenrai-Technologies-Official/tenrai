use crate::cidr::IpRange;
use clap::{Parser, ValueEnum};
use std::{ffi::OsString, net::SocketAddr, path::PathBuf};
use tenrai_mining::stratum::ShareDifficulty;
use tenrai_primitives::{
    AddressNetwork, Hash384,
    params::{
        mining::{
            BAN_CHECK_SHARES, BAN_INVALID_PERCENT, BAN_SECONDS, MAX_CLIENTS, MAX_CLIENTS_PER_IP,
            MIN_SHARE_DIFFICULTY, SHARE_INTERVAL, START_SHARE_DIFFICULTY,
        },
        network::{EXPLORER_URL, STRATUM_METRICS_PORT},
    },
};

#[derive(Parser)]
#[command(
    name = "tenrai-stratum-bridge",
    version,
    about = "Serves Tenrai node work to miners over tenrai-mining-v1, and over tenrai-mining-v2 when asked",
    args_override_self = true
)]
pub struct Cli {
    #[arg(
        long,
        value_name = "FILE",
        help = "JSON file with the same options; the command line wins"
    )]
    pub config: Option<PathBuf>,
    #[arg(
        long,
        value_name = "NETWORK",
        default_value = "mainnet",
        value_parser = network,
        help = "mainnet, testnet or development; every network has its own default ports"
    )]
    pub network: AddressNetwork,
    #[arg(
        short = 's',
        long,
        alias = "node-address",
        value_name = "HOST[:PORT]",
        help = "Mining control of the node, or its URL [default: 127.0.0.1 on the network's port]"
    )]
    pub node: Option<String>,
    #[arg(long, value_name = "HEX", value_parser = Hash384::from_hex, help = "Refuse a node that serves another chain")]
    pub chain_id: Option<Hash384>,
    #[arg(
        short = 'l',
        long,
        alias = "bind",
        value_name = "IP[:PORT]",
        value_delimiter = ',',
        help = "Plain V1 listener for this machine, repeatable [default: 127.0.0.1 on the network's stratum port]"
    )]
    pub listen: Vec<String>,
    #[arg(
        long,
        value_name = "IP[:PORT]",
        value_delimiter = ',',
        help = "V1 TLS listener, repeatable; without --tls-cert and --tls-key the bridge creates a certificate"
    )]
    pub listen_tls: Vec<String>,
    #[arg(
        long,
        value_name = "IP[:PORT]",
        value_delimiter = ',',
        help = "V2 listener, always TLS, repeatable; without --tls-cert and --tls-key the bridge creates a certificate"
    )]
    pub listen_v2_tls: Vec<String>,
    #[arg(
        long,
        value_name = "IP[:PORT]",
        value_delimiter = ',',
        help = "V1 over WebSocket for a local TLS proxy, repeatable"
    )]
    pub listen_ws: Vec<String>,
    #[arg(
        long,
        value_name = "ORIGIN",
        value_delimiter = ',',
        requires = "listen_ws",
        help = "Only pages of these origins may mine over WebSocket, e.g. https://miner.example [default: any page]"
    )]
    pub ws_origin: Vec<String>,
    #[arg(long, help = "Open no V1 listener, not even the default one")]
    pub no_v1: bool,
    #[arg(long, value_name = "FILE", requires = "tls_key")]
    pub tls_cert: Option<PathBuf>,
    #[arg(long, value_name = "FILE", requires = "tls_cert")]
    pub tls_key: Option<PathBuf>,
    #[arg(
        long,
        value_name = "NAME",
        value_delimiter = ',',
        conflicts_with = "tls_cert",
        help = "Host name or IP miners connect to, for the certificate the bridge creates, repeatable"
    )]
    pub tls_name: Vec<String>,
    #[arg(
        long,
        value_name = "FILE",
        help = "Miners must send the password in this file"
    )]
    pub password_file: Option<PathBuf>,
    #[arg(
        long,
        value_name = "RANGE",
        value_delimiter = ',',
        help = "Accept miners only from these addresses or ranges, e.g. 192.168.1.0/24"
    )]
    pub allow: Vec<IpRange>,
    #[arg(long, help = "Accept miners from anywhere without a password")]
    pub public: bool,
    #[arg(long, value_name = "COUNT", default_value_t = MAX_CLIENTS)]
    pub max_clients: u32,
    #[arg(
        long,
        value_name = "COUNT",
        default_value_t = MAX_CLIENTS_PER_IP,
        help = "Connections from one IPv4 address or IPv6 /64"
    )]
    pub max_clients_per_ip: u32,
    #[arg(
        long,
        value_parser = tenrai_mining::parse_tag,
        help = "Write this tag, e.g. a pool name, instead of each miner's own"
    )]
    pub tag: Option<String>,
    #[arg(long, value_enum, default_value_t = TenQExecution::Full)]
    pub tenq_mode: TenQExecution,
    #[arg(
        long,
        help = "Do not build the next epoch's dataset ahead of time; saves memory, but mining pauses while it is built"
    )]
    pub no_tenq_prefetch: bool,
    #[arg(long, default_value = START_SHARE_DIFFICULTY)]
    pub start_difficulty: ShareDifficulty,
    #[arg(long, default_value = MIN_SHARE_DIFFICULTY)]
    pub min_difficulty: ShareDifficulty,
    #[arg(
        long,
        help = "Maximum share difficulty before applying the network cap"
    )]
    pub max_difficulty: Option<ShareDifficulty>,
    #[arg(long, help = "Allow a share target stricter than the block target")]
    pub allow_share_difficulty_above_network: bool,
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = SHARE_INTERVAL,
        help = "Time between two shares of one worker that vardiff aims for"
    )]
    pub share_interval: u64,
    #[arg(
        long,
        value_name = "COUNT",
        default_value_t = 0,
        help = "Concurrent TenQ share checks; 0 uses the host CPU count"
    )]
    pub verify_concurrency: usize,
    #[arg(
        long,
        value_name = "COUNT",
        default_value_t = 0,
        help = "Concurrent node candidate submissions; 0 uses the host CPU count"
    )]
    pub candidate_concurrency: usize,
    #[arg(
        long,
        value_name = "COUNT",
        default_value_t = 512,
        help = "Maximum verified block candidates waiting for the node"
    )]
    pub candidate_queue: usize,
    #[arg(long, help = "Ban addresses that send invalid shares or bad requests")]
    pub autoban: bool,
    #[arg(long, value_name = "SECONDS", default_value_t = BAN_SECONDS)]
    pub ban_time: u64,
    #[arg(long, value_name = "PERCENT", default_value_t = BAN_INVALID_PERCENT)]
    pub ban_invalid_percent: u8,
    #[arg(long, value_name = "SHARES", default_value_t = BAN_CHECK_SHARES)]
    pub ban_check_shares: u32,
    #[arg(
        long,
        value_name = "IP[:PORT]",
        help = "Address of the dashboard and the JSON statistics [default: 127.0.0.1 on the network's port]"
    )]
    pub api_bind: Option<String>,
    #[arg(long, help = "Serve neither the dashboard nor the JSON statistics")]
    pub no_api: bool,
    #[arg(long, help = "Serve the JSON statistics without the dashboard")]
    pub no_dashboard: bool,
    #[arg(
        long,
        value_name = "URL",
        default_value = EXPLORER_URL,
        help = "Block explorer the dashboard links blocks and heights to; empty turns the links off"
    )]
    pub explorer_url: String,
    #[arg(
        long,
        value_name = "IP[:PORT]",
        value_parser = |value: &str| bind(value, STRATUM_METRICS_PORT),
        help = "Serve Prometheus metrics at /metrics on this address; off unless given"
    )]
    pub metrics_bind: Option<SocketAddr>,
    #[arg(long, value_name = "SECONDS", default_value_t = 30)]
    pub stats_interval: u64,
    #[arg(short = 'd', long)]
    pub debug: bool,
    #[arg(long)]
    pub log_file: Option<PathBuf>,
    #[arg(long)]
    pub no_color: bool,
}

fn network(value: &str) -> Result<AddressNetwork, String> {
    AddressNetwork::from_name(value)
        .ok_or_else(|| "expected mainnet, testnet or development".into())
}

fn bind(value: &str, default_port: u16) -> Result<SocketAddr, String> {
    tenrai_primitives::net::bind_address(value, default_port)
        .ok_or_else(|| "expected an IP or IP:PORT".into())
}

#[derive(Clone, Copy, ValueEnum)]
pub enum TenQExecution {
    Full,
    Light,
}

pub fn parse_cli(args: Vec<OsString>) -> anyhow::Result<Cli> {
    let cli = Cli::try_parse_from(&args)?;
    let path = match &cli.config {
        Some(path) => path.clone(),
        None => match default_config() {
            Some(path) => path,
            None => return Ok(cli),
        },
    };
    Ok(Cli::try_parse_from(tenrai_mining::config::merge(
        args, &path,
    )?)?)
}

fn default_config() -> Option<PathBuf> {
    let path = tenrai_mining::config::default_path("tenrai-stratum-bridge.json")?;
    match tenrai_mining::config::create_default(&path, &<Cli as clap::CommandFactory>::command()) {
        Ok(true) => eprintln!("created {} with the default settings", path.display()),
        Ok(false) => {}
        Err(_) if path.is_file() => {}
        Err(_) => return None,
    }
    Some(path)
}
