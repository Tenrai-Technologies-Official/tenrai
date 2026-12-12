use clap::{
    Args, Parser, Subcommand, ValueEnum,
    builder::{PossibleValuesParser, TypedValueParser},
};
use serde::Deserialize;
use std::path::PathBuf;
use tenrai_node::TraiDagNetwork;
use tenrai_primitives::params::{
    network::NODE_METRICS_PORT,
    node::{
        BOOTSTRAP_INBOUND_CONNECTIONS, BOOTSTRAP_OUTBOUND_CONNECTIONS, MAX_PRUNE_DAYS,
        MIN_PRUNE_DAYS, PUBLIC_CONNECTIONS_PER_IP, PUBLIC_MAX_CONNECTIONS,
        PUBLIC_OUTBOUND_CONNECTIONS, RELAY_FANOUT, TENQ_PREFETCH_HEIGHTS,
    },
};

#[derive(Parser)]
#[command(name = "tenraid", version, about = "Tenrai full node")]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Command,
    #[command(flatten)]
    pub(crate) log: LogArgs,
}

#[derive(Subcommand)]
pub(crate) enum Command {
    #[command(about = "Start the node")]
    Run(Box<RunArgs>),
    #[command(about = "Create the chain database from the genesis manifest")]
    Init(ChainArgs),
    #[command(about = "Print the finalized head")]
    Inspect(ChainArgs),
    #[command(about = "Print the chain ID and genesis ID of the genesis manifest")]
    Genesis(ChainArgs),
    #[command(about = "Open the chain database, check it and print the finalized head")]
    VerifyStore(ChainArgs),
    #[command(about = "Delete the chain database; node identity and peer book stay")]
    ResetDb(ResetArgs),
    #[command(about = "Forget every learned peer; configured peers stay")]
    ResetPeers(ResetArgs),
    #[command(about = "Print the endpoint bytes for validator registration")]
    ValidatorEndpoint(ValidatorEndpointArgs),
    #[command(
        about = "Prepare the local signer journal for an active genesis validator",
        long_about = "Prepare the local signer journal for an active genesis validator.\n\n\
                      This one-time local operation is only valid before the first finalized cut. \
                      Stop any former validator process before using it. It does not make copying \
                      a validator key safe."
    )]
    PrepareGenesisValidatorSigner(PrepareGenesisValidatorSignerArgs),
    #[command(
        about = "Delete the node identity; the next start creates a new one",
        long_about = "Delete the node identity; the next start creates a new one.\n\n\
                      Peers that connect with the old --peer value and wallets that trust the \
                      old signing identity have to be given the new one. Validator overlay keys \
                      stay."
    )]
    ResetIdentity(ResetArgs),
}

#[derive(Args, Clone, Debug, Default)]
pub(crate) struct LogArgs {
    #[arg(
        short = 'd',
        long,
        global = true,
        help = "Log debug detail for developers"
    )]
    pub(crate) debug: bool,
    #[arg(
        long,
        global = true,
        value_name = "FILE",
        help = "Also append the log to FILE"
    )]
    pub(crate) log_file: Option<PathBuf>,
    #[arg(long, global = true, help = "Plain console log without colors")]
    pub(crate) no_color: bool,
}

#[derive(Args, Clone, Debug, Default)]
pub(crate) struct ChainArgs {
    #[arg(
        long,
        value_parser = network_parser(),
        help = "Network to run [default: mainnet, or the network of --manifest]"
    )]
    pub(crate) network: Option<TraiDagNetwork>,
    #[arg(
        long,
        value_name = "FILE",
        help = "Genesis manifest instead of the built-in one"
    )]
    pub(crate) manifest: Option<PathBuf>,
    #[arg(
        long,
        value_name = "DIR",
        help = "Data directory [default: the Tenrai folder in your user profile, per network]"
    )]
    pub(crate) data_dir: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub(crate) struct ResetArgs {
    #[command(flatten)]
    pub(crate) chain: ChainArgs,
    #[arg(long, help = "Confirm the deletion")]
    pub(crate) yes: bool,
}

#[derive(Args, Debug)]
pub(crate) struct ValidatorEndpointArgs {
    #[command(flatten)]
    pub(crate) chain: ChainArgs,
    #[arg(
        long,
        value_name = "HOST[:PORT]",
        num_args = 1..=4,
        help = "Where other validators reach this one: a host, HOST:PORT or a multiaddr, repeatable; leave it out when the port is not reachable from outside [default port: the network's overlay port]"
    )]
    pub(crate) route: Vec<String>,
}

#[derive(Args, Debug)]
pub(crate) struct PrepareGenesisValidatorSignerArgs {
    #[command(flatten)]
    pub(crate) chain: ChainArgs,
    #[arg(
        long,
        value_name = "HEX",
        help = "ML-DSA-65 consensus public key; no private key is read"
    )]
    pub(crate) consensus_public_key: String,
    #[arg(
        long,
        help = "Confirm this one-time genesis-validator signer preparation"
    )]
    pub(crate) confirm: bool,
}

#[derive(Args, Debug, Default)]
pub(crate) struct RunArgs {
    #[command(flatten)]
    pub(crate) chain: ChainArgs,
    #[arg(
        short = 'c',
        long,
        value_name = "FILE",
        help = "Settings file [default: node.json in the data directory, if present]"
    )]
    pub(crate) config: Option<PathBuf>,
    #[arg(long, help = "Delete the chain database before starting")]
    pub(crate) reset_db: bool,

    #[arg(
        long,
        value_name = "IP[:PORT]",
        help_heading = "API",
        help = "HTTP API and WebSocket events [default: 127.0.0.1 on the network's API port]"
    )]
    pub(crate) rpc_bind: Option<String>,
    #[arg(
        long,
        value_name = "IP[:PORT]",
        help_heading = "API",
        help = "Mining control for miners and the stratum bridge, loopback only [default: 127.0.0.1 on the network's mining port]"
    )]
    pub(crate) mining_bind: Option<String>,
    #[arg(
        long,
        help_heading = "API",
        help = "Hand out mining work while the node is not synchronized, as on a new chain or a lone test node"
    )]
    pub(crate) mine_when_not_synced: bool,
    #[arg(
        long,
        value_name = "ORIGIN",
        help_heading = "API",
        help = "Admit this web page, e.g. https://explorer.example, repeatable [default: no web pages]"
    )]
    pub(crate) browser_origin: Vec<String>,
    #[arg(
        long,
        help_heading = "API",
        help = "Turn off the overview page of routes and limits at /"
    )]
    pub(crate) no_api_landing_page: bool,
    #[arg(
        long,
        help_heading = "API",
        help = "Run without the address index: no address balances, outputs, history or address notifications"
    )]
    pub(crate) no_address_index: bool,
    #[arg(
        long,
        value_name = "IP[:PORT]",
        help_heading = "API",
        help = format!("Serve Prometheus metrics at /metrics on this address, port {NODE_METRICS_PORT} unless given [default: off]")
    )]
    pub(crate) metrics_bind: Option<String>,

    #[arg(
        long,
        value_name = "ADDRESS",
        help_heading = "P2P",
        help = "Listen for peers on an IP, IP:PORT or a multiaddr, repeatable [default: 0.0.0.0 on the network's P2P port]"
    )]
    pub(crate) listen: Vec<String>,
    #[arg(
        long,
        value_name = "HOST[:PORT]",
        help_heading = "P2P",
        help = "Connect to this peer: an IP or host name, the network's P2P port unless given; IDENTITY@MULTIADDR accepts only that node. Repeatable"
    )]
    pub(crate) peer: Vec<String>,
    #[arg(
        long,
        value_name = "HOST[:PORT] | IDENTITY@MULTIADDR",
        help_heading = "P2P",
        help = "Prefer this peer for authenticated tail sync and certified snapshot recovery"
    )]
    pub(crate) sync_peer: Option<String>,
    #[arg(
        long,
        value_name = "IDENTITY@MULTIADDR",
        help_heading = "P2P",
        help = "Use this peer as a relay, repeatable"
    )]
    pub(crate) relay_peer: Vec<String>,
    #[arg(
        long,
        value_name = "N",
        help_heading = "P2P",
        help = format!(
            "Most inbound peers [default: {}, bootstrap {BOOTSTRAP_INBOUND_CONNECTIONS}]",
            PUBLIC_MAX_CONNECTIONS - PUBLIC_OUTBOUND_CONNECTIONS
        )
    )]
    pub(crate) max_inbound: Option<u32>,
    #[arg(
        long,
        value_name = "N",
        help_heading = "P2P",
        help = format!(
            "Most outbound peers [default: {PUBLIC_OUTBOUND_CONNECTIONS}, bootstrap {BOOTSTRAP_OUTBOUND_CONNECTIONS}]"
        )
    )]
    pub(crate) max_outbound: Option<u32>,
    #[arg(
        long,
        value_name = "N",
        help_heading = "P2P",
        help = format!(
            "Most connections from one IPv4 /24 or IPv6 /48 network [default: {PUBLIC_CONNECTIONS_PER_IP}]"
        )
    )]
    pub(crate) connections_per_ip: Option<usize>,
    #[arg(
        long,
        value_name = "N",
        help_heading = "P2P",
        help = format!("Peers each new block and transaction is pushed to [default: {RELAY_FANOUT}]")
    )]
    pub(crate) relay_fanout: Option<usize>,
    #[arg(
        long,
        value_parser = PossibleValuesParser::new(["standard", "bootstrap"]),
        help_heading = "P2P",
        help = "A bootstrap node accepts more connections"
    )]
    pub(crate) p2p_role: Option<String>,
    #[arg(
        long,
        value_parser = PossibleValuesParser::new(["cubic", "bbr"]),
        help_heading = "P2P",
        help = "QUIC congestion control; bbr keeps its rate on long links that lose packets [default: cubic]"
    )]
    pub(crate) quic_congestion_control: Option<String>,
    #[arg(
        long,
        help_heading = "P2P",
        help = "Open the P2P port and the validator overlay port on the router"
    )]
    pub(crate) upnp: bool,
    #[arg(
        long,
        help_heading = "P2P",
        help = "Relay for no validator, even when other nodes reach this node"
    )]
    pub(crate) no_relay_service: bool,

    #[arg(
        long,
        value_enum,
        help_heading = "Storage",
        help = "full keeps compact history beyond canonical bodies; archive keeps all history; pruned keeps its configured horizon [default: full]"
    )]
    pub(crate) storage_mode: Option<StorageChoice>,
    #[arg(
        long,
        value_name = "DAYS",
        value_parser = clap::value_parser!(u16).range(i64::from(MIN_PRUNE_DAYS)..=i64::from(MAX_PRUNE_DAYS)),
        help_heading = "Storage",
        help = "Query-history days; full keeps canonical bodies for at most one day [default: full 7, pruned 2]"
    )]
    pub(crate) prune_days: Option<u16>,
    #[arg(
        long,
        help_heading = "Storage",
        help = "Recover a fresh node from the compiled checkpoint and pinned peers; preserves the verified history floor"
    )]
    pub(crate) peer_snapshot_bootstrap: bool,
    /// Writes and serves no snapshot packages; new nodes then cannot start from this node. Not with
    /// --storage-mode pruned, which deletes old history only after it serves a package of its own
    #[arg(long)]
    pub(crate) no_snapshot_packages: bool,
    #[arg(
        long,
        help_heading = "Storage",
        help = "One-shot explicit recovery: replace the database in the main directory after verified activation; old data is retained and this requires --peer-snapshot-bootstrap"
    )]
    pub(crate) peer_snapshot_replace_existing: bool,
    #[arg(
        long,
        value_enum,
        value_name = "MODE",
        help_heading = "Storage",
        help = "Direct I/O for RocksDB flushes and compactions: auto prefers it on Linux, on requests it on supported file systems, off disables it [default: node.json, else auto]"
    )]
    pub(crate) direct_io: Option<DirectIoChoice>,

    #[arg(
        long,
        value_name = "N",
        help_heading = "TenQ",
        help = "Build the full 2 GiB TenQ dataset with N threads; public networks need this or --tenq-light"
    )]
    pub(crate) tenq_threads: Option<usize>,
    #[arg(
        long,
        conflicts_with_all = ["tenq_threads", "tenq_prefetch", "no_tenq_prefetch"],
        help_heading = "TenQ",
        help = "Check blocks from the 256 MiB TenQ cache instead of the 2 GiB dataset; far slower, not for validators"
    )]
    pub(crate) tenq_light: bool,
    #[arg(
        long,
        value_name = "HEIGHTS",
        help_heading = "TenQ",
        help = format!("Build the next dataset this many cuts before its epoch starts [default: {TENQ_PREFETCH_HEIGHTS}]; 0 turns it off")
    )]
    pub(crate) tenq_prefetch: Option<u64>,
    #[arg(
        long,
        conflicts_with = "tenq_prefetch",
        help_heading = "TenQ",
        help = "Build each dataset only when its epoch starts; saves memory, but block checks wait for the build"
    )]
    pub(crate) no_tenq_prefetch: bool,

    #[arg(
        long,
        value_name = "FILE",
        conflicts_with = "dev_validator",
        requires = "validator_key_password_file",
        help_heading = "Validator",
        help = "Read an encrypted ML-DSA validator key from FILE"
    )]
    pub(crate) validator_key_file: Option<PathBuf>,
    #[arg(
        long,
        value_name = "FILE",
        requires = "validator_key_file",
        help_heading = "Validator",
        help = "Read the validator key password from FILE"
    )]
    pub(crate) validator_key_password_file: Option<PathBuf>,
    #[arg(
        long,
        help_heading = "Validator",
        help = "Finalize cuts with the built-in development validator key (development only)"
    )]
    pub(crate) dev_validator: bool,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub(crate) enum StorageChoice {
    #[default]
    Full,
    Archive,
    Pruned,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub(crate) enum DirectIoChoice {
    #[default]
    Auto,
    On,
    Off,
}

impl DirectIoChoice {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::On => "on",
            Self::Off => "off",
        }
    }

    pub(crate) const fn background_io(self) -> tenrai_node::BackgroundIo {
        match self {
            Self::Auto => tenrai_node::BackgroundIo::Auto,
            Self::On => tenrai_node::BackgroundIo::Direct,
            Self::Off => tenrai_node::BackgroundIo::Buffered,
        }
    }
}

impl StorageChoice {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Archive => "archive",
            Self::Pruned => "pruned",
        }
    }
}

fn network_parser() -> impl TypedValueParser<Value = TraiDagNetwork> {
    PossibleValuesParser::new(["mainnet", "testnet", "testnet100", "development"])
        .map(|name| TraiDagNetwork::parse(&name).expect("every listed network parses"))
}

#[cfg(test)]
#[path = "tests/cli.rs"]
mod tests;
