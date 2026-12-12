use crate::cli::{DirectIoChoice, LogArgs, RunArgs, StorageChoice};
use crate::peers::{P2pSettings, direct_routes, is_tcp, public_p2p_settings, require_quic};
use anyhow::{Context, Result, anyhow, bail};
use serde::Deserialize;
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};
use tenrai_node::{
    BrowserAccess, DiskPressureConfig, DiskPressureMode, PublicP2pConfig, RpcLimits, StorageConfig,
    StorageMode, TenQDatasetSettings, TraiDagNetwork, ValidatorOverlayConfig,
    ValidatorOverlaySettings,
};
use tenrai_primitives::Hash384;
use tenrai_primitives::net::bind_address;
use tenrai_primitives::params::{
    network::NODE_METRICS_PORT,
    node::{
        DEFAULT_FULL_HISTORY_DAYS, DEFAULT_PRUNE_DAYS, DISK_HARD_FREE_BYTES, DISK_POLL_SECONDS,
        DISK_RECOVERY_FREE_BYTES, DISK_SOFT_FREE_BYTES, TENQ_PREFETCH_HEIGHTS,
    },
};
use tenrai_wire::OutPoint;

pub(crate) const CONFIG_FILE: &str = "node.json";

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConfigFile {
    #[serde(default)]
    pub(crate) rpc_bind: Option<String>,
    #[serde(default)]
    pub(crate) mining_bind: Option<String>,
    #[serde(default)]
    pub(crate) browser_origins: Vec<String>,
    /// Missing means on.
    #[serde(default)]
    pub(crate) api_landing_page: Option<bool>,
    /// The index of outputs and history by address that wallets and explorers read. Missing
    /// means on.
    #[serde(default)]
    pub(crate) address_index: Option<bool>,
    /// Missing means off: mining control waits until the node is synchronized.
    #[serde(default)]
    pub(crate) mine_when_not_synced: Option<bool>,
    /// Missing means off.
    #[serde(default)]
    pub(crate) metrics_bind: Option<String>,
    /// Missing or null means 1024; 0 turns trimming off.
    #[serde(default)]
    pub(crate) heap_trim_above_mib: Option<u32>,
    #[serde(default)]
    pub(crate) rpc: RpcLimits,
    #[serde(default)]
    pub(crate) public_p2p: Option<P2pSettings>,
    #[serde(default)]
    pub(crate) validator_overlay: Option<OverlaySettings>,
    #[serde(default)]
    pub(crate) storage: StorageSettings,
    #[serde(default)]
    pub(crate) validator: Option<ValidatorSettings>,
    #[serde(default)]
    pub(crate) tenq: Option<TenQSettings>,
    #[serde(default)]
    pub(crate) log: LogSettings,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OverlaySettings {
    #[serde(default)]
    pub(crate) listen_addrs: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StorageSettings {
    #[serde(default)]
    pub(crate) mode: StorageChoice,
    #[serde(default)]
    pub(crate) prune_days: Option<u16>,
    #[serde(default)]
    pub(crate) peer_snapshot_bootstrap: bool,
    #[serde(default)]
    pub(crate) disk_pressure: Option<DiskPressureSettings>,
    #[serde(default)]
    pub(crate) cache: Option<crate::cache_settings::CacheSettings>,
    #[serde(default)]
    pub(crate) direct_io: Option<DirectIoChoice>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DiskPressureSettings {
    pub(crate) mode: DiskPressureMode,
    pub(crate) hard_free_bytes: u64,
    pub(crate) soft_free_bytes: u64,
    pub(crate) recovery_free_bytes: u64,
    pub(crate) poll_seconds: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ValidatorSettings {
    pub(crate) consensus_key_file: PathBuf,
    pub(crate) password_file: PathBuf,
    #[serde(default)]
    pub(crate) heartbeat: Option<ValidatorHeartbeatSettings>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ValidatorHeartbeatSettings {
    pub(crate) validator_id: String,
    pub(crate) fee_key_file: PathBuf,
    pub(crate) fee_key_password_file: PathBuf,
    /// Pins the coin heartbeats start from; without it the node uses the largest coin of the
    /// fee address.
    #[serde(default)]
    pub(crate) fee_reserve_outpoint: Option<String>,
    pub(crate) max_fee_atoms: u128,
    #[serde(default)]
    pub(crate) fee_rate_per_mass: Option<u128>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TenQSettings {
    #[serde(default)]
    pub(crate) full_dataset: Option<FullTenQDatasetSettings>,
    #[serde(default)]
    pub(crate) light: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FullTenQDatasetSettings {
    pub(crate) build_threads: usize,
    #[serde(default = "default_tenq_prefetch_heights")]
    pub(crate) prefetch_heights: u64,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LogSettings {
    #[serde(default)]
    pub(crate) debug: bool,
    #[serde(default)]
    pub(crate) file: Option<PathBuf>,
}

const fn default_tenq_prefetch_heights() -> u64 {
    TENQ_PREFETCH_HEIGHTS
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct ValidatorKeyFiles {
    pub(crate) key_file: PathBuf,
    pub(crate) password_file: PathBuf,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct ValidatorHeartbeatFiles {
    pub(crate) validator_id: Hash384,
    pub(crate) fee_key_file: PathBuf,
    pub(crate) fee_key_password_file: PathBuf,
    pub(crate) fee_reserve_outpoint: Option<OutPoint>,
    pub(crate) max_fee_atoms: u128,
    pub(crate) fee_rate_per_mass: Option<u128>,
}

#[derive(Debug)]
pub(crate) struct RuntimeConfig {
    pub(crate) rpc_bind: SocketAddr,
    pub(crate) mining_bind: SocketAddr,
    pub(crate) rpc_limits: RpcLimits,
    pub(crate) browser_access: BrowserAccess,
    pub(crate) api_landing_page: bool,
    pub(crate) address_index: bool,
    pub(crate) mine_when_not_synced: bool,
    pub(crate) metrics_bind: Option<SocketAddr>,
    pub(crate) heap_trim_above: Option<u64>,
    pub(crate) public_p2p: Option<PublicP2pConfig>,
    pub(crate) validator_overlay: Option<ValidatorOverlayConfig>,
    pub(crate) storage: StorageConfig,
    pub(crate) caches: crate::cache_settings::StoreCacheChoice,
    pub(crate) direct_io: DirectIoChoice,
    pub(crate) peer_snapshot_bootstrap: bool,
    pub(crate) peer_snapshot_replace_existing: bool,
    pub(crate) disk_pressure: Option<DiskPressureConfig>,
    pub(crate) validator_key: Option<ValidatorKeyFiles>,
    pub(crate) validator_heartbeat: Option<ValidatorHeartbeatFiles>,
    pub(crate) tenq_dataset: Option<TenQDatasetSettings>,
    pub(crate) tenq_light: bool,
    pub(crate) log: LogArgs,
}

pub(crate) fn create_default(
    data_dir: &Path,
    network: TraiDagNetwork,
    storage: StorageChoice,
) -> Result<Option<PathBuf>> {
    let path = data_dir.join(CONFIG_FILE);
    if path.exists() {
        return Ok(None);
    }
    std::fs::create_dir_all(data_dir)
        .with_context(|| format!("cannot create {}", data_dir.display()))?;
    let text = serde_json::to_string_pretty(&default_document(network, storage))? + "\n";
    let mut file = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("cannot create {}", path.display()));
        }
    };
    std::io::Write::write_all(&mut file, text.as_bytes())
        .with_context(|| format!("cannot write {}", path.display()))?;
    Ok(Some(path))
}

fn default_document(network: TraiDagNetwork, storage: StorageChoice) -> serde_json::Value {
    let rpc = RpcLimits::default();
    let ports = network.address_network().ports();
    let public = network != TraiDagNetwork::Development;
    let threads = std::thread::available_parallelism().map_or(1, |threads| threads.get().min(64));
    serde_json::json!({
        "rpc_bind": SocketAddr::from(([127, 0, 0, 1], ports.rpc)),
        "mining_bind": SocketAddr::from(([127, 0, 0, 1], ports.mining)),
        "browser_origins": [],
        "api_landing_page": true,
        "address_index": true,
        "mine_when_not_synced": false,
        "metrics_bind": null,
        "heap_trim_above_mib": null,
        "rpc": {
            "status_slots": rpc.status_slots,
            "state_query_slots": rpc.state_query_slots,
            "proof_query_slots": rpc.proof_query_slots,
            "stake_query_slots": rpc.stake_query_slots,
            "submit_slots": rpc.submit_slots,
            "mining_slots": rpc.mining_slots,
            "mining_template_slots": rpc.mining_template_slots,
            "event_stream_slots": rpc.event_stream_slots,
            "event_replay_slots": rpc.event_replay_slots,
            "transaction_status_stream_slots": rpc.transaction_status_stream_slots,
            "per_ip_requests_per_second": rpc.per_ip_requests_per_second,
            "per_ip_request_burst": rpc.per_ip_request_burst,
            "per_ip_bucket_entries": rpc.per_ip_bucket_entries,
            "per_ip_stream_slots": rpc.per_ip_stream_slots,
            "max_connections": rpc.max_connections,
            "per_ip_connections": rpc.per_ip_connections,
            "worker_threads": rpc.worker_threads,
            "blocking_threads": rpc.blocking_threads,
        },
        "public_p2p": public.then(|| serde_json::json!({
            "listen_addrs": [format!("0.0.0.0:{}", ports.p2p)],
            "bootstrap_peers": [],
            "enable_upnp": false,
            "relay_service": true,
            "quic_congestion_control": "bbr",
        })),
        "validator_overlay": null,
        "storage": {
            "mode": storage.as_str(),
            "prune_days": null,
            "peer_snapshot_bootstrap": false,
            "disk_pressure": public.then(|| serde_json::json!({
                "mode": "enforce",
                "hard_free_bytes": DISK_HARD_FREE_BYTES,
                "soft_free_bytes": DISK_SOFT_FREE_BYTES,
                "recovery_free_bytes": DISK_RECOVERY_FREE_BYTES,
                "poll_seconds": DISK_POLL_SECONDS,
            })),
        },
        "validator": null,
        "tenq": public.then(|| serde_json::json!({
            "full_dataset": {
                "build_threads": threads,
                "prefetch_heights": TENQ_PREFETCH_HEIGHTS,
            },
            "light": false,
        })),
        "log": { "debug": false, "file": null },
    })
}

/// Falls back to `node.json` in the data directory.
pub(crate) fn load(path: Option<&Path>, data_dir: &Path) -> Result<(ConfigFile, Option<PathBuf>)> {
    let default = data_dir.join(CONFIG_FILE);
    let path = match path {
        Some(path) => path.to_path_buf(),
        None if default.is_file() => default,
        None => return Ok((ConfigFile::default(), None)),
    };
    let bytes =
        std::fs::read(&path).with_context(|| format!("cannot read config {}", path.display()))?;
    let config = serde_json::from_slice(&bytes)
        .with_context(|| format!("config {} is invalid", path.display()))?;
    Ok((config, Some(path)))
}

/// Command-line values win over the file, the file over the defaults.
/// The freed heap glibc may keep resident before the node trims it, in bytes; `None` is off.
fn heap_trim_above(mib: Option<u32>) -> Result<Option<u64>> {
    match mib.unwrap_or(DEFAULT_HEAP_TRIM_ABOVE_MIB) {
        0 => Ok(None),
        mib if mib < 64 => bail!("heap_trim_above_mib must be 0 or at least 64"),
        mib => Ok(Some(u64::from(mib) << 20)),
    }
}

const DEFAULT_HEAP_TRIM_ABOVE_MIB: u32 = 1024;

pub(crate) fn resolve(
    config: ConfigFile,
    args: &RunArgs,
    log: &LogArgs,
    network: TraiDagNetwork,
) -> Result<RuntimeConfig> {
    let ConfigFile {
        rpc_bind,
        mining_bind,
        browser_origins,
        api_landing_page,
        address_index,
        mine_when_not_synced,
        metrics_bind,
        heap_trim_above_mib,
        rpc,
        public_p2p,
        validator_overlay,
        storage,
        validator,
        tenq,
        log: log_settings,
    } = config;
    let ports = network.address_network().ports();
    let has_validator_key = validator.is_some()
        || args.validator_key_file.is_some()
        || args.validator_key_password_file.is_some();
    let public_p2p = public_p2p_settings(public_p2p, args, network, has_validator_key)?;
    let writes_packages = public_p2p
        .as_ref()
        .is_some_and(|settings| settings.snapshot_packages);
    let public_p2p = public_p2p
        .map(PublicP2pConfig::from_settings)
        .transpose()
        .context("P2P settings are invalid")?
        .map(|mut p2p| {
            p2p.validator = has_validator_key || args.dev_validator;
            p2p.quic_only = has_validator_key;
            p2p
        });
    let validator_overlay = match validator_overlay {
        Some(settings) => Some(settings),
        None if has_validator_key => Some(OverlaySettings::default()),
        None => None,
    }
    .map(|settings| overlay_config(settings, ports.validator_overlay))
    .transpose()
    .context("validator_overlay configuration is invalid")?
    .map(|mut overlay| {
        if let Some(p2p) = &public_p2p {
            overlay.set_upnp(p2p.enable_upnp);
            overlay.set_private_addresses(p2p.allow_private_discovery);
            overlay.set_quic_congestion_control(p2p.quic_congestion_control);
        }
        overlay
    });
    let rpc_limits = rpc.validate().context("rpc configuration is invalid")?;
    let browser_origins = if args.browser_origin.is_empty() {
        browser_origins
    } else {
        args.browser_origin.clone()
    };
    let browser_access = BrowserAccess::from_origins(browser_origins)
        .context("browser_origins configuration is invalid")?;
    let caches = crate::cache_settings::resolve(
        storage.cache.as_ref(),
        tenrai_platform::available_memory_bytes().ok(),
    )?;
    let direct_io = args.direct_io.or(storage.direct_io).unwrap_or_default();
    let (storage, disk_pressure, peer_snapshot_bootstrap) = storage_settings(storage, args)?;
    // A pruned node can retire history only after publishing its own package.
    if storage.mode == StorageMode::Pruned && !writes_packages {
        bail!(
            "storage.mode \"pruned\" needs snapshot packages: a pruned node deletes old history only after it serves a package of its own. Drop --no-snapshot-packages and \"snapshot_packages\": false (a development node also needs a swarm), or use storage.mode \"full\""
        );
    }
    let command_line_key = match (&args.validator_key_file, &args.validator_key_password_file) {
        (None, None) => None,
        (Some(key_file), Some(password_file)) => Some(ValidatorKeyFiles {
            key_file: key_file.clone(),
            password_file: password_file.clone(),
        }),
        _ => bail!(
            "--validator-key-file and --validator-key-password-file must be provided together"
        ),
    };
    let (configured_key, validator_heartbeat) = match validator {
        Some(settings) => {
            let heartbeat = settings
                .heartbeat
                .map(validator_heartbeat_files)
                .transpose()?;
            (
                Some(ValidatorKeyFiles {
                    key_file: settings.consensus_key_file,
                    password_file: settings.password_file,
                }),
                heartbeat,
            )
        }
        None => (None, None),
    };
    if command_line_key.is_some() && validator_heartbeat.is_some() {
        bail!(
            "validator.heartbeat uses the consensus key from the validator configuration; do not override it with --validator-key-file"
        );
    }
    Ok(RuntimeConfig {
        rpc_bind: bind(
            args.rpc_bind.as_ref().or(rpc_bind.as_ref()),
            ports.rpc,
            "rpc_bind",
        )?
        .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], ports.rpc))),
        mining_bind: bind(
            args.mining_bind.as_ref().or(mining_bind.as_ref()),
            ports.mining,
            "mining_bind",
        )?
        .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], ports.mining))),
        rpc_limits,
        browser_access,
        api_landing_page: api_landing_page.unwrap_or(true) && !args.no_api_landing_page,
        address_index: address_index.unwrap_or(true) && !args.no_address_index,
        mine_when_not_synced: mine_when_not_synced.unwrap_or(false) || args.mine_when_not_synced,
        metrics_bind: bind(
            args.metrics_bind.as_ref().or(metrics_bind.as_ref()),
            NODE_METRICS_PORT,
            "metrics_bind",
        )?,
        heap_trim_above: heap_trim_above(heap_trim_above_mib)?,
        public_p2p,
        validator_overlay,
        storage,
        caches,
        direct_io,
        peer_snapshot_bootstrap,
        peer_snapshot_replace_existing: args.peer_snapshot_replace_existing,
        disk_pressure,
        validator_key: command_line_key.or(configured_key),
        validator_heartbeat,
        tenq_light: args.tenq_light
            || (args.tenq_threads.is_none() && tenq.as_ref().is_some_and(|tenq| tenq.light)),
        tenq_dataset: if args.tenq_light {
            None
        } else {
            tenq_dataset(tenq, args)?
        },
        log: LogArgs {
            debug: log.debug || log_settings.debug,
            log_file: log.log_file.clone().or(log_settings.file),
            no_color: log.no_color,
        },
    })
}

impl RuntimeConfig {
    pub(crate) fn has_validator_configuration(&self) -> bool {
        self.validator_key.is_some() || self.validator_heartbeat.is_some()
    }

    pub(crate) fn check(&self, network: TraiDagNetwork, dev_validator: bool) -> Result<()> {
        tenrai_node::enforce_mining_control_bind(self.mining_bind)?;
        if self.peer_snapshot_replace_existing && !self.peer_snapshot_bootstrap {
            bail!("--peer-snapshot-replace-existing needs --peer-snapshot-bootstrap");
        }
        if self.peer_snapshot_bootstrap {
            if dev_validator {
                bail!("peer snapshot bootstrap cannot run the development validator");
            }
            let Some(p2p) = &self.public_p2p else {
                bail!("peer snapshot bootstrap needs a configured sync source");
            };
            if p2p.sync_peer.is_none() && p2p.bootstrap_peers.is_empty() {
                bail!(
                    "peer snapshot bootstrap needs a peer given with its identity: --peer or --sync-peer NODE_IDENTITY@MULTIADDR"
                );
            }
        }
        if self.tenq_light && self.tenq_dataset.is_some() {
            bail!("tenq.light and tenq.full_dataset exclude each other");
        }
        if network != TraiDagNetwork::Development && self.tenq_dataset.is_none() && !self.tenq_light
        {
            bail!(
                "{} checks blocks on the full TenQ dataset: pass --tenq-threads N or set tenq.full_dataset in the config; --tenq-light uses the 256 MiB cache instead",
                network.as_str()
            );
        }
        if network != TraiDagNetwork::Development && self.tenq_light && self.validator_key.is_some()
        {
            bail!(
                "a validator on {} must build the TenQ dataset; --tenq-light is only for nodes that do not vote",
                network.as_str()
            );
        }
        if network != TraiDagNetwork::Development
            && !self
                .disk_pressure
                .is_some_and(|config| config.mode() == DiskPressureMode::Enforce)
        {
            bail!(
                "{} requires storage.disk_pressure in enforce mode",
                network.as_str()
            );
        }
        if self.validator_heartbeat.is_some() && self.validator_key.is_none() {
            bail!("validator.heartbeat requires a configured validator key");
        }
        if self.validator_heartbeat.is_some() && self.public_p2p.is_none() {
            bail!("validator.heartbeat requires public_p2p for transaction relay");
        }
        require_validator_overlay(
            dev_validator,
            self.validator_key.is_some(),
            self.validator_overlay.is_some(),
        )
    }
}

fn validator_heartbeat_files(
    settings: ValidatorHeartbeatSettings,
) -> Result<ValidatorHeartbeatFiles> {
    let validator_id = parse_hash384(&settings.validator_id, "validator.heartbeat.validator_id")?;
    if settings.max_fee_atoms == 0 {
        bail!("validator.heartbeat.max_fee_atoms must be larger than zero");
    }
    if settings.fee_rate_per_mass == Some(0) {
        bail!("validator.heartbeat.fee_rate_per_mass must be larger than zero when set");
    }
    Ok(ValidatorHeartbeatFiles {
        validator_id,
        fee_key_file: settings.fee_key_file,
        fee_key_password_file: settings.fee_key_password_file,
        fee_reserve_outpoint: settings
            .fee_reserve_outpoint
            .as_deref()
            .map(|value| parse_outpoint(value, "validator.heartbeat.fee_reserve_outpoint"))
            .transpose()?,
        max_fee_atoms: settings.max_fee_atoms,
        fee_rate_per_mass: settings.fee_rate_per_mass,
    })
}

fn parse_outpoint(value: &str, name: &str) -> Result<OutPoint> {
    let (transaction_id, output_index) = value
        .trim()
        .split_once(':')
        .ok_or_else(|| anyhow!("{name} must use <transaction-id>:<output-index>"))?;
    let transaction_id = parse_hash384(transaction_id, name)?;
    if output_index.is_empty()
        || (output_index.len() > 1 && output_index.starts_with('0'))
        || !output_index.bytes().all(|byte| byte.is_ascii_digit())
    {
        bail!("{name} must use a canonical decimal output index");
    }
    let output_index = output_index
        .parse::<u32>()
        .map_err(|_| anyhow!("{name} output index is outside the u32 range"))?;
    Ok(OutPoint {
        transaction_id,
        output_index,
    })
}

fn parse_hash384(value: &str, name: &str) -> Result<Hash384> {
    let value = value.trim();
    if value.len() != 96
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!("{name} must be 96 lower-case hexadecimal characters");
    }
    Hash384::from_hex(value).map_err(|_| anyhow!("{name} is not a valid identifier"))
}

fn require_validator_overlay(
    development_validator: bool,
    has_validator_key: bool,
    has_overlay: bool,
) -> Result<()> {
    if development_validator && has_validator_key {
        bail!("--dev-validator cannot be combined with a configured validator key");
    }
    if development_validator && has_overlay {
        bail!("--dev-validator cannot be combined with validator_overlay");
    }
    if has_validator_key && !has_overlay {
        bail!("a production validator requires validator_overlay listeners");
    }
    if !has_validator_key && has_overlay {
        bail!("validator_overlay requires a configured validator key");
    }
    Ok(())
}

fn bind(value: Option<&String>, default_port: u16, name: &str) -> Result<Option<SocketAddr>> {
    value
        .map(|value| {
            bind_address(value, default_port)
                .ok_or_else(|| anyhow!("{name} {value} is neither an IP nor IP:PORT"))
        })
        .transpose()
}

fn overlay_config(settings: OverlaySettings, port: u16) -> Result<ValidatorOverlayConfig> {
    let listen = if settings.listen_addrs.is_empty() {
        vec!["0.0.0.0".to_owned()]
    } else {
        settings.listen_addrs
    };
    // Validator overlay listeners use QUIC.
    require_quic(
        listen
            .iter()
            .map(|value| (value.as_str(), "validator_overlay.listen_addrs")),
    )?;
    let listen_addrs = listen
        .iter()
        .map(|value| direct_routes(value, port))
        .collect::<Result<Vec<_>>>()?
        .concat()
        .into_iter()
        .filter(|address| !is_tcp(address))
        .collect();
    let mut config =
        ValidatorOverlayConfig::from_settings(ValidatorOverlaySettings { listen_addrs })?;
    config.set_quic_only(true);
    Ok(config)
}

fn storage_settings(
    settings: StorageSettings,
    args: &RunArgs,
) -> Result<(StorageConfig, Option<DiskPressureConfig>, bool)> {
    let disk_pressure = settings
        .disk_pressure
        .map(|settings| {
            DiskPressureConfig::new(
                settings.mode,
                settings.hard_free_bytes,
                settings.soft_free_bytes,
                settings.recovery_free_bytes,
                Duration::from_secs(settings.poll_seconds),
            )
        })
        .transpose()
        .context("storage.disk_pressure configuration is invalid")?;
    if settings.prune_days.is_some() && settings.mode == StorageChoice::Archive {
        bail!(
            "storage.prune_days does not go with storage.mode \"archive\", which keeps every cut"
        );
    }
    let choice = args.storage_mode.unwrap_or(settings.mode);
    if args.prune_days.is_some() && choice == StorageChoice::Archive {
        bail!("--prune-days does not go with --storage-mode archive, which keeps every cut");
    }
    let peer_snapshot_bootstrap = args.peer_snapshot_bootstrap || settings.peer_snapshot_bootstrap;
    let mode = match choice {
        StorageChoice::Full => StorageMode::Full,
        StorageChoice::Archive => StorageMode::Archive,
        StorageChoice::Pruned => StorageMode::Pruned,
    };
    let prune_days =
        args.prune_days
            .or(settings.prune_days)
            .unwrap_or(if mode == StorageMode::Pruned {
                DEFAULT_PRUNE_DAYS
            } else {
                DEFAULT_FULL_HISTORY_DAYS
            });
    let storage = StorageConfig { mode, prune_days };
    storage
        .validate()
        .context("storage.prune_days configuration is invalid")?;
    Ok((storage, disk_pressure, peer_snapshot_bootstrap))
}

fn tenq_dataset(
    settings: Option<TenQSettings>,
    args: &RunArgs,
) -> Result<Option<TenQDatasetSettings>> {
    let configured = settings.and_then(|settings| settings.full_dataset);
    let build_threads = args
        .tenq_threads
        .or(configured.as_ref().map(|dataset| dataset.build_threads));
    let prefetch_heights = if args.no_tenq_prefetch {
        build_threads.map(|_| 0)
    } else {
        args.tenq_prefetch
            .or(configured.as_ref().map(|dataset| dataset.prefetch_heights))
    };
    match (build_threads, prefetch_heights) {
        (Some(build_threads), prefetch_heights) => Ok(Some(TenQDatasetSettings {
            build_threads,
            prefetch_heights: prefetch_heights.unwrap_or(TENQ_PREFETCH_HEIGHTS),
        })),
        (None, Some(_)) => bail!("--tenq-prefetch needs --tenq-threads"),
        (None, None) => Ok(None),
    }
}

#[cfg(test)]
#[path = "tests/config.rs"]
mod tests;
