use crate::{
    cli::{DirectIoChoice, LogArgs, RunArgs, StorageChoice},
    config,
    history_recovery::{
        HistoryRecoverySupervisor, has_matching_handoff_context, take_matching_handoff,
    },
    init_logging,
    paths::{Chain, Reset},
    status,
    validator_heartbeat::ValidatorHeartbeatService,
};
use anyhow::{Context, Result};
use std::{path::Path, sync::Arc};
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_node::EngineLock;
use tenrai_node::{
    BackgroundWrites, CommitteeSeat, CutEngine, DiskPressure, DiskPressureMonitor, FinalityConfig,
    NodeHost, PeerSnapshotRuntimeOptions, PublicApi, ResponseSigner, TraiDagNetwork,
    attach_finality_service, attach_validator_overlay, development_seats, finish_signing_handover,
    forget_stale_snapshot_download, load_heartbeat_fee_seed, load_or_create_mldsa_identity,
    load_validator_seed, note_signing_handover, prepare_tenq_light_caches,
    run_development_validator, run_history_check, run_public_swarm,
    serve_traidag_http_with_mining_control_and_public_api, snapshot_recovery_sources,
    spawn_retention_service_with_disk_pressure, spawn_tenq_dataset_service,
};
use tenrai_primitives::params::node::VERIFIED_SIGNATURE_ENTRIES;
use tracing::{debug, info, warn};

/// Crash report in the data directory, even when stderr is unavailable.
const CRASH_FILE: &str = "crash.log";

/// Distinguishes an ordinary shutdown from a safe recovery handoff.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RunExit {
    Stopped,
    RestartForHistoryRecovery,
}

fn automatic_snapshot_recovery_allowed(
    runtime: &config::RuntimeConfig,
    network: TraiDagNetwork,
    development_validator: bool,
) -> bool {
    network != TraiDagNetwork::Development
        && !runtime.peer_snapshot_bootstrap
        && !development_validator
}

/// A node may recover from its own verified finalized anchor.
fn live_history_recovery_allowed(
    runtime: &config::RuntimeConfig,
    development_validator: bool,
) -> bool {
    history_recovery_role_allowed(runtime, development_validator) && runtime.public_p2p.is_some()
}

fn history_recovery_role_allowed(
    runtime: &config::RuntimeConfig,
    development_validator: bool,
) -> bool {
    !runtime.peer_snapshot_bootstrap && !development_validator
}

fn authorized_history_recovery_should_restart(
    history_recovery_role_allowed: bool,
    authorized_history_recovery: bool,
) -> Result<bool> {
    if authorized_history_recovery && !history_recovery_role_allowed {
        anyhow::bail!(
            "an authorized history recovery is pending; restart with the original storage configuration or reset the database"
        );
    }
    Ok(history_recovery_role_allowed && authorized_history_recovery)
}

/// Chooses the initial storage mode for a new settings file.
pub(crate) fn new_storage(chain: &Chain, args: &RunArgs) -> StorageChoice {
    if let Some(mode) = args.storage_mode {
        return mode;
    }
    if args.dev_validator || args.validator_key_file.is_some() || chain.has_chain_data() {
        StorageChoice::Full
    } else {
        StorageChoice::Pruned
    }
}

pub(crate) async fn run(args: RunArgs, log: LogArgs) -> Result<RunExit> {
    let chain = Chain::locate(&args.chain)?;
    let created = match args.config {
        Some(_) => None,
        None => config::create_default(&chain.data_dir, chain.network, new_storage(&chain, &args))?,
    };
    let (file, source) = config::load(args.config.as_deref(), &chain.data_dir)?;
    let mut runtime = config::resolve(file, &args, &log, chain.network)?;
    init_logging(&runtime.log)?;
    let crash_file = chain.data_dir.join(CRASH_FILE);
    match tenrai_platform::record_crashes(&crash_file) {
        Ok(()) => info!("abnormal exits are recorded in {}", crash_file.display()),
        Err(error) => warn!(
            "cannot record abnormal exits in {}: {error}",
            crash_file.display()
        ),
    }
    crate::process_memory::start_trimming(runtime.heap_trim_above);
    if let Some(path) = created {
        info!("created {} with the default settings", path.display());
    } else if let Some(path) = source {
        info!("settings from {}", path.display());
    }
    debug!(?runtime, "resolved settings");
    runtime.check(chain.network, args.dev_validator)?;
    let caches = runtime.caches.caches;
    tenrai_node::configure_store_caches(caches).context("cannot set the store caches")?;
    info!(
        block_cache_mib = caches.block_cache_bytes >> 20,
        decoded_state_cache_mib = caches.decoded_state_cache_bytes >> 20,
        shallow_trie_cache_mib = caches.shallow_trie_cache_bytes >> 20,
        shallow_trie_depth = caches.shallow_trie_depth,
        from = if runtime.caches.configured {
            "settings"
        } else {
            "free memory"
        },
        "store caches"
    );
    tenrai_node::configure_background_io(runtime.direct_io.background_io())
        .context("cannot set how the database writes flushes and compactions")?;
    if let Err(error) = tenrai_auth::remember_verified_signatures(VERIFIED_SIGNATURE_ENTRIES) {
        warn!("every signature is checked in full: {error}");
    }
    if args.reset_db {
        for path in chain.reset(Reset::Database)? {
            info!("deleted {}", path.display());
        }
    }

    let (_, snapshot_genesis) = chain.manifest.build()?;
    let snapshot_chain_id = snapshot_genesis.descriptor().chain_id();
    let snapshot_genesis_id = snapshot_genesis.descriptor().genesis_id();
    let history_recovery_role = history_recovery_role_allowed(&runtime, args.dev_validator);
    let live_history_recovery = live_history_recovery_allowed(&runtime, args.dev_validator);
    let authorized_history_recovery = chain.has_authorized_history_recovery()?;
    let pending_history_recovery = if live_history_recovery {
        has_matching_handoff_context(&chain.data_dir, snapshot_chain_id, snapshot_genesis_id)?
    } else {
        false
    };
    let restart_history_recovery = if authorized_history_recovery_should_restart(
        history_recovery_role,
        authorized_history_recovery,
    )? {
        true
    } else if pending_history_recovery && live_history_recovery {
        let local = chain.open(runtime.storage)?;
        let status = local.storage_status()?;
        let head = local.finalized_head()?;
        let taken = take_matching_handoff(
            &chain.data_dir,
            snapshot_chain_id,
            snapshot_genesis_id,
            status,
            head,
        )?;
        if taken && let Some(files) = runtime.validator_key.as_ref() {
            let seed = load_validator_seed(&files.key_file, &files.password_file)?;
            note_signing_handover(&local, &chain.data_dir, seed.public_key().as_bytes())?;
        }
        drop(local);
        taken
    } else {
        false
    };
    let snapshot_runtime = if runtime.peer_snapshot_bootstrap {
        let p2p = runtime
            .public_p2p
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("peer snapshot bootstrap needs a sync source"))?;
        let (_, genesis) = chain.manifest.build()?;
        let chain_id = genesis.descriptor().chain_id().to_hex();
        let peers =
            snapshot_recovery_sources(p2p, &chain.data_dir, &chain_id, runtime.storage.mode)
                .context("cannot load peer snapshot recovery sources")?;
        if peers.is_empty() {
            anyhow::bail!("peer snapshot bootstrap has no authenticated recovery source");
        }
        let recovered = chain
            .start_from_peer_snapshot(
                runtime.storage,
                peers,
                PeerSnapshotRuntimeOptions {
                    tenq_dataset: runtime.tenq_dataset,
                    disk_pressure: runtime.disk_pressure,
                    replace_existing: runtime.peer_snapshot_replace_existing,
                },
            )
            .await?;
        Some(recovered)
    } else if restart_history_recovery {
        match chain
            .try_start_from_history_recovery_handoff(
                runtime.storage,
                runtime
                    .public_p2p
                    .as_ref()
                    .filter(|_| !authorized_history_recovery),
                PeerSnapshotRuntimeOptions {
                    tenq_dataset: runtime.tenq_dataset,
                    disk_pressure: runtime.disk_pressure,
                    replace_existing: false,
                },
            )
            .await?
        {
            Some(recovered) => Some(recovered),
            None => {
                warn!(
                    "no verified replacement snapshot was available for the history recovery handoff; retaining the local store"
                );
                None
            }
        }
    } else if automatic_snapshot_recovery_allowed(&runtime, chain.network, args.dev_validator) {
        match runtime.public_p2p.as_ref() {
            Some(p2p) => {
                chain
                    .try_start_from_peer_snapshot(
                        runtime.storage,
                        p2p,
                        PeerSnapshotRuntimeOptions {
                            tenq_dataset: runtime.tenq_dataset,
                            disk_pressure: runtime.disk_pressure,
                            replace_existing: false,
                        },
                    )
                    .await?
            }
            None => None,
        }
    } else {
        None
    };
    if let Err(error) = forget_stale_snapshot_download(&chain.data_dir) {
        warn!(%error, "what an old snapshot download left stays on disk");
    }
    let (engine, inherited_disk_pressure, tenq_prepared_during_recovery) =
        if let Some(recovered) = snapshot_runtime {
            let (engine, monitor) = recovered.into_parts();
            (engine, monitor, true)
        } else {
            let store = chain.open(runtime.storage)?;
            let development_seats = if args.dev_validator {
                development_seats(&store)?
            } else {
                Vec::new()
            };
            (
                Arc::new(EngineLock::new(CutEngine::new(store, development_seats)?)),
                None,
                false,
            )
        };
    let store = engine
        .read()
        .map_err(|_| anyhow::anyhow!("node engine lock is poisoned"))?
        .chain()
        .clone();
    log_background_writes(
        runtime.direct_io,
        store.database_path(),
        store.background_writes(),
    );
    let _trie_preload = runtime
        .caches
        .preload
        .then(|| crate::trie_preload::TriePreload::start(store.clone()))
        .flatten();
    let storage_status = store
        .storage_status()
        .context("cannot determine storage history for validator admission")?;
    let signer = Arc::new(ResponseSigner::new(load_or_create_mldsa_identity(
        &chain.data_dir,
    )?));
    let head = store.finalized_head()?;
    info!(
        "Tenrai node {} on {}, chain {}, height {}",
        env!("CARGO_PKG_VERSION"),
        chain.network.as_str(),
        hex::encode(head.chain_id().as_bytes()),
        head.height()
    );
    info!(
        "data in {}, {} storage",
        chain.data_dir.display(),
        storage_status.mode
    );
    info!(
        "API on http://{}, mining control on {}",
        runtime.rpc_bind, runtime.mining_bind
    );
    info!("node identity {}", hex::encode(signer.identity()));
    match &runtime.public_p2p {
        Some(p2p) => {
            let configured_peers = p2p
                .bootstrap_peers
                .len()
                .saturating_add(p2p.address_peers.len())
                .saturating_add(if p2p.sync_peer.is_some() { 1 } else { 0 });
            info!(
                "P2P on with {} and {}, QUIC with {} congestion control",
                status::count(configured_peers as u64, "configured peer"),
                status::count(p2p.relay_peers.len() as u64, "relay peer"),
                p2p.quic_congestion_control.name()
            );
        }
        None => info!("P2P off; pass --listen, --peer or --sync-peer to join a network"),
    }

    let heartbeat_settings = runtime.validator_heartbeat.take();
    let (validator_seat, mut heartbeat_consensus_key) = match runtime.validator_key.as_ref() {
        Some(files) => {
            let seed =
                load_validator_seed(&files.key_file, &files.password_file).with_context(|| {
                    format!(
                        "cannot load validator key from {}",
                        files.key_file.display()
                    )
                })?;
            let heartbeat_key = heartbeat_settings
                .as_ref()
                .map(|_| MlDsa65KeygenSeed::from_bytes(*seed.as_bytes()));
            (
                Some(CommitteeSeat {
                    signer_index: 0,
                    seed,
                }),
                heartbeat_key,
            )
        }
        None => (None, None),
    };
    if let Some(seat) = validator_seat.as_ref() {
        finish_signing_handover(&store, &chain.data_dir, seat.seed.public_key().as_bytes())?;
        engine
            .read()
            .map_err(|_| anyhow::anyhow!("node engine lock is poisoned"))?
            .mempool()
            .set_template_member(Some(*seat.seed.public_key().as_bytes()));
    }
    let rules = store.rules();
    let metrics_store = store.clone();
    let database_path = store.database_path().to_path_buf();
    if runtime.tenq_dataset.is_none() {
        warn!(
            "TenQ light mode: every block is checked from the cache instead of the 2 GiB dataset, so it is several times slower. Depending on the CPU threads this node may not keep up with the network, fall behind and not work properly; invalid blocks slow it down further. Build the dataset with --tenq-threads N if the node has to keep up."
        );
    }
    if !tenq_prepared_during_recovery && let Some(settings) = runtime.tenq_dataset {
        prepare_tenq_light_caches(Arc::clone(&engine), settings)
            .await
            .context("cannot prepare the TenQ caches")?;
    }
    let _tenq_dataset = runtime
        .tenq_dataset
        .map(|settings| spawn_tenq_dataset_service(Arc::clone(&engine), settings))
        .transpose()
        .context("cannot start the TenQ full-dataset service")?;
    let disk_pressure = inherited_disk_pressure.or_else(|| {
        runtime
            .disk_pressure
            .map(|config| DiskPressureMonitor::new(database_path, config))
    });
    if let Some(monitor) = &disk_pressure {
        let monitor = monitor.clone();
        let pressure = tokio::task::spawn_blocking(move || monitor.poll())
            .await
            .context("disk-pressure monitor stopped during startup")?;
        if pressure != DiskPressure::Healthy {
            log_disk_pressure(pressure);
        }
    }
    let _pruned_retention = spawn_retention_service_with_disk_pressure(
        Arc::clone(&engine),
        runtime.storage,
        disk_pressure.clone(),
    )
    .context("cannot start pruned storage retention")?;
    let node = match disk_pressure.as_ref() {
        Some(monitor) => NodeHost::with_disk_pressure(Arc::clone(&engine), monitor.clone()),
        None => NodeHost::new(Arc::clone(&engine)),
    };
    node.allow_unsynced_mining(runtime.mine_when_not_synced);
    if runtime.mine_when_not_synced {
        tracing::info!("mining work is handed out while the node is not synchronized");
    }
    let mut history_recovery_supervisor = live_history_recovery.then(|| {
        HistoryRecoverySupervisor::new(
            node.subscribe_history_recovery(),
            chain.data_dir.clone(),
            snapshot_chain_id,
            snapshot_genesis_id,
        )
    });
    if history_recovery_supervisor.is_some() {
        info!("history recovery handoff is enabled for configured and persisted sources");
    }
    if !runtime.has_validator_configuration()
        && !args.dev_validator
        && let Some(p2p) = runtime.public_p2p.as_ref()
    {
        let peers = snapshot_recovery_sources(
            p2p,
            &chain.data_dir,
            &snapshot_chain_id.to_hex(),
            runtime.storage.mode,
        )
        .context("cannot load the peers for the history check")?;
        let check = run_history_check(
            node.clone(),
            chain.data_dir.clone(),
            snapshot_genesis.clone(),
            peers,
            disk_pressure.clone(),
            runtime.tenq_dataset,
        );
        tokio::spawn(async move {
            if let Err(error) = check.await {
                warn!(%error, "the history check stopped");
            }
        });
    }
    if let Some(monitor) = disk_pressure {
        tokio::spawn(run_disk_pressure_monitor(monitor));
    }
    let validator_overlay = runtime
        .validator_overlay
        .map(|config| {
            attach_validator_overlay(node.clone(), &chain.data_dir, config)
                .context("cannot attach validator overlay")
        })
        .transpose()?;
    let finality_service = validator_seat
        .map(|seat| {
            let config = FinalityConfig::for_rules(rules)?;
            attach_finality_service(node.clone(), seat, config)
                .context("cannot attach production finality service")
        })
        .transpose()?;
    let heartbeat_service = match heartbeat_settings {
        Some(settings) => {
            let mut service = (|| -> Result<ValidatorHeartbeatService> {
                let consensus_key = heartbeat_consensus_key.take().ok_or_else(|| {
                    anyhow::anyhow!("validator heartbeat requires a configured validator key")
                })?;
                let fee_key = load_heartbeat_fee_seed(
                    &settings.fee_key_file,
                    &settings.fee_key_password_file,
                )
                .with_context(|| {
                    format!(
                        "cannot load validator heartbeat fee key from {}",
                        settings.fee_key_file.display()
                    )
                })?;
                ValidatorHeartbeatService::new(
                    node.clone(),
                    chain.data_dir.clone(),
                    settings,
                    consensus_key,
                    fee_key,
                )
            })()?;
            service
                .initialize()
                .context("cannot initialize automatic validator heartbeat")?;
            Some(service)
        }
        None => None,
    };
    let overlay_task = validator_overlay
        .map(|overlay| overlay.spawn().context("cannot start validator overlay"))
        .transpose()?;
    let finality_task = finality_service
        .map(|service| {
            service
                .spawn()
                .context("cannot start production finality service")
        })
        .transpose()?;
    let heartbeat_task = heartbeat_service
        .map(|service| {
            service
                .spawn()
                .context("cannot start automatic validator heartbeat service")
        })
        .transpose()?;
    if args.dev_validator {
        tokio::spawn(run_development_validator(node.clone()));
    }
    if let Some(bind) = runtime.metrics_bind {
        let address = crate::metrics::serve(
            bind,
            node.clone(),
            Arc::clone(&engine),
            metrics_store,
            chain.network.as_str(),
        )
        .await
        .with_context(|| format!("cannot serve metrics on {bind}"))?;
        info!("metrics on http://{address}/metrics");
    }
    tokio::spawn(status::log_status(node.clone(), engine, rules.epochs()));
    let _stopping = NoteStopping(node.clone());
    let p2p_node = node.clone();
    let p2p_data_dir = chain.data_dir.clone();
    let public_p2p = runtime.public_p2p;
    let recovery_store = store.clone();
    tokio::select! {
        result = serve_traidag_http_with_mining_control_and_public_api(
            node,
            runtime.rpc_bind,
            runtime.mining_bind,
            Arc::clone(&signer),
            runtime.rpc_limits,
            PublicApi {
                browser_access: runtime.browser_access,
                landing_page: runtime.api_landing_page,
                address_index: runtime.address_index,
            },
        ) => {
            result.context("HTTP server stopped")?;
        }
        result = async move {
            match public_p2p {
                Some(config) => run_public_swarm(p2p_node, p2p_data_dir, config)
                    .await
                    .context("public P2P swarm stopped"),
                None => std::future::pending::<Result<()>>().await,
            }
        } => {
            result?;
        }
        result = async move {
            match finality_task {
                Some(task) => task
                    .await
                    .context("production finality task failed")?
                    .context("production finality service stopped"),
                None => std::future::pending::<Result<()>>().await,
            }
        } => {
            result?;
        }
        result = async move {
            match overlay_task {
                Some(task) => task
                    .await
                    .context("validator overlay task failed")?
                    .context("validator overlay stopped"),
                None => std::future::pending::<Result<()>>().await,
            }
        } => {
            result?;
        }
        result = wait_for_heartbeat_task(heartbeat_task) => {
            result?;
        }
        result = wait_for_history_recovery_handoff(
            &mut history_recovery_supervisor,
            &recovery_store,
        ) => {
            result.context("cannot persist history recovery handoff")?;
            warn!(
                "history recovery handoff recorded; exiting for a supervised restart"
            );
            return Ok(RunExit::RestartForHistoryRecovery);
        }
        result = tenrai_platform::stop_requested() => {
            result.context("signal handler failed")?;
            info!("stopping");
            // The runtime waits for its blocking work, and a package export runs for hours.
            recovery_store.stop_whole_state_walks();
        }
    }
    Ok(RunExit::Stopped)
}

/// Signal shutdown on every exit path.
struct NoteStopping(NodeHost);

impl Drop for NoteStopping {
    fn drop(&mut self) {
        self.0.note_stopping();
    }
}

async fn wait_for_heartbeat_task(task: Option<tokio::task::JoinHandle<Result<()>>>) -> Result<()> {
    match task {
        Some(task) => task
            .await
            .context("automatic validator heartbeat task failed")?
            .context("automatic validator heartbeat service stopped"),
        None => std::future::pending().await,
    }
}

async fn wait_for_history_recovery_handoff(
    supervisor: &mut Option<HistoryRecoverySupervisor>,
    store: &tenrai_node::TraiDagChainStore,
) -> std::io::Result<()> {
    match supervisor {
        Some(supervisor) => supervisor.wait_for_handoff(store).await,
        None => std::future::pending().await,
    }
}

async fn run_disk_pressure_monitor(monitor: DiskPressureMonitor) {
    loop {
        tokio::time::sleep(monitor.config().poll_interval()).await;
        let before = monitor.pressure();
        let probe = monitor.clone();
        let pressure = match tokio::task::spawn_blocking(move || probe.poll()).await {
            Ok(pressure) => pressure,
            Err(error) => {
                warn!(%error, "disk-pressure monitor task stopped");
                mark_disk_pressure_unknown(&monitor)
            }
        };
        if pressure != before {
            log_disk_pressure(pressure);
        }
    }
}

fn mark_disk_pressure_unknown(monitor: &DiskPressureMonitor) -> DiskPressure {
    monitor.observe_probe_result(Err(std::io::Error::other(
        "disk-pressure monitor task stopped",
    )))
}

fn log_background_writes(choice: DirectIoChoice, store: &Path, writes: BackgroundWrites) {
    let direct_io = choice.as_str();
    match writes {
        BackgroundWrites::Direct => {
            info!(
                direct_io,
                "using direct I/O for RocksDB flushes and compactions"
            );
        }
        BackgroundWrites::Buffered => {
            info!(
                direct_io,
                "using buffered I/O for RocksDB flushes and compactions"
            );
        }
        BackgroundWrites::Refused if choice == DirectIoChoice::On => warn!(
            direct_io,
            path = %store.display(),
            "direct I/O unavailable, using buffered I/O for RocksDB flushes and compactions"
        ),
        BackgroundWrites::Refused => info!(
            direct_io,
            path = %store.display(),
            "direct I/O unavailable, using buffered I/O for RocksDB flushes and compactions"
        ),
    }
}

fn log_disk_pressure(pressure: DiskPressure) {
    match pressure {
        DiskPressure::Healthy => info!("disk-pressure guard recovered"),
        DiskPressure::Soft => warn!("disk-pressure guard is rejecting new transactions and work"),
        DiskPressure::Hard => warn!("disk-pressure guard paused writing cuts"),
        DiskPressure::Unknown => warn!("disk-pressure guard cannot read available space"),
    }
}

#[cfg(test)]
pub(crate) fn load_configured_validator_seat(
    files: &crate::config::ValidatorKeyFiles,
) -> Result<CommitteeSeat> {
    let seed = load_validator_seed(&files.key_file, &files.password_file).with_context(|| {
        format!(
            "cannot load validator key from {}",
            files.key_file.display()
        )
    })?;
    Ok(CommitteeSeat {
        signer_index: 0,
        seed,
    })
}

#[cfg(test)]
#[path = "tests/run.rs"]
mod tests;
