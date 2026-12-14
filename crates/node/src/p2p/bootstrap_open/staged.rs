use super::*;
use crate::chain::engine::EngineLock;

pub(super) async fn finish_staged_recovery(
    store: RecoveryStore<'_>,
    peers: Vec<SwarmPeer>,
    tenq_dataset: Option<TenQDatasetSettings>,
    monitor: DiskPressureMonitor,
    staged: crate::chain::bootstrap::StagedSnapshotRecovery,
) -> io::Result<Option<PeerSnapshotRuntime>> {
    let RecoveryStore {
        data_dir,
        rules,
        genesis,
        storage_config,
    } = store;
    let preserves_active_store = staged.preserves_active_store();
    let (chain, mut activation) = staged.into_parts();
    let only_the_switch_left = if preserves_active_store {
        activation
            .has_authorized_preserved_activation()
            .map_err(io::Error::other)?
    } else {
        activation.has_caught_up()
    };
    if only_the_switch_left {
        activation
            .activate_for_chain(&chain)
            .map_err(io::Error::other)?;
        let (engine, monitor) =
            prepare_recovered_engine(chain, tenq_dataset, monitor, false).await?;
        return Ok(Some(PeerSnapshotRuntime {
            engine,
            disk_pressure: Some(monitor),
        }));
    }
    let completed_monitor = monitor.clone();
    let result = async {
        let (engine, monitor) =
            prepare_recovered_engine(chain.clone(), tenq_dataset, monitor, true).await?;
        let mut tenq_task = tenq_dataset
            .map(|settings| spawn_tenq_dataset_service(Arc::clone(&engine), settings))
            .transpose()
            .map(ScopedRecoveryTask)
            .map_err(io::Error::other)?;
        let node = NodeHost::with_disk_pressure(Arc::clone(&engine), monitor.clone());
        let tail = if preserves_active_store {
            match tokio::time::timeout(
                AUTOMATIC_TAIL_RECOVERY_TIMEOUT,
                recover_tail_from_pinned_peers(data_dir, rules, &peers, &node, &mut activation),
            )
            .await
            {
                Ok(result) => result,
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "automatic snapshot tail recovery timed out",
                )),
            }
        } else {
            recover_tail_from_pinned_peers(data_dir, rules, &peers, &node, &mut activation).await
        };
        tenq_task.stop().await;
        tail?;
        if preserves_active_store {
            activation
                .authorize_preserved_replacement(&chain)
                .map_err(io::Error::other)?;
        }
        drop(node);
        activation
            .activate_for_chain(&chain)
            .map_err(io::Error::other)?;
        Ok::<_, io::Error>((engine, monitor))
    }
    .await;

    match result {
        Ok((engine, monitor)) => Ok(Some(PeerSnapshotRuntime {
            engine,
            disk_pressure: Some(monitor),
        })),
        Err(error) if preserves_active_store => {
            drop(chain);
            let completed = {
                let mut session = TraiDagChainStore::begin_session(data_dir, rules, genesis)
                    .map_err(io::Error::other)?;
                session
                    .open_completed_snapshot_activation(storage_config)
                    .map_err(io::Error::other)?
            };
            if let Some(chain) = completed {
                let (engine, monitor) =
                    prepare_recovered_engine(chain, tenq_dataset, completed_monitor, false).await?;
                return Ok(Some(PeerSnapshotRuntime {
                    engine,
                    disk_pressure: Some(monitor),
                }));
            }
            if activation
                .has_authorized_preserved_activation()
                .map_err(io::Error::other)?
            {
                warn!(error = %error, "automatic snapshot recovery will resume after activation failure");
                return Err(error);
            }
            activation
                .discard_preserved_recovery()
                .map_err(io::Error::other)?;
            warn!(error = %error, "automatic snapshot recovery was discarded before activation");
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

pub(super) async fn prepare_recovered_engine(
    chain: TraiDagChainStore,
    tenq_dataset: Option<TenQDatasetSettings>,
    monitor: DiskPressureMonitor,
    require_headroom: bool,
) -> io::Result<(SharedCutEngine, DiskPressureMonitor)> {
    let engine = Arc::new(EngineLock::new(
        CutEngine::new(chain.clone(), Vec::new()).map_err(io::Error::other)?,
    ));
    if require_headroom {
        require_recovery_disk_headroom(&monitor).await?;
    }
    if let Some(settings) = tenq_dataset {
        prepare_tenq_datasets(Arc::clone(&engine), settings)
            .await
            .map_err(io::Error::other)?;
    }
    Ok((engine, monitor))
}

async fn recover_tail_from_pinned_peers(
    data_dir: &Path,
    rules: RuleSchedule,
    peers: &[SwarmPeer],
    node: &NodeHost,
    activation: &mut crate::chain::bootstrap::SnapshotRecoveryActivation,
) -> io::Result<()> {
    #[cfg(test)]
    let peers = &gone_before_the_tail(data_dir, peers);
    let mut peer_sets = peers.chunks(MAX_BOOTSTRAP_PEERS).collect::<Vec<_>>();
    let mut retry_delay = TAIL_BUSY_RETRY_INITIAL_DELAY;
    loop {
        let mut busy_sets = Vec::new();
        let mut last_error = None;
        for peer_set in peer_sets {
            let client = StagedTailClient::spawn(
                node.chain_id().map_err(io::Error::other)?,
                node.chain_store()
                    .map_err(io::Error::other)?
                    .genesis()
                    .genesis_id(),
                rules,
                local_tail_hello(node)?,
                identity::load_or_create_host_key(data_dir)?,
                load_or_create_mldsa_identity(data_dir)?,
                peer_set.to_vec(),
            )?;
            let peer_ids = peer_set.iter().map(|peer| peer.peer_id).collect::<Vec<_>>();
            let result = recover_staged_tail(&client, &peer_ids, node, activation).await;
            drop(client);
            match result {
                Ok(_) => return Ok(()),
                Err(StagedTailRecoveryError::Busy) => busy_sets.push(peer_set),
                Err(error @ StagedTailRecoveryError::NoBridgePeer) => {
                    last_error.get_or_insert(error);
                }
                // Keep the verified snapshot when its pinned peers are unreachable.
                // Those peers may still be able to serve the tail later.
                Err(error @ StagedTailRecoveryError::Unavailable) => last_error = Some(error),
                Err(error) => return Err(io::Error::other(error)),
            }
        }
        if busy_sets.is_empty() {
            return Err(io::Error::other(
                last_error.unwrap_or(StagedTailRecoveryError::NoBridgePeer),
            ));
        }
        info!(
            peer_sets = busy_sets.len(),
            retry_in_secs = retry_delay.as_secs(),
            "snapshot tail sources are busy; retrying"
        );
        tokio::time::sleep(retry_delay).await;
        retry_delay = next_tail_busy_retry_delay(retry_delay);
        peer_sets = busy_sets;
    }
}

/// Data directories whose next tail finds the pinned peers gone, as when they drop out between the
/// snapshot's download and its tail: the tail dials them where nothing listens.
#[cfg(test)]
pub(crate) static GONE_BEFORE_THE_TAIL: std::sync::Mutex<Vec<std::path::PathBuf>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(test)]
fn gone_before_the_tail(data_dir: &Path, peers: &[SwarmPeer]) -> Vec<SwarmPeer> {
    let mut gone = GONE_BEFORE_THE_TAIL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(index) = gone.iter().position(|dir| dir == data_dir) else {
        return peers.to_vec();
    };
    gone.remove(index);
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .expect("a free local port")
        .port();
    let nowhere: libp2p::Multiaddr = format!("/ip4/127.0.0.1/tcp/{port}")
        .parse()
        .expect("a local address");
    peers
        .iter()
        .map(|peer| SwarmPeer {
            addresses: vec![nowhere.clone()],
            ..peer.clone()
        })
        .collect()
}

pub(super) fn next_tail_busy_retry_delay(delay: Duration) -> Duration {
    delay
        .checked_mul(2)
        .unwrap_or(TAIL_BUSY_RETRY_MAX_DELAY)
        .min(TAIL_BUSY_RETRY_MAX_DELAY)
}

fn local_tail_hello(node: &NodeHost) -> io::Result<TailHello> {
    let head = node.head().map_err(io::Error::other)?;
    Ok(TailHello::new(
        node.chain_id().map_err(io::Error::other)?,
        head.height(),
        head.cut_id(),
        node.sync_history_anchor_floor().map_err(io::Error::other)?,
        node.storage_capability(),
        node.rules_announcement(),
    ))
}

async fn require_recovery_disk_headroom(monitor: &DiskPressureMonitor) -> io::Result<()> {
    let probe = monitor.clone();
    tokio::task::spawn_blocking(move || probe.poll())
        .await
        .map_err(|_| io::Error::other("disk-pressure probe stopped during snapshot recovery"))?;
    monitor
        .allows_durable_commit()
        .then_some(())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::StorageFull,
                "insufficient free disk space for snapshot recovery",
            )
        })
}

pub(super) async fn require_snapshot_download_disk_headroom(
    monitor: &DiskPressureMonitor,
) -> io::Result<()> {
    let probe = monitor.clone();
    tokio::task::spawn_blocking(move || probe.poll())
        .await
        .map_err(|_| io::Error::other("disk-pressure probe stopped during snapshot recovery"))?;
    monitor
        .allows_optional_ingress()
        .then_some(())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::StorageFull,
                "snapshot download paused by disk pressure",
            )
        })
}

pub(super) fn spawn_recovery_disk_monitor(
    monitor: DiskPressureMonitor,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(monitor.config().poll_interval()).await;
            let probe = monitor.clone();
            if tokio::task::spawn_blocking(move || probe.poll())
                .await
                .is_err()
            {
                monitor.observe_probe_result(Err(io::Error::other(
                    "disk-pressure probe stopped during snapshot recovery",
                )));
                return;
            }
        }
    })
}

pub(super) async fn stop_recovery_task(task: tokio::task::JoinHandle<()>) {
    task.abort();
    let _ = task.await;
}

pub(super) fn require_checkpoint_matches(
    rules: RuleSchedule,
    genesis: &GenesisState,
    checkpoint: TrustedFinalizedCheckpoint,
) -> Result<(), PeerBootstrapOpenError> {
    let descriptor = genesis.descriptor();
    let head = checkpoint.head();
    if checkpoint.genesis_id() != descriptor.genesis_id()
        || head.chain_id() != descriptor.chain_id()
        || !rules.expects(head.height(), head.rules())
        || head.height() == 0
        || head.pacing_slot() != head.height()
    {
        return Err(PeerBootstrapOpenError::CheckpointMismatch);
    }
    Ok(())
}

pub(super) fn require_peer_count(peers: &[SwarmPeer]) -> Result<(), PeerBootstrapOpenError> {
    if peers.is_empty() || peers.len() > MAX_BOOTSTRAP_PEERS {
        return Err(PeerBootstrapOpenError::PeerCount);
    }
    require_distinct_pinned_peers(peers)?;
    Ok(())
}

pub(super) fn require_distinct_pinned_peers(
    peers: &[SwarmPeer],
) -> Result<(), PeerBootstrapOpenError> {
    let mut peer_ids = HashSet::with_capacity(peers.len());
    let mut node_identities = HashSet::with_capacity(peers.len());
    let mut addresses = HashSet::new();
    for peer in peers {
        if !peer_ids.insert(peer.peer_id) {
            return Err(PeerBootstrapOpenError::DuplicatePeer);
        }
        if !node_identities.insert(peer.node_identity) {
            return Err(PeerBootstrapOpenError::DuplicateNodeIdentity);
        }
        if peer
            .addresses
            .iter()
            .any(|address| !addresses.insert(address.clone()))
        {
            return Err(PeerBootstrapOpenError::DuplicateAddress);
        }
    }
    Ok(())
}
