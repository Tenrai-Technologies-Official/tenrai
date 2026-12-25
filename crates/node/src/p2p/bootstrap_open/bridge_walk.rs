use super::*;
use crate::p2p::bootstrap_sync::BootstrapTransport;

mod offered;
use offered::OfferedTargets;
mod patience;
use patience::Unanswered;
mod retarget;
use retarget::{BridgeDiscovery, RetargetState};
mod transport;
use transport::PinnedBootstrapTransport;
mod stage_targets;
use stage_targets::stage_from_pinned_peer_bootstrap;
mod rounds;
use rounds::stage_rounds;

pub(super) async fn recover_from_peers(
    data_dir: &Path,
    rules: RuleSchedule,
    genesis: GenesisState,
    storage_config: StorageConfig,
    peers: Vec<SwarmPeer>,
    options: PeerSnapshotRuntimeOptions,
    intent: SnapshotRecoveryIntent,
) -> io::Result<Option<PeerSnapshotRuntime>> {
    let (checkpoint, compiled_genesis_source) = if intent.resumes_preserved_recovery() {
        (None, None)
    } else {
        match require_mainnet_finalized_checkpoint(rules, genesis.descriptor())
            .map_err(io::Error::other)?
        {
            Some(checkpoint) => (Some(checkpoint), None),
            None => (
                None,
                Some(
                    SnapshotBridgeSource::compiled_genesis(rules, &genesis)
                        .map_err(io::Error::other)?,
                ),
            ),
        }
    };
    if peers.is_empty() && !intent.preserves_active_store() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "peer snapshot bootstrap needs between one and 48 pinned peers",
        ));
    }
    if peers.is_empty() && !intent.resumes_preserved_recovery() {
        return Ok(None);
    }
    let package_limits =
        crate::chain::snapshot_limits::bootstrap_package_limits().map_err(io::Error::other)?;
    let semantic_limits =
        crate::chain::snapshot_limits::snapshot_semantic_limits().map_err(io::Error::other)?;
    let monitor = match recovery_disk_monitor(data_dir, options.disk_pressure) {
        Ok(monitor) => monitor,
        Err(error) if intent.preserves_active_store() => {
            warn!(error = %error, "automatic snapshot recovery has no disk headroom");
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let mut disk_task = ScopedRecoveryTask(Some(spawn_recovery_disk_monitor(monitor.clone())));
    let target_policy = match intent {
        SnapshotRecoveryIntent::AutomaticHistoryReplacement { .. }
        | SnapshotRecoveryIntent::AutomaticHistoryResume => {
            SnapshotRecoveryTargetPolicy::PreserveExisting
        }
        SnapshotRecoveryIntent::Explicit if options.replace_existing => {
            SnapshotRecoveryTargetPolicy::ReplaceExisting
        }
        SnapshotRecoveryIntent::Explicit | SnapshotRecoveryIntent::AutomaticFresh => {
            SnapshotRecoveryTargetPolicy::Fresh
        }
    };
    let store = RecoveryStore {
        data_dir,
        rules,
        genesis,
        storage_config,
    };
    let trust = RecoveryTrust {
        checkpoint,
        local_chain: intent.local_chain(),
        compiled_genesis_source,
        package_limits,
        semantic_limits,
    };
    let result = recover_peer_snapshot(
        store,
        peers,
        options.tenq_dataset,
        target_policy,
        trust,
        intent,
        monitor,
    )
    .await;
    disk_task.stop().await;
    result
}

pub(super) fn require_snapshot_recovery_storage_config(
    storage_config: StorageConfig,
) -> io::Result<()> {
    storage_config.validate().map_err(io::Error::other)
}

pub(super) fn allows_automatic_history_replacement(status: StorageStatus) -> bool {
    status.permits_automatic_history_recovery()
}

pub(super) fn recovery_disk_monitor(
    data_dir: &Path,
    disk_pressure: Option<DiskPressureConfig>,
) -> io::Result<DiskPressureMonitor> {
    let disk_pressure = disk_pressure.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "peer snapshot bootstrap requires enforced disk-pressure settings",
        )
    })?;
    if disk_pressure.mode() != DiskPressureMode::Enforce {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "peer snapshot bootstrap requires enforced disk-pressure settings",
        ));
    }
    fs::create_dir_all(data_dir)?;
    let monitor = DiskPressureMonitor::new(data_dir, disk_pressure);
    require_initial_recovery_disk_headroom(&monitor, tenrai_platform::available_disk_bytes)?;
    Ok(monitor)
}

pub(super) fn require_initial_recovery_disk_headroom<F>(
    monitor: &DiskPressureMonitor,
    probe: F,
) -> io::Result<()>
where
    F: FnOnce(&Path) -> io::Result<u64>,
{
    monitor.poll_with(probe);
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

async fn recover_peer_snapshot(
    store: RecoveryStore<'_>,
    peers: Vec<SwarmPeer>,
    tenq_dataset: Option<TenQDatasetSettings>,
    target_policy: SnapshotRecoveryTargetPolicy,
    trust: RecoveryTrust,
    intent: SnapshotRecoveryIntent,
    monitor: DiskPressureMonitor,
) -> io::Result<Option<PeerSnapshotRuntime>> {
    let stage =
        resume_or_stage_snapshot(&store, &peers, target_policy, trust, intent, &monitor).await;
    let Some(stage) = (match stage {
        Ok(stage) => stage,
        Err(error) if intent.resumes_preserved_recovery() => return Err(io::Error::other(error)),
        Err(error) if intent.preserves_active_store() => {
            discard_failed_automatic_recovery(store.data_dir, store.rules, store.genesis)?;
            warn!(error = %error, "automatic snapshot recovery was abandoned before activation");
            return Ok(None);
        }
        Err(error) => return Err(io::Error::other(error)),
    }) else {
        return Ok(None);
    };
    match stage {
        PeerSnapshotStage::Active(chain) => {
            let (engine, monitor) =
                prepare_recovered_engine(chain, tenq_dataset, monitor, false).await?;
            Ok(Some(PeerSnapshotRuntime {
                engine,
                disk_pressure: Some(monitor),
            }))
        }
        PeerSnapshotStage::Staged(staged) => {
            finish_staged_recovery(store, peers, tenq_dataset, monitor, staged).await
        }
    }
}

pub(super) fn discard_failed_automatic_recovery(
    data_dir: &Path,
    rules: RuleSchedule,
    genesis: GenesisState,
) -> io::Result<()> {
    let session =
        TraiDagChainStore::begin_session(data_dir, rules, genesis).map_err(io::Error::other)?;
    match session
        .automatic_snapshot_recovery_target()
        .map_err(io::Error::other)?
    {
        AutomaticSnapshotRecoveryTarget::Existing
        | AutomaticSnapshotRecoveryTarget::ExistingRecoveryPending => Ok(()),
        AutomaticSnapshotRecoveryTarget::Fresh => Err(io::Error::other(
            "automatic snapshot recovery no longer has a verified active store",
        )),
        AutomaticSnapshotRecoveryTarget::Resume => Err(io::Error::other(
            "automatic snapshot recovery reached selector activation",
        )),
    }
}

pub(super) async fn resume_or_stage_snapshot(
    store: &RecoveryStore<'_>,
    peers: &[SwarmPeer],
    target_policy: SnapshotRecoveryTargetPolicy,
    trust: RecoveryTrust,
    intent: SnapshotRecoveryIntent,
    monitor: &DiskPressureMonitor,
) -> Result<Option<PeerSnapshotStage>, PeerBootstrapOpenError> {
    let mut session = store
        .begin_session()
        .map_err(PeerBootstrapOpenError::Chain)?;
    if intent.resumes_preserved_recovery()
        && !session
            .has_authorized_preserved_snapshot_recovery()
            .map_err(PeerBootstrapOpenError::Chain)?
    {
        return Err(PeerBootstrapOpenError::PreservedRecoveryResumeMissing);
    }
    if intent.starts_new_preserved_recovery() {
        session
            .discard_incomplete_preserved_snapshot_recovery()
            .map_err(PeerBootstrapOpenError::Chain)?;
        session
            .require_preserved_snapshot_recovery_target()
            .map_err(PeerBootstrapOpenError::Chain)?;
    } else {
        if let Some(chain) = session
            .open_completed_snapshot_activation(store.storage_config)
            .map_err(PeerBootstrapOpenError::Chain)?
        {
            return Ok(Some(PeerSnapshotStage::Active(chain)));
        }
        if let Some(staged) = session
            .resume_staged_snapshot_recovery(store.storage_config)
            .map_err(PeerBootstrapOpenError::Chain)?
        {
            return Ok(Some(PeerSnapshotStage::Staged(staged)));
        }
    }
    if intent.resumes_preserved_recovery() {
        return Err(PeerBootstrapOpenError::PreservedRecoveryResumeMissing);
    }

    require_snapshot_recovery_target(&session, target_policy)
        .map_err(PeerBootstrapOpenError::Chain)?;
    stage_rounds(store, peers, target_policy, trust, intent, monitor, session).await
}

fn require_snapshot_recovery_target(
    session: &crate::chain::bootstrap::ChainStoreSession,
    policy: SnapshotRecoveryTargetPolicy,
) -> Result<(), ChainStoreError> {
    match policy {
        SnapshotRecoveryTargetPolicy::Fresh => session.require_fresh_bootstrap_target(),
        SnapshotRecoveryTargetPolicy::ReplaceExisting => {
            session.require_peer_snapshot_recovery_target()
        }
        SnapshotRecoveryTargetPolicy::PreserveExisting => {
            session.require_preserved_snapshot_recovery_target()
        }
    }
}

pub(super) fn allows_compiled_checkpoint_fallback(
    target_policy: SnapshotRecoveryTargetPolicy,
) -> bool {
    target_policy != SnapshotRecoveryTargetPolicy::PreserveExisting
}

pub(super) fn bridge_target_allows_checkpoint_package_fallback(error: &PeerBootstrapError) -> bool {
    use tenrai_traidag_storage::{
        BootstrapBundlePackageError as Package, LocalMaskedBootstrapBundlePackageError as Local,
        LocalMaskedBootstrapBundlePackageStagingError as Staging,
    };
    match error {
        PeerBootstrapError::NoOffer
        | PeerBootstrapError::ArtifactLimit { .. }
        | PeerBootstrapError::ArtifactUnavailable { .. }
        | PeerBootstrapError::ArtifactCommitment { .. }
        | PeerBootstrapError::PackageTotal
        | PeerBootstrapError::Wire(_)
        | PeerBootstrapError::Target(_) => true,
        PeerBootstrapError::Package(error)
        | PeerBootstrapError::LocalPackage(Local::Package(error))
        | PeerBootstrapError::LocalStaging(Staging::Package(Local::Package(error))) => matches!(
            error,
            Package::Manifest(_)
                | Package::Continuation(_)
                | Package::Segment(_)
                | Package::Frame(_)
                | Package::ProfileMismatch
                | Package::ArtifactByteLimit
                | Package::TotalByteLimit
                | Package::SegmentLimit
                | Package::SegmentLayout
        ),
        _ => false,
    }
}

/// Walks the bridge path one epoch end at a time, from `source` to the newest end a peer
/// serves, and returns the last few ends as package targets, newest first.
async fn recover_snapshot_bridge_targets(
    client: &PinnedBootstrapTransport,
    peers: &[libp2p::PeerId],
    store: &RecoveryStore<'_>,
    root: SnapshotBridgeSource,
    trust: &RecoveryTrust,
    segment_budget: &mut RecoverySegmentBudget,
    retarget: &mut RetargetState,
) -> Result<Vec<PeerBootstrapTarget>, PeerBootstrapOpenError> {
    let (local, package_limits, semantic_limits) = (
        trust.local_chain,
        trust.package_limits,
        trust.semantic_limits,
    );
    let limits = CertifiedSnapshotBridgeLimits::standard();
    let mut offered = OfferedTargets::open(
        store.data_dir,
        store.genesis.descriptor().genesis_id(),
        root.head().cut_id(),
        peers,
    )?;
    let (mut walk, mut walked) = match retarget.discovery.take() {
        Some(discovery) => (discovery.walk, discovery.walked),
        None => {
            let mut walk = BridgeWalk {
                local,
                height: root.head().height(),
                reached: VecDeque::with_capacity(KEPT_BRIDGE_TARGETS),
                committees: VecDeque::with_capacity(KEPT_BRIDGE_COMMITTEES),
            };
            let walked = WalkedBridges::open(
                store.data_dir,
                store.rules,
                store.genesis.descriptor(),
                root,
                limits,
                |recovery| {
                    retarget.cover(store, recovery.committees())?;
                    walk.reach(recovery)?;
                    offered.replay(walk.newest_target(store, trust)?);
                    Ok::<_, PeerBootstrapOpenError>(())
                },
            )?;
            (walk, walked)
        }
    };
    for (peer, target) in offered.cached_targets() {
        retarget.remember(target.clone(), &[*peer]);
    }
    let kept = walk.height;
    let mut followed = 0_u64;
    let mut unanswered = Unanswered::default();
    loop {
        let coordinator = SnapshotBridgeRecoveryCoordinator::new(
            store.rules,
            store.genesis.descriptor(),
            walked.end(),
            limits,
        )?;
        match coordinator
            .recover_best_from_pinned_with_admission(client, peers, store.data_dir, segment_budget)
            .await
        {
            Ok(mut recovery) => {
                unanswered.answered();
                let anchor = recovery.anchor();
                if anchor.head().height() <= walk.height {
                    return Err(PeerBootstrapOpenError::BridgeProgress);
                }
                retarget.cover(store, recovery.committees())?;
                walked.push(&recovery.take_encoded(), anchor)?;
                walk.reach(recovery)?;
                let target = walk.newest_target(store, trust)?;
                use futures_util::StreamExt;
                let groups = futures_util::stream::iter(peers.chunks(MAX_BOOTSTRAP_PEERS))
                    .map(|group| {
                        let controller = PeerBootstrapController::new(target.clone());
                        async move { controller.offering_peers(client, group).await }
                    })
                    .buffer_unordered(MAX_PINNED_SNAPSHOT_PEERS.div_ceil(MAX_BOOTSTRAP_PEERS))
                    .collect::<Vec<_>>()
                    .await;
                let mut providers = Vec::new();
                for group in groups {
                    providers.extend(group?);
                }
                retarget.remember(target.clone(), &providers);
                offered.record(target, &providers)?;
                followed += 1;
                if followed.is_multiple_of(50) {
                    info!(
                        bridges = followed,
                        height = walk.height,
                        "following snapshot bridges"
                    );
                }
            }
            Err(SnapshotBridgeRecoveryError::Unreachable) => {
                let now = std::time::Instant::now();
                let Some(wait) = unanswered.wait(client.ready_in(peers), now) else {
                    warn!(
                        height = walk.height,
                        "no peer answered for the next snapshot bridge in time"
                    );
                    break;
                };
                info!(
                    height = walk.height,
                    wait_ms = wait.as_millis(),
                    "no peer answered for the next snapshot bridge; asking again"
                );
                tokio::time::sleep(wait).await;
            }
            Err(error) if bridge_error_allows_checkpoint_fallback(&error) => {
                info!(%error, height = walk.height, "no later certified snapshot bridge is available");
                break;
            }
            Err(error) => return Err(error.into()),
        }
    }
    info!(
        bridges = followed,
        kept_up_to = kept,
        height = walk.height,
        "followed the snapshot bridges"
    );
    let committees = walk.committees.iter().cloned().collect::<Vec<_>>();
    let mut targets = walk
        .reached
        .iter()
        .cloned()
        .rev()
        .map(|recovery| {
            recovery.peer_bootstrap_target(
                store.genesis.clone(),
                committees.clone(),
                package_limits,
                semantic_limits,
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    offered.extend_targets(&mut targets);
    retarget.extend(&mut targets);
    retarget.discovery = Some(BridgeDiscovery { walk, walked });
    Ok(targets)
}

/// How far a walk from genesis got, with the last epoch ends it passed and their committees.
pub(super) struct BridgeWalk {
    pub(super) local: Option<LocalChain>,
    pub(super) height: u64,
    pub(super) reached: VecDeque<VerifiedSnapshotBridgeRecovery>,
    pub(super) committees: VecDeque<ActiveCommittee>,
}

impl BridgeWalk {
    fn newest_target(
        &self,
        store: &RecoveryStore<'_>,
        trust: &RecoveryTrust,
    ) -> Result<PeerBootstrapTarget, PeerBootstrapOpenError> {
        self.reached
            .back()
            .expect("the walk just reached a bridge")
            .clone()
            .peer_bootstrap_target(
                store.genesis.clone(),
                self.committees.iter().cloned().collect(),
                trust.package_limits,
                trust.semantic_limits,
            )
            .map_err(Into::into)
    }
    pub(super) fn reach(
        &mut self,
        recovery: VerifiedSnapshotBridgeRecovery,
    ) -> Result<(), PeerBootstrapOpenError> {
        let head = recovery.anchor().head();
        if let Some(local) = self.local
            && !local.allows(self.height, head)
        {
            return Err(PeerBootstrapOpenError::LeavesLocalChain(head.height()));
        }
        self.height = head.height();
        for committee in recovery.committees() {
            if self.committees.len() == KEPT_BRIDGE_COMMITTEES {
                self.committees.pop_front();
            }
            self.committees.push_back(committee.clone());
        }
        if self.reached.len() == KEPT_BRIDGE_TARGETS {
            self.reached.pop_front();
        }
        self.reached.push_back(recovery);
        Ok(())
    }
}

pub(super) fn bridge_error_allows_checkpoint_fallback(error: &SnapshotBridgeRecoveryError) -> bool {
    matches!(
        error,
        SnapshotBridgeRecoveryError::Unavailable
            | SnapshotBridgeRecoveryError::Unreachable
            | SnapshotBridgeRecoveryError::SourceMismatch
            | SnapshotBridgeRecoveryError::Commitment
            | SnapshotBridgeRecoveryError::NonCanonical
            | SnapshotBridgeRecoveryError::Bridge(_)
    )
}
