use super::{
    bootstrap_client::{
        BootstrapClient, SnapshotBridgeAdmission, SnapshotBridgeAdmissionError,
        SnapshotBridgeRecoveryCoordinator, SnapshotBridgeRecoveryError, SnapshotBridgeSource,
        VerifiedSnapshotBridgeRecovery, WalkedBridges, WalkedBridgesError, discard_download_stages,
        seed_walked_bridges,
    },
    bootstrap_sync::{
        BootstrapSegmentAdmissionError, MAX_BOOTSTRAP_PEERS, PeerBootstrapController,
        PeerBootstrapError, PeerBootstrapInstallError, PeerBootstrapTarget,
    },
    bootstrap_wire::BootstrapSnapshotBridgeRequest,
    host::NodeHost,
    identity,
    staged_tail_client::{StagedTailClient, TailHello},
    staged_tail_recovery::{StagedTailRecoveryError, recover_staged_tail},
    swarm::{
        PublicP2pConfig, SwarmPeer, discover_directory_peers, discover_snapshot_peers,
        snapshot_recovery_sources,
    },
    wire::WireLimits,
};
use crate::{
    ChainStoreError, CutEngine, DiskPressureConfig, DiskPressureMode, DiskPressureMonitor,
    SharedCutEngine, StorageConfig, StorageStatus, TenQDatasetSettings, TraiDagChainStore,
    chain::bootstrap::AutomaticSnapshotRecoveryTarget, load_or_create_mldsa_identity,
    prepare_tenq_datasets, spawn_tenq_dataset_service,
};
use std::{
    collections::{HashSet, VecDeque},
    fs, io,
    path::Path,
    sync::Arc,
    time::Duration,
};
use tenrai_traidag::{
    ActiveCommittee, CertifiedSnapshotBridgeLimits, FinalizedHead, GenesisState, RuleSchedule,
    SegmentDescriptor, SnapshotSemanticLimits, TrustedFinalizedCheckpoint,
    require_mainnet_finalized_checkpoint,
};
use tenrai_traidag_storage::BootstrapBundlePackageLimits;
use thiserror::Error;
use tracing::{debug, info, warn};

mod bridge_walk;
use bridge_walk::*;
#[cfg(test)]
pub(crate) use staged::GONE_BEFORE_THE_TAIL;
mod staged;
use staged::*;

const MAX_PINNED_SNAPSHOT_PEERS: usize = super::bootstrap_sync::MAX_PINNED_BOOTSTRAP_PEERS;
/// Epoch ends a bridge walk keeps as package targets; providers keep packages for the newest two.
const KEPT_BRIDGE_TARGETS: usize = 3;
/// Committees a bridge walk keeps: a package's state still names cuts that the committees of
/// the two epochs before its own signed.
const KEPT_BRIDGE_COMMITTEES: usize = KEPT_BRIDGE_TARGETS + 2;
const RECOVERY_SEGMENT_WRITE_SLACK_BYTES: u64 = 64 * 1024;
const TAIL_BUSY_RETRY_INITIAL_DELAY: Duration = Duration::from_secs(1);
const TAIL_BUSY_RETRY_MAX_DELAY: Duration = Duration::from_secs(30);
const AUTOMATIC_TAIL_RECOVERY_TIMEOUT: Duration = Duration::from_secs(30);

/// Local services required while a staged snapshot catches up.
#[derive(Clone, Copy, Debug, Default)]
pub struct PeerSnapshotRuntimeOptions {
    pub tenq_dataset: Option<TenQDatasetSettings>,
    pub disk_pressure: Option<DiskPressureConfig>,
    pub replace_existing: bool,
}

/// A recovered engine that has reached its certified target and may serve the network.
pub struct PeerSnapshotRuntime {
    engine: SharedCutEngine,
    disk_pressure: Option<DiskPressureMonitor>,
}

struct ScopedRecoveryTask(Option<tokio::task::JoinHandle<()>>);

impl ScopedRecoveryTask {
    async fn stop(&mut self) {
        if let Some(task) = self.0.take() {
            stop_recovery_task(task).await;
        }
    }
}

impl Drop for ScopedRecoveryTask {
    fn drop(&mut self) {
        if let Some(task) = self.0.take() {
            task.abort();
        }
    }
}

impl PeerSnapshotRuntime {
    pub fn into_parts(self) -> (SharedCutEngine, Option<DiskPressureMonitor>) {
        (self.engine, self.disk_pressure)
    }
}

#[expect(
    clippy::large_enum_variant,
    reason = "both variants are large and the value lives for one recovery only"
)]
enum PeerSnapshotStage {
    Active(TraiDagChainStore),
    Staged(crate::chain::bootstrap::StagedSnapshotRecovery),
}

#[expect(
    clippy::large_enum_variant,
    reason = "decided once per recovery; boxing would lose Copy for no gain"
)]
#[derive(Clone, Copy, Eq, PartialEq)]
enum SnapshotRecoveryIntent {
    Explicit,
    AutomaticFresh,
    AutomaticHistoryReplacement { local: LocalChain },
    AutomaticHistoryResume,
}

/// What a node that replaces its store finalized itself. Its head rarely is an epoch end, so no
/// bridge starts there; the walk from genesis has to pass the last epoch end it knows instead.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct LocalChain {
    head_height: u64,
    epoch_end: Option<FinalizedHead>,
}

impl LocalChain {
    /// Whether a link from `from` up to `reached` stays on this chain.
    fn allows(self, from: u64, reached: FinalizedHead) -> bool {
        let Some(end) = self.epoch_end else {
            return true;
        };
        match reached.height().cmp(&end.height()) {
            std::cmp::Ordering::Less => true,
            std::cmp::Ordering::Equal => reached == end,
            std::cmp::Ordering::Greater => from >= end.height(),
        }
    }
}

impl SnapshotRecoveryIntent {
    const fn allows_absence(self) -> bool {
        !matches!(self, Self::Explicit)
    }

    /// Only a fresh node chooses a recovery target from peers.
    const fn selects_automatic_target(self) -> bool {
        matches!(self, Self::AutomaticFresh)
    }

    const fn preserves_active_store(self) -> bool {
        matches!(
            self,
            Self::AutomaticHistoryReplacement { .. } | Self::AutomaticHistoryResume
        )
    }

    /// A durable preserved handoff may only reopen its existing staged slot.
    const fn resumes_preserved_recovery(self) -> bool {
        matches!(self, Self::AutomaticHistoryResume)
    }

    const fn starts_new_preserved_recovery(self) -> bool {
        matches!(self, Self::AutomaticHistoryReplacement { .. })
    }

    const fn minimum_snapshot_height(self) -> Option<u64> {
        match self {
            Self::AutomaticHistoryReplacement { local } => Some(local.head_height),
            Self::Explicit | Self::AutomaticFresh | Self::AutomaticHistoryResume => None,
        }
    }

    const fn local_chain(self) -> Option<LocalChain> {
        match self {
            Self::AutomaticHistoryReplacement { local } => Some(local),
            Self::Explicit | Self::AutomaticFresh | Self::AutomaticHistoryResume => None,
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum SnapshotRecoveryTargetPolicy {
    Fresh,
    ReplaceExisting,
    PreserveExisting,
}

mod budget;
use budget::RecoverySegmentBudget;

/// Local inputs fixed before an authenticated peer snapshot download begins.
#[derive(Clone)]
pub(crate) struct PeerBootstrapOpen {
    trust: RecoveryTrust,
    peers: Vec<SwarmPeer>,
}

#[derive(Clone, Copy)]
struct RecoveryTrust {
    checkpoint: Option<TrustedFinalizedCheckpoint>,
    local_chain: Option<LocalChain>,
    compiled_genesis_source: Option<SnapshotBridgeSource>,
    package_limits: BootstrapBundlePackageLimits,
    semantic_limits: SnapshotSemanticLimits,
}

#[derive(Clone)]
struct RecoveryStore<'a> {
    data_dir: &'a Path,
    rules: RuleSchedule,
    genesis: GenesisState,
    storage_config: StorageConfig,
}

impl RecoveryStore<'_> {
    fn begin_session(&self) -> Result<crate::chain::bootstrap::ChainStoreSession, ChainStoreError> {
        TraiDagChainStore::begin_session(self.data_dir, self.rules, self.genesis.clone())
    }
}

#[derive(Debug, Error)]
pub(crate) enum PeerBootstrapOpenError {
    #[error("peer bootstrap checkpoint does not match the local genesis descriptor")]
    CheckpointMismatch,
    #[error("peer bootstrap requires between one and {MAX_BOOTSTRAP_PEERS} pinned peers")]
    PeerCount,
    #[error("peer bootstrap pins must use distinct transport identities")]
    DuplicatePeer,
    #[error("peer bootstrap pins must use distinct node identities")]
    DuplicateNodeIdentity,
    #[error("peer bootstrap pins must not reuse a transport address")]
    DuplicateAddress,
    #[error("a certified snapshot bridge did not advance its trusted source")]
    BridgeProgress,
    #[error(
        "no certified snapshot offered by the pinned peers is newer than the local finalized head"
    )]
    NoNewerSnapshot,
    #[error("the bridges peers serve leave the chain this node finalized at height {0}")]
    LeavesLocalChain(u64),
    #[error(transparent)]
    WalkedBridges(#[from] WalkedBridgesError),
    #[error("the authorized history recovery journal is no longer available")]
    PreservedRecoveryResumeMissing,
    #[error("peer bootstrap has no trusted checkpoint source")]
    CheckpointRequired,
    #[error(transparent)]
    Chain(#[from] ChainStoreError),
    #[error(transparent)]
    Transport(#[from] io::Error),
    #[error(transparent)]
    Download(#[from] PeerBootstrapError),
    #[error(transparent)]
    Bridge(#[from] SnapshotBridgeRecoveryError),
    #[error(transparent)]
    Install(#[from] PeerBootstrapInstallError),
}

impl PeerBootstrapOpen {
    fn new(trust: RecoveryTrust, peers: Vec<SwarmPeer>) -> Result<Self, PeerBootstrapOpenError> {
        require_peer_count(&peers)?;
        Ok(Self { trust, peers })
    }
}

/// Recovers a selected node before public services start.
///
/// The configured peers are transport pins, not a source of checkpoint or chain identity.
pub async fn start_compiled_mainnet_peer_bootstrap(
    data_dir: impl AsRef<Path>,
    rules: RuleSchedule,
    genesis: GenesisState,
    storage_config: StorageConfig,
    peers: Vec<SwarmPeer>,
    options: PeerSnapshotRuntimeOptions,
) -> io::Result<PeerSnapshotRuntime> {
    start_compiled_mainnet_peer_bootstrap_with_intent(
        data_dir,
        rules,
        genesis,
        storage_config,
        SnapshotPeers::Known(peers),
        options,
        SnapshotRecoveryIntent::Explicit,
    )
    .await?
    .ok_or_else(|| io::Error::other("peer snapshot recovery did not start"))
}

/// Attempts startup recovery without replacing an existing local database.
pub async fn try_start_compiled_mainnet_peer_bootstrap(
    data_dir: impl AsRef<Path>,
    rules: RuleSchedule,
    genesis: GenesisState,
    storage_config: StorageConfig,
    peers: Vec<SwarmPeer>,
    options: PeerSnapshotRuntimeOptions,
) -> io::Result<Option<PeerSnapshotRuntime>> {
    start_compiled_mainnet_peer_bootstrap_with_intent(
        data_dir,
        rules,
        genesis,
        storage_config,
        SnapshotPeers::Known(peers),
        options,
        SnapshotRecoveryIntent::AutomaticFresh,
    )
    .await
}

/// Starts a fresh store using configured peers, including seeds named by address.
pub async fn try_start_configured_peer_snapshot(
    data_dir: impl AsRef<Path>,
    rules: RuleSchedule,
    genesis: GenesisState,
    storage_config: StorageConfig,
    config: &PublicP2pConfig,
    options: PeerSnapshotRuntimeOptions,
) -> io::Result<Option<PeerSnapshotRuntime>> {
    start_compiled_mainnet_peer_bootstrap_with_intent(
        data_dir,
        rules,
        genesis,
        storage_config,
        SnapshotPeers::Configured(config),
        options,
        SnapshotRecoveryIntent::AutomaticFresh,
    )
    .await
}

/// Attempts a persisted history recovery of a node that holds a store.
///
/// This path bypasses the ordinary direct-tail source selection. The walk from genesis has to pass
/// the last epoch end this node finalized, and the store stays until the new one is whole.
pub async fn try_start_history_handoff_peer_bootstrap(
    data_dir: impl AsRef<Path>,
    rules: RuleSchedule,
    genesis: GenesisState,
    storage_config: StorageConfig,
    peers: Vec<SwarmPeer>,
    options: PeerSnapshotRuntimeOptions,
) -> io::Result<Option<PeerSnapshotRuntime>> {
    start_history_handoff_peer_bootstrap(
        data_dir.as_ref(),
        rules,
        genesis,
        storage_config,
        SnapshotPeers::Known(peers),
        options,
    )
    .await
}

/// Continues history recovery using configured peers.
pub async fn try_start_configured_history_handoff(
    data_dir: impl AsRef<Path>,
    rules: RuleSchedule,
    genesis: GenesisState,
    storage_config: StorageConfig,
    config: &PublicP2pConfig,
    options: PeerSnapshotRuntimeOptions,
) -> io::Result<Option<PeerSnapshotRuntime>> {
    start_history_handoff_peer_bootstrap(
        data_dir.as_ref(),
        rules,
        genesis,
        storage_config,
        SnapshotPeers::Configured(config),
        options,
    )
    .await
}

async fn start_history_handoff_peer_bootstrap(
    data_dir: &Path,
    rules: RuleSchedule,
    genesis: GenesisState,
    storage_config: StorageConfig,
    sources: SnapshotPeers<'_>,
    options: PeerSnapshotRuntimeOptions,
) -> io::Result<Option<PeerSnapshotRuntime>> {
    require_snapshot_recovery_storage_config(storage_config)?;
    let intent = history_handoff_recovery_intent(data_dir, rules, genesis.clone(), storage_config)?;

    start_compiled_mainnet_peer_bootstrap_with_intent(
        data_dir,
        rules,
        genesis,
        storage_config,
        sources,
        options,
        intent,
    )
    .await
}

fn history_handoff_recovery_intent(
    data_dir: &Path,
    rules: RuleSchedule,
    genesis: GenesisState,
    storage_config: StorageConfig,
) -> io::Result<SnapshotRecoveryIntent> {
    let mut session =
        TraiDagChainStore::begin_session(data_dir, rules, genesis).map_err(io::Error::other)?;
    if session
        .has_authorized_preserved_snapshot_recovery()
        .map_err(io::Error::other)?
    {
        return Ok(SnapshotRecoveryIntent::AutomaticHistoryResume);
    }

    let chain = session.open(storage_config).map_err(io::Error::other)?;
    let status = chain.storage_status().map_err(io::Error::other)?;
    if !allows_automatic_history_replacement(status) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "history recovery cannot preserve this local storage profile",
        ));
    }
    let head = chain.finalized_head().map_err(io::Error::other)?.height();
    let path_end = seed_walked_bridges(data_dir, &chain).map_err(io::Error::other)?;
    let epoch_end = chain
        .store()
        .held_epoch_end(chain.genesis(), chain.rules(), head)
        .map_err(io::Error::other)?
        .or(path_end);
    Ok(SnapshotRecoveryIntent::AutomaticHistoryReplacement {
        local: LocalChain {
            head_height: head,
            epoch_end,
        },
    })
}

enum SnapshotPeers<'a> {
    Known(Vec<SwarmPeer>),
    Configured(&'a PublicP2pConfig),
}

fn validate_snapshot_peers(peers: &[SwarmPeer]) -> io::Result<()> {
    if peers.len() > MAX_PINNED_SNAPSHOT_PEERS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "peer snapshot bootstrap accepts at most 48 pinned peers",
        ));
    }
    if !peers.is_empty() {
        require_distinct_pinned_peers(peers).map_err(io::Error::other)?;
    }
    Ok(())
}

fn append_snapshot_hints(peers: &mut Vec<SwarmPeer>, hints: Vec<SwarmPeer>) {
    let mut peer_ids = peers
        .iter()
        .map(|peer| peer.peer_id)
        .collect::<HashSet<_>>();
    let mut identities = peers
        .iter()
        .map(|peer| peer.node_identity)
        .collect::<HashSet<_>>();
    let mut addresses = peers
        .iter()
        .flat_map(|peer| peer.addresses.iter().cloned())
        .collect::<HashSet<_>>();
    for mut peer in hints {
        if peers.len() == MAX_PINNED_SNAPSHOT_PEERS {
            break;
        }
        if peer_ids.contains(&peer.peer_id) || identities.contains(&peer.node_identity) {
            continue;
        }
        peer.addresses
            .retain(|address| addresses.insert(address.clone()));
        if peer.addresses.is_empty() {
            continue;
        }
        peer_ids.insert(peer.peer_id);
        identities.insert(peer.node_identity);
        peers.push(peer);
    }
}

async fn start_compiled_mainnet_peer_bootstrap_with_intent(
    data_dir: impl AsRef<Path>,
    rules: RuleSchedule,
    genesis: GenesisState,
    storage_config: StorageConfig,
    sources: SnapshotPeers<'_>,
    options: PeerSnapshotRuntimeOptions,
    intent: SnapshotRecoveryIntent,
) -> io::Result<Option<PeerSnapshotRuntime>> {
    require_snapshot_recovery_storage_config(storage_config)?;
    let data_dir = data_dir.as_ref();
    if let SnapshotPeers::Known(peers) = &sources {
        validate_snapshot_peers(peers)?;
    }
    // A crash or a failed install can leave the checked download in a slot no journal owns: it goes
    // back before anything measures the disk or stages a download.
    TraiDagChainStore::begin_session(data_dir, rules, genesis.clone())
        .and_then(|session| session.return_moved_package())
        .map_err(io::Error::other)?;
    let automatic_target = if intent.selects_automatic_target() {
        let session = TraiDagChainStore::begin_session(data_dir, rules, genesis.clone())
            .map_err(io::Error::other)?;
        Some(
            session
                .automatic_snapshot_recovery_target()
                .map_err(io::Error::other)?,
        )
    } else {
        None
    };
    if automatic_target == Some(AutomaticSnapshotRecoveryTarget::ExistingRecoveryPending) {
        warn!("leaving an unselected snapshot recovery for later cleanup");
        return Ok(None);
    }
    if automatic_target == Some(AutomaticSnapshotRecoveryTarget::Existing) {
        return Ok(None);
    }
    if automatic_target == Some(AutomaticSnapshotRecoveryTarget::Resume) {
        let completed = {
            let mut session = TraiDagChainStore::begin_session(data_dir, rules, genesis.clone())
                .map_err(io::Error::other)?;
            session
                .open_completed_snapshot_activation(storage_config)
                .map_err(io::Error::other)?
        };
        if let Some(chain) = completed {
            let monitor = recovery_disk_monitor(data_dir, options.disk_pressure)?;
            let (engine, monitor) =
                prepare_recovered_engine(chain, options.tenq_dataset, monitor, false).await?;
            return Ok(Some(PeerSnapshotRuntime {
                engine,
                disk_pressure: Some(monitor),
            }));
        }
    }
    let fresh = automatic_target == Some(AutomaticSnapshotRecoveryTarget::Fresh);
    let peers = match sources {
        SnapshotPeers::Known(peers) => peers,
        SnapshotPeers::Configured(config) => {
            let chain_id = genesis.descriptor().chain_id();
            let mut peers = snapshot_recovery_sources(
                config,
                data_dir,
                &chain_id.to_hex(),
                storage_config.mode,
            )?;
            let (direct, directory) = tokio::join!(
                async {
                    if peers.is_empty() {
                        discover_snapshot_peers(config, data_dir, chain_id).await
                    } else {
                        Ok(Vec::new())
                    }
                },
                discover_directory_peers(config, data_dir, chain_id, WireLimits::for_rules(rules))
            );
            match direct {
                Ok(discovered) => append_snapshot_hints(&mut peers, discovered),
                Err(error) if fresh || intent.preserves_active_store() => {
                    warn!(%error, "snapshot seed discovery failed");
                }
                Err(error) => return Err(error),
            }
            match directory {
                Ok(hints) => append_snapshot_hints(&mut peers, hints),
                Err(error) => warn!(%error, "snapshot peer directory lookup failed"),
            }
            validate_snapshot_peers(&peers)?;
            peers
        }
    };
    if fresh && peers.is_empty() {
        return Ok(None);
    }
    // The recovery future is large; on the heap it stays off the caller's stack.
    match Box::pin(recover_from_peers(
        data_dir,
        rules,
        genesis,
        storage_config,
        peers,
        options,
        intent,
    ))
    .await
    {
        // Keep the verified snapshot staged if its pinned peers are unreachable.
        // The next start can resume tail replay from that state.
        Err(error) if fresh && keeps_the_staged_snapshot(&error) => {
            warn!(%error, "the checked snapshot stays staged; the next start replays its tail");
            Err(error)
        }
        // Too little free memory: a sync from genesis needs no less and would never catch up.
        Err(error) if fresh && memory_is_short(&error) => {
            let free = tenrai_platform::available_memory_bytes()
                .map_or_else(|_| "unknown".to_owned(), tenrai_traidag_storage::size_text);
            warn!(
                %error,
                "the snapshot start needs more free memory than the {free} there is; close other programs or add memory. A downloaded package stays and the next start goes on from it"
            );
            Err(error)
        }
        // A failure of this machine's disk or files: a fall back to genesis would throw away a
        // download that is fine, and the next start would only fetch it again into the same disk.
        Err(error) if fresh && keeps_the_download(&error) => {
            let free = tenrai_platform::available_disk_bytes(data_dir)
                .map_or_else(|_| "unknown".to_owned(), tenrai_traidag_storage::size_text);
            warn!(
                %error,
                "the snapshot start stopped on this machine's disk or files with {free} free; the downloaded package stays and the next start goes on from it"
            );
            Err(error)
        }
        // A fresh node can fall back to genesis if snapshot startup fails, and discard the files
        // left by that incomplete attempt. Once a journal, a selected slot or a store holds state,
        // the reset leaves it alone and the next start goes on from it.
        Err(error) if fresh => {
            if !TraiDagChainStore::reset_fresh_database_layout(data_dir)
                .map_err(io::Error::other)?
            {
                warn!(
                    %error,
                    "the snapshot start stopped after its state was staged; the next start goes on from it"
                );
                return Err(error);
            }
            warn!(%error, "no snapshot start; syncing from genesis");
            discard_download_stages(data_dir)?;
            Ok(None)
        }
        result => result,
    }
}

/// The start stopped at a step this machine has too little free memory for.
fn memory_is_short(error: &io::Error) -> bool {
    use tenrai_traidag_storage::BootstrapMetadataAdmissionError as Memory;
    let open = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<PeerBootstrapOpenError>());
    match open {
        // An I/O error inside another error hides its payload from the source chain.
        Some(PeerBootstrapOpenError::Transport(error)) => Memory::is_busy_in(error),
        _ => Memory::is_busy_in(error),
    }
}

/// Keep the download when the start failed on this machine and not on the package: a full disk,
/// a local read or write, a step the disk cannot hold, or the install of a package that passed
/// its checks.
fn keeps_the_download(error: &io::Error) -> bool {
    if error.kind() == io::ErrorKind::StorageFull {
        return true;
    }
    if let Some(chain) = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<ChainStoreError>())
    {
        return install_failed_here(chain);
    }
    let Some(open) = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<PeerBootstrapOpenError>())
    else {
        return false;
    };
    match open {
        PeerBootstrapOpenError::Transport(error) => error.kind() == io::ErrorKind::StorageFull,
        PeerBootstrapOpenError::Download(error) => download_failed_here(error),
        PeerBootstrapOpenError::Install(PeerBootstrapInstallError::LocalPackage(error)) => {
            error.is_local_failure()
        }
        PeerBootstrapOpenError::Chain(chain)
        | PeerBootstrapOpenError::Install(PeerBootstrapInstallError::Chain(chain)) => {
            install_failed_here(chain)
        }
        _ => false,
    }
}

fn download_failed_here(error: &PeerBootstrapError) -> bool {
    use tenrai_traidag_storage::LocalMaskedBootstrapBundlePackageStagingError as Staging;
    match error {
        PeerBootstrapError::Admission(_)
        | PeerBootstrapError::Room(_)
        | PeerBootstrapError::PersistenceMask { .. }
        | PeerBootstrapError::Resume(super::bootstrap_client::BootstrapResumeError::Io(_))
        | PeerBootstrapError::LocalStaging(Staging::Aborted) => true,
        PeerBootstrapError::Package(error) => error.is_local_failure(),
        PeerBootstrapError::LocalPackage(error)
        | PeerBootstrapError::LocalStaging(Staging::Package(error)) => error.is_local_failure(),
        _ => false,
    }
}

fn install_failed_here(error: &ChainStoreError) -> bool {
    match error {
        ChainStoreError::SnapshotNodeSink(sink) => sink.is_local_failure(),
        ChainStoreError::LocalPeerSnapshotVerification(error) => error.is_local_failure(),
        ChainStoreError::LocalPeerSnapshotPackage(error) => error.is_local_failure(),
        ChainStoreError::SnapshotRecovery(_)
        | ChainStoreError::SnapshotSlot(_)
        | ChainStoreError::SnapshotRoom(_)
        | ChainStoreError::DataDirectory(_) => true,
        _ => false,
    }
}

/// Keep a verified snapshot if its pinned peers are temporarily unavailable, or if its tail stopped
/// on this machine's disk.
fn keeps_the_staged_snapshot(error: &io::Error) -> bool {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<StagedTailRecoveryError>())
        .is_some_and(|error| error.is_transient() || tail_failed_here(error))
}

fn tail_failed_here(error: &StagedTailRecoveryError) -> bool {
    match error {
        StagedTailRecoveryError::Host(super::host::HostError::StoragePressure) => true,
        StagedTailRecoveryError::Activation(chain)
        | StagedTailRecoveryError::Host(super::host::HostError::Chain(chain)) => {
            install_failed_here(chain)
        }
        _ => false,
    }
}

#[cfg(test)]
#[path = "bootstrap_open_tests.rs"]
mod tests;
