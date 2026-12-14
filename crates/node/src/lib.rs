#![forbid(unsafe_code)]

//! Node services live outside the deterministic TRAIDAG consensus core.

pub(crate) mod api;
mod block_trace;
mod chain;
mod disk_pressure;
mod genesis;
mod identity;
mod p2p;
mod snapshot_room;
mod storage_mode;

pub use api::{
    BrowserAccess, BrowserAccessError, PublicApi, Submissions, Submitted,
    enforce_mining_control_bind,
    serve_with_mining_control_limits as serve_traidag_http_with_mining_control,
    serve_with_mining_control_limits_and_public_api as serve_traidag_http_with_mining_control_and_public_api,
    sync_status,
};
pub use chain::api_limits::RpcLimits;
pub use chain::bootstrap::{
    ArchiveHistoryError, CHAIN_DATABASE_DIRECTORY, ChainStore as TraiDagChainStore,
    ChainStoreError, SnapshotSlotError,
};
pub use chain::dev_validator::{DevValidatorError, development_seats, run_development_validator};
pub use chain::engine::{
    CommitteeSeat, CutEngine, CutEngineError, CutOutcome, EngineLock, SharedCutEngine,
};
pub use chain::equivocation_status::{EquivocationStatus, EquivocationStatusError};
pub use chain::events::{
    CutFinalizedEvent, EVENT_PROTOCOL, EventCheckpoint, EventResyncReason, NodeEvent,
    ResyncRequiredEvent,
};
pub use chain::finality::{
    AttachedFinalityService, FinalityConfig, FinalityError, FinalityHandoffError,
    attach_finality_service, spawn_finality_service,
};
pub use chain::heartbeat_snapshot::{
    MAX_VALIDATOR_HEARTBEAT_RESERVES, ValidatorHeartbeatSnapshot, ValidatorHeartbeatSnapshotError,
};
pub use chain::mempool::{Mempool, MempoolError};
pub use chain::mining::{MINING_JOB_DOMAIN, MiningError, WorkTemplate, job_id};
pub use chain::retention_service::{
    PrunedRetentionServiceError, spawn_retention_service,
    spawn_retention_service_with_disk_pressure,
};
pub use chain::signer_handover::{finish_signing_handover, note_signing_handover};
pub use chain::step_costs::{Step, StepCost, step_costs};
pub use chain::tenq_dataset::{
    TenQDatasetServiceError, TenQDatasetSettings, prepare_tenq_datasets, prepare_tenq_light_caches,
    spawn_tenq_dataset_service,
};
pub use chain::validator_key::{
    ValidatorKeyError, load_heartbeat_fee_seed, load_validator_seat, load_validator_seed,
};
pub use chain::view::{ChainHead, ChainIssuance, FEE_QUOTE_PROFILE, FeeQuote};
pub use chain::work_pool::{AdmittedWork, WorkPool, WorkPoolError};
pub use disk_pressure::{
    DiskPressure, DiskPressureConfig, DiskPressureConfigError, DiskPressureMode,
    DiskPressureMonitor, MAX_DISK_PRESSURE_POLL_INTERVAL, MIN_DISK_PRESSURE_POLL_INTERVAL,
    transition_disk_pressure,
};
pub use genesis::manifest::{
    GENESIS_MANIFEST_FORMAT, GenesisManifest as TraiDagManifest, GenesisManifestError,
    ManifestAllocation, ManifestValidator,
};
pub use identity::mldsa::{load_or_create_mldsa_identity, mldsa_identity_path};
pub use p2p::host::{Acceptance, HistoryRecoveryNotice, HostError, NodeHost};
pub use snapshot_room::{SnapshotRoomError, SnapshotRoomStep};
pub use p2p::timings::{CutStep, CutTimings, ProposalGrace};
pub use p2p::{
    AddressPeer, AddressPeerSettings, AttachedValidatorOverlay, PeerSnapshotRuntime,
    PeerSnapshotRuntimeOptions, PublicP2pConfig, PublicP2pSettings, PublicPeerSettings,
    QuicCongestionControl, RELAY_FANOUT_ALL, SwarmPeer, ValidatorOverlayConfig,
    ValidatorOverlaySettings, attach_validator_overlay, forget_stale_snapshot_download,
    host_key_path, peer_book_path, prepare_validator_overlay_endpoint, run_history_check,
    run_public_swarm, run_validator_overlay, snapshot_recovery_sources,
    start_compiled_mainnet_peer_bootstrap, try_start_compiled_mainnet_peer_bootstrap,
    try_start_configured_history_handoff, try_start_configured_peer_snapshot,
    try_start_history_handoff_peer_bootstrap,
};
pub(crate) use storage_mode::StorageCapability;
pub use storage_mode::{StorageConfig, StorageConfigError, StorageMode, StorageStatus};
pub use tenrai_auth::api_envelope::{ResponseEnvelope, ResponseSigner, node_identity};
pub use tenrai_traidag::{EpochRules, Network as TraiDagNetwork};
pub use tenrai_traidag_storage::{
    BackgroundIo, BackgroundIoError, BackgroundWrites, ColumnMemory, ShallowPreload, StorageMemory,
    StoreCaches, StoreCachesError, configure_background_io, configure_store_caches,
};
