use crate::chain::engine::CutEngine;
use crate::chain::engine::EngineLock;
use crate::chain::engine::tests::{directory, engine, manifest, mine_to, seats};
use crate::chain::snapshot_limits::retention_limits;
use crate::chain::snapshot_recovery_tests::restore_pruned_snapshot;
use crate::genesis::manifest::GenesisManifest;
use crate::identity::mldsa::load_or_create_mldsa_identity;
use crate::p2p::host::NodeHost;
use crate::p2p::node_auth::NodeIdentityId;
use crate::p2p::swarm::{PublicP2pConfig, SwarmPeer, run_public_swarm, trace};
use crate::p2p::transport::QuicCongestionControl;
use crate::{StorageConfig, StorageMode, StorageStatus, chain::bootstrap::ChainStore};
use libp2p::Multiaddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tenrai_traidag::FinalizedHead;
use tenrai_traidag_storage::PruningPolicy;

#[path = "swarm_socket/catch_up.rs"]
mod catch_up;
pub(crate) use catch_up::*;
#[path = "swarm_socket/fallback.rs"]
mod fallback;

pub(crate) fn open(path: &PathBuf) -> NodeHost {
    try_open(path).expect("the store reopens")
}

pub(crate) fn try_open(path: &PathBuf) -> Result<NodeHost, String> {
    try_open_with(path, &manifest())
}

/// As [`open`], for a chain of another genesis manifest.
pub(crate) fn open_with(path: &PathBuf, manifest: &GenesisManifest) -> NodeHost {
    try_open_with(path, manifest).expect("the store reopens")
}

fn try_open_with(path: &PathBuf, manifest: &GenesisManifest) -> Result<NodeHost, String> {
    let store = ChainStore::open(path, manifest).map_err(|error| error.to_string())?;
    let engine = CutEngine::new(store, seats()).map_err(|error| error.to_string())?;
    Ok(NodeHost::new(Arc::new(EngineLock::new(engine))))
}
