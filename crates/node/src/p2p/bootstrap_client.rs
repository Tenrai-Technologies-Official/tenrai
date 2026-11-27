mod admitted_codec;
mod behaviour;
mod bridge_path;
mod bridge_recovery;
mod bridge_stage;
mod resume;
mod runner;

pub(crate) use bridge_path::{
    WalkedBridges, WalkedBridgesError, seed_walked_bridges, walked_bridges_path,
};
#[cfg(test)]
pub(crate) use bridge_recovery::test_roots;
pub(crate) use bridge_recovery::{
    SnapshotBridgeAdmission, SnapshotBridgeAdmissionError, SnapshotBridgeRecoveryCoordinator,
    SnapshotBridgeRecoveryError, SnapshotBridgeSource, VerifiedSnapshotBridgeRecovery,
};
pub use resume::forget_stale_snapshot_download;
pub(crate) use resume::{BootstrapResumeBinding, BootstrapResumeError, BootstrapResumeStage};

use super::{
    bootstrap_sync::{BootstrapTransport, BootstrapTransportError, MAX_BOOTSTRAP_PEERS},
    bootstrap_wire::{BootstrapRequest, BootstrapResponse},
    handshake::PinnedPeers,
    invalid_data,
    node_auth::NodeIdentityId,
    swarm::SwarmPeer,
};
use futures_util::future::BoxFuture;
use libp2p::{PeerId, request_response};
use runner::Runner;
use std::{
    collections::{HashMap, HashSet},
    io,
    path::Path,
    time::Instant,
};
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_primitives::Hash384;
use tokio::sync::{mpsc, oneshot};
use tracing::debug;

const MAX_BOOTSTRAP_COMMANDS: usize = MAX_BOOTSTRAP_PEERS;
const MAX_BOOTSTRAP_ADDRESSES_PER_PEER: usize = 8;

/// Removes what bridge and package downloads staged in `data_dir`.
pub(crate) fn discard_download_stages(data_dir: &Path) -> io::Result<()> {
    resume::discard_previous(data_dir)?;
    let (package, files) = resume::BootstrapResumeStage::paths(data_dir);
    for directory in [bridge_stage::SnapshotBridgeStage::path(data_dir), package] {
        match std::fs::remove_dir_all(&directory) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
    }
    for file in files.into_iter().chain([walked_bridges_path(data_dir)]) {
        match std::fs::remove_file(&file) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
    }
    Ok(())
}

/// Outbound-only transport for a pre-open snapshot download.
#[derive(Clone)]
pub(crate) struct BootstrapClient {
    commands: mpsc::Sender<Command>,
}

pub(super) struct Command {
    pub(super) peer: PeerId,
    pub(super) request: BootstrapRequest,
    pub(super) reply: oneshot::Sender<Result<BootstrapResponse, BootstrapTransportError>>,
}

#[derive(Clone)]
pub(super) struct BootstrapPeer {
    pub(super) identity: NodeIdentityId,
    pub(super) addresses: Vec<libp2p::Multiaddr>,
}

pub(super) struct PendingRequest {
    pub(super) request: BootstrapRequest,
    pub(super) reply: oneshot::Sender<Result<BootstrapResponse, BootstrapTransportError>>,
    pub(super) request_id: Option<request_response::OutboundRequestId>,
    pub(super) deadline: Instant,
}

impl BootstrapClient {
    /// Starts the isolated client with an explicit task owner.
    pub(crate) fn spawn_owned(
        chain_id: Hash384,
        host_key: libp2p::identity::Keypair,
        node_identity: MlDsa65KeygenSeed,
        peers: Vec<SwarmPeer>,
        memory: std::sync::Arc<tenrai_traidag_storage::BootstrapMetadataReservation>,
    ) -> io::Result<(Self, tokio::task::JoinHandle<()>)> {
        let runtime = tokio::runtime::Handle::try_current()
            .map_err(|_| io::Error::other("bootstrap client requires a Tokio runtime"))?;
        let runner = Runner::new(chain_id, host_key, node_identity, peers, Some(memory))?;
        let (commands, receiver) = mpsc::channel(MAX_BOOTSTRAP_COMMANDS);
        let task = runtime.spawn(async move {
            if let Err(error) = runner.run(receiver).await {
                debug!(%error, "bootstrap client stopped");
            }
        });
        Ok((Self { commands }, task))
    }
}

impl BootstrapTransport for BootstrapClient {
    fn request<'a>(
        &'a self,
        peer: PeerId,
        request: BootstrapRequest,
    ) -> BoxFuture<'a, Result<BootstrapResponse, BootstrapTransportError>> {
        #[cfg(test)]
        crate::p2p::bootstrap_rollover_tests::record_request(peer, &request);
        Box::pin(async move {
            let (reply, response) = oneshot::channel();
            match self.commands.try_send(Command {
                peer,
                request,
                reply,
            }) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    return Err(BootstrapTransportError::Busy);
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Err(BootstrapTransportError::Unavailable);
                }
            }
            response
                .await
                .unwrap_or(Err(BootstrapTransportError::Unavailable))
        })
    }
}

/// Only the configured peers get through, each with its configured identity.
pub(super) fn pinned(peers: &HashMap<PeerId, BootstrapPeer>) -> PinnedPeers {
    PinnedPeers::new(
        peers
            .iter()
            .map(|(peer, configured)| (*peer, configured.identity))
            .collect(),
    )
}

pub(super) fn configured_peers(
    local_peer: PeerId,
    local_identity: NodeIdentityId,
    peers: Vec<SwarmPeer>,
) -> io::Result<HashMap<PeerId, BootstrapPeer>> {
    if peers.is_empty() {
        return Err(invalid_data(
            "bootstrap client requires at least one configured peer",
        ));
    }
    if peers.len() > MAX_BOOTSTRAP_PEERS {
        return Err(invalid_data("bootstrap client peer limit exceeded"));
    }
    let mut peer_ids = HashSet::new();
    let mut identities = HashSet::new();
    let mut configured = HashMap::with_capacity(peers.len());
    for peer in peers {
        if peer.peer_id == local_peer || peer.node_identity == local_identity {
            return Err(invalid_data(
                "bootstrap client cannot dial its own identity",
            ));
        }
        if peer.addresses.is_empty() || peer.addresses.len() > MAX_BOOTSTRAP_ADDRESSES_PER_PEER {
            return Err(invalid_data(
                "bootstrap peer has an invalid dial address set",
            ));
        }
        let mut addresses = HashSet::new();
        if !peer
            .addresses
            .iter()
            .all(|address| addresses.insert(address))
        {
            return Err(invalid_data("bootstrap peer dial addresses must be unique"));
        }
        if !peer_ids.insert(peer.peer_id) || !identities.insert(peer.node_identity) {
            return Err(invalid_data("bootstrap peer identities must be unique"));
        }
        configured.insert(
            peer.peer_id,
            BootstrapPeer {
                identity: peer.node_identity,
                addresses: peer.addresses,
            },
        );
    }
    Ok(configured)
}
