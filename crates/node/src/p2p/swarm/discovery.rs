use super::super::{
    links,
    wire::{MAX_PEER_ADVERTISEMENTS, PeerAdvertisement},
};
use super::{
    AddressPeer, MAX_BOOTSTRAP_PEERS, NodeIdentityId, PublicSwarmCapacity, SwarmPeer,
    behaviour::Behaviour,
    peerbook::{
        HistoryCapability, ISOLATED_RETRY, PeerBook, PeerBookError, PeerBookSnapshot,
        load_persisted_peers,
    },
    seed_recovery::DirectoryPeers,
    subnet::{NetworkGroup, remote_network_group},
};
use crate::StorageCapability;
use libp2p::{
    Multiaddr, PeerId, Swarm,
    core::ConnectedPoint,
    multiaddr::Protocol,
    swarm::{DialError, dial_opts::DialOpts},
};
use std::{
    collections::{HashMap, HashSet},
    io,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tracing::{debug, info, warn};

const MAX_IDENTIFY_ADDRESSES: usize = 64;
const MAX_PENDING_HISTORY_CAPABILITIES: usize = 64;
const PENDING_HISTORY_CAPABILITY_TTL: Duration = Duration::from_secs(5 * 60);
const PEERBOOK_FILE: &str = "peerbook-v2.json";
const ADDRESS_RETRY_BASE: Duration = Duration::from_secs(5);
const ADDRESS_RETRY_MAX: Duration = Duration::from_secs(5 * 60);
const DIRECTORY_HINT_LIFETIME: Duration = Duration::from_secs(5 * 60);

pub fn peer_book_path(data_dir: &Path) -> PathBuf {
    data_dir.join("network").join(PEERBOOK_FILE)
}

/// Keeps discovery hints separate from authenticated chain sessions.
pub(super) struct PeerDiscovery {
    peers: PeerBook,
    recovery_sources: HashSet<PeerId>,
    directory_sources: HashMap<PeerId, (NodeIdentityId, Instant)>,
    address_peers: Vec<AddressDial>,
    identify_addresses: HashMap<PeerId, Vec<Multiaddr>>,
    connection_networks: HashMap<PeerId, Option<NetworkGroup>>,
    pending_history: HashMap<PeerId, PendingHistoryCapability>,
    peerbook_path: PathBuf,
    chain_id: String,
}

struct AddressDial {
    addresses: Vec<Multiaddr>,
    sync: bool,
    peer: Option<PeerId>,
    source_rank: Option<u8>,
    attempts: u32,
    next_dial: Instant,
}

#[derive(Clone, Copy)]
struct PendingHistoryCapability {
    node_identity: NodeIdentityId,
    capability: HistoryCapability,
    observed: Instant,
}

impl PublicSwarmCapacity {
    fn dial_slots(self, established: u32, pending: u32) -> usize {
        self.max_established_outbound
            .saturating_sub(established)
            .min(self.max_pending_outbound)
            .saturating_sub(pending) as usize
    }
}

impl PeerDiscovery {
    pub(super) fn new<'a>(
        sync_peer: Option<&'a SwarmPeer>,
        peers: impl IntoIterator<Item = &'a SwarmPeer>,
        address_peers: &[AddressPeer],
        allow_private_discovery: bool,
        data_dir: &Path,
        chain_id: String,
    ) -> io::Result<Self> {
        let mut book = PeerBook::with_private_discovery(allow_private_discovery);
        if let Some(peer) = sync_peer {
            book.insert_preferred_pinned(
                peer.peer_id,
                peer.node_identity,
                peer.addresses.iter().cloned(),
            )
            .map_err(peer_book_error)?;
        }
        for peer in peers {
            book.insert_pinned(
                peer.peer_id,
                peer.node_identity,
                peer.addresses.iter().cloned(),
            )
            .map_err(peer_book_error)?;
        }
        let peerbook_path = peer_book_path(data_dir);
        match load_persisted_peers(&peerbook_path, &chain_id) {
            Ok(recovered) => {
                let mut count = 0;
                for peer in recovered {
                    if book.restore_persisted(
                        peer.peer_id,
                        peer.node_identity,
                        peer.addresses,
                        peer.authenticated_at,
                        peer.history,
                    ) {
                        count += 1;
                    }
                }
                if count != 0 {
                    debug!(count, "restored public swarm dial hints");
                }
            }
            Err(error) => {
                warn!(path = %peerbook_path.display(), %error, "ignored invalid public swarm peerbook");
            }
        }
        let recovery_sources = book
            .snapshot_recovery_records()
            .into_iter()
            .map(|record| record.peer_id)
            .collect();
        let now = Instant::now();
        Ok(Self {
            peers: book,
            recovery_sources,
            directory_sources: HashMap::new(),
            address_peers: address_peers
                .iter()
                .map(|peer| AddressDial {
                    addresses: peer.addresses.clone(),
                    sync: peer.sync,
                    peer: None,
                    source_rank: None,
                    attempts: 0,
                    next_dial: now,
                })
                .collect(),
            identify_addresses: HashMap::new(),
            connection_networks: HashMap::new(),
            pending_history: HashMap::new(),
            peerbook_path,
            chain_id,
        })
    }

    #[cfg(test)]
    pub(in crate::p2p::swarm) fn connection_state_for_test(
        &self,
        peer: PeerId,
    ) -> (bool, Option<Vec<Multiaddr>>, bool) {
        (
            self.connection_networks.contains_key(&peer),
            self.identify_addresses.get(&peer).cloned(),
            self.peers.is_isolated(),
        )
    }

    pub(super) fn persistence_snapshot(&self) -> PeerBookSnapshot {
        self.peers
            .persistence_snapshot(self.peerbook_path.clone(), self.chain_id.clone())
    }

    pub(super) fn set_local_kind(&mut self, local: crate::StorageMode) {
        self.peers.set_local_kind(local);
    }

    pub(super) fn snapshot_recovery_sources(&self) -> Vec<SwarmPeer> {
        self.peers
            .snapshot_recovery_records()
            .into_iter()
            .filter_map(|record| {
                Some(SwarmPeer {
                    peer_id: record.peer_id,
                    node_identity: record.node_identity?,
                    addresses: record.addresses,
                })
            })
            .collect()
    }

    pub(super) fn has_authenticated_persisted_peer(&self) -> bool {
        self.peers.has_authenticated_persisted_peer()
    }

    /// Recovery may only restart through sources trusted before this process started.
    pub(super) fn is_initial_snapshot_recovery_source(&self, peer_id: PeerId) -> bool {
        self.recovery_sources.contains(&peer_id)
    }

    pub(super) fn is_directory_recovery_source(
        &self,
        peer: PeerId,
        identity: Option<NodeIdentityId>,
    ) -> bool {
        self.directory_sources
            .get(&peer)
            .is_some_and(|(expected, seen)| {
                identity == Some(*expected) && seen.elapsed() < DIRECTORY_HINT_LIFETIME
            })
    }

    /// Address-only sources become a local sync preference after their identity is bound.
    pub(super) fn live_source_rank(&self, peer_id: PeerId) -> Option<u8> {
        self.address_peers
            .iter()
            .filter(|target| target.peer == Some(peer_id))
            .filter_map(|target| target.source_rank)
            .min()
    }

    pub(super) fn register_autonat_servers<'a>(
        swarm: &mut Swarm<Behaviour>,
        peers: impl IntoIterator<Item = &'a SwarmPeer>,
    ) {
        for peer in peers {
            for address in &peer.addresses {
                swarm
                    .behaviour_mut()
                    .add_autonat_server(peer.peer_id, Some(address.clone()));
            }
        }
    }

    /// Identify addresses remain untrusted hints until `authenticate` is called.
    pub(super) fn observe_identify<I>(&mut self, peer_id: PeerId, addresses: I)
    where
        I: IntoIterator<Item = Multiaddr>,
    {
        let mut bounded = Vec::with_capacity(MAX_IDENTIFY_ADDRESSES);
        for address in addresses.into_iter().take(MAX_IDENTIFY_ADDRESSES) {
            if !bounded.contains(&address) {
                bounded.push(address);
            }
        }
        self.identify_addresses.insert(peer_id, bounded);
    }

    /// Runs before admission, so a refused duplicate still stops the redial.
    pub(super) fn observe_dialed(&mut self, peer_id: PeerId, endpoint: &ConnectedPoint) {
        let ConnectedPoint::Dialer { address, .. } = endpoint else {
            return;
        };
        let dialed = address
            .iter()
            .filter(|protocol| !matches!(protocol, Protocol::P2p(_)))
            .collect::<Multiaddr>();
        for target in &mut self.address_peers {
            if target.peer.is_none() && target.addresses.contains(&dialed) {
                target.peer = Some(peer_id);
                target.attempts = 0;
            }
        }
    }

    pub(super) fn connected(&mut self, peer_id: PeerId, endpoint: &ConnectedPoint) {
        let regained = self.connection_networks.is_empty();
        self.connection_networks
            .insert(peer_id, remote_network_group(endpoint));
        self.peers.connected(peer_id);
        if regained {
            let now = Instant::now();
            self.peers.regained_a_connection(now);
            for target in &mut self.address_peers {
                if target.peer.is_none() {
                    target.next_dial = now;
                }
            }
        }
    }

    pub(super) fn disconnected(&mut self, peer_id: PeerId) {
        self.identify_addresses.remove(&peer_id);
        self.connection_networks.remove(&peer_id);
        self.pending_history.remove(&peer_id);
        if self.connection_networks.is_empty() {
            self.peers.lost_every_connection();
        }
        self.peers.disconnected(peer_id);
        if !self.peers.is_pinned(peer_id) {
            let retry = Instant::now() + ADDRESS_RETRY_BASE;
            for target in &mut self.address_peers {
                if target.peer == Some(peer_id) {
                    target.peer = None;
                    target.next_dial = retry;
                }
            }
        }
    }

    pub(super) fn accepts_node_identity(
        &self,
        peer_id: PeerId,
        node_identity: NodeIdentityId,
    ) -> bool {
        self.peers.accepts_node_identity(peer_id, node_identity)
    }

    pub(super) fn penalize(&mut self, peer_id: PeerId) {
        self.identify_addresses.remove(&peer_id);
        self.pending_history.remove(&peer_id);
        self.peers.penalize(peer_id);
    }

    /// Promotes a peer only after transport identity, Identify, and chain status agree.
    pub(super) fn authenticate(&mut self, peer_id: PeerId, node_identity: NodeIdentityId) {
        self.expire_pending_history(Instant::now());
        self.pin_address_peer(peer_id, node_identity);
        self.peers.connected(peer_id);
        let Some(addresses) = self.identify_addresses.get(&peer_id) else {
            return;
        };
        let transport_network = self.connection_networks.get(&peer_id).copied().flatten();
        if !self.peers.observe_authenticated(
            peer_id,
            node_identity,
            transport_network,
            addresses.iter().cloned(),
        ) {
            return;
        }
        self.apply_pending_history(peer_id, node_identity);
    }

    /// Records a completed status handshake. The capability is never a validation proof.
    pub(super) fn observe_history_capability(
        &mut self,
        peer_id: PeerId,
        node_identity: NodeIdentityId,
        height: u64,
        history_floor: u64,
        storage: StorageCapability,
    ) {
        self.expire_pending_history(Instant::now());
        let Some(observed_at) = super::peerbook::unix_seconds() else {
            return;
        };
        let Some(capability) = HistoryCapability::new(height, history_floor, storage, observed_at)
        else {
            return;
        };
        if self
            .peers
            .observe_history_capability(peer_id, node_identity, capability)
        {
            return;
        }
        if !self.peers.accepts_node_identity(peer_id, node_identity)
            || (self.pending_history.len() >= MAX_PENDING_HISTORY_CAPABILITIES
                && !self.pending_history.contains_key(&peer_id))
        {
            return;
        }
        self.pending_history.insert(
            peer_id,
            PendingHistoryCapability {
                node_identity,
                capability,
                observed: Instant::now(),
            },
        );
    }

    pub(super) fn advertisements(&mut self, recipient: PeerId) -> Vec<PeerAdvertisement> {
        self.peers
            .advertisements(recipient, MAX_PEER_ADVERTISEMENTS)
            .into_iter()
            .filter_map(|record| {
                record.node_identity.map(|node_identity| PeerAdvertisement {
                    peer_id: record.peer_id,
                    node_identity,
                    addresses: record.addresses,
                })
            })
            .collect()
    }

    /// Referrals remain dial hints until the target completes its own handshake.
    pub(super) fn observe_referrals(
        &mut self,
        source: PeerId,
        advertisements: Vec<PeerAdvertisement>,
    ) {
        for advertisement in advertisements {
            if advertisement.peer_id != source {
                self.peers.observe_referral(
                    source,
                    advertisement.peer_id,
                    advertisement.node_identity,
                    advertisement.addresses,
                );
            }
        }
    }

    pub(super) fn observe_directory_peers(&mut self, peers: DirectoryPeers) {
        let now = Instant::now();
        self.directory_sources
            .retain(|_, (_, seen)| now.saturating_duration_since(*seen) < DIRECTORY_HINT_LIFETIME);
        for (source, peer) in peers {
            self.peers
                .observe_referral(source, peer.peer_id, peer.node_identity, peer.addresses);
            if self.directory_sources.len() < MAX_BOOTSTRAP_PEERS
                || self.directory_sources.contains_key(&peer.peer_id)
            {
                self.directory_sources
                    .insert(peer.peer_id, (peer.node_identity, now));
            }
        }
    }

    pub(super) fn dial_due(&mut self, swarm: &mut Swarm<Behaviour>, capacity: PublicSwarmCapacity) {
        let info = swarm.network_info();
        let connections = info.connection_counters();
        let mut slots = capacity.dial_slots(
            connections.num_established_outgoing(),
            connections.num_pending_outgoing(),
        );
        if slots == 0 {
            return;
        }
        let now = Instant::now();
        // An address-only sync source has no peer ID until the first handshake.
        let sync = self
            .address_peers
            .iter()
            .position(|target| target.sync && target.peer.is_none() && target.next_dial <= now);
        if let Some(index) = sync {
            self.address_peers.swap(0, index);
        }
        let book_slots = slots - usize::from(sync.is_some());
        for record in self.peers.due_dials(now, book_slots) {
            match swarm.dial(links::dial(record.peer_id, record.addresses)) {
                Ok(()) => slots -= 1,
                Err(DialError::DialPeerConditionFalse(_)) => {}
                Err(error) => {
                    debug!(peer = %record.peer_id, pinned = record.pinned, error = links::reason(&error), "public swarm dial was not started");
                    self.peers.disconnected(record.peer_id);
                }
            }
        }
        let longest = if self.peers.is_isolated() {
            ISOLATED_RETRY
        } else {
            ADDRESS_RETRY_MAX
        };
        for target in &mut self.address_peers {
            if slots == 0 {
                break;
            }
            if target.peer.is_some() || target.next_dial > now {
                continue;
            }
            let count = target.addresses.len().max(1);
            let address = target.addresses[target.attempts as usize % count].clone();
            let rounds = target.attempts / count as u32;
            target.attempts = target.attempts.saturating_add(1);
            target.next_dial = now
                + ADDRESS_RETRY_BASE
                    .saturating_mul(1 << rounds.min(6))
                    .min(longest);
            let options = DialOpts::unknown_peer_id().address(address.clone()).build();
            match swarm.dial(options) {
                Ok(()) => slots -= 1,
                Err(error) => {
                    debug!(%address, error = links::reason(&error), "public swarm dial was not started");
                }
            }
        }
    }

    fn pin_address_peer(&mut self, peer_id: PeerId, node_identity: NodeIdentityId) {
        let matching = self
            .address_peers
            .iter()
            .filter(|target| target.peer == Some(peer_id))
            .collect::<Vec<_>>();
        if matching.is_empty() || !self.peers.accepts_node_identity(peer_id, node_identity) {
            return;
        }

        let source_rank = matching
            .iter()
            .map(|target| u8::from(!target.sync))
            .min()
            .expect("matching address peers are non-empty");
        if self.peers.is_pinned(peer_id) {
            self.record_live_source_rank(peer_id, source_rank);
            return;
        }
        let addresses = matching
            .iter()
            .flat_map(|target| target.addresses.iter().cloned())
            .collect::<Vec<_>>();
        let pinned = if source_rank == 0 {
            self.peers
                .insert_preferred_pinned(peer_id, node_identity, addresses)
        } else {
            self.peers.insert_pinned(peer_id, node_identity, addresses)
        };
        match pinned {
            Ok(()) => {
                self.record_live_source_rank(peer_id, source_rank);
                info!(
                    peer = %peer_id,
                    node_identity = %hex::encode(node_identity.as_bytes()),
                    "a peer named by address is bound to this identity until restart"
                );
            }
            Err(error) => {
                debug!(peer = %peer_id, %error, "the peer at a configured address was not pinned");
            }
        }
    }

    fn record_live_source_rank(&mut self, peer_id: PeerId, source_rank: u8) {
        for target in &mut self.address_peers {
            if target.peer == Some(peer_id) {
                target.source_rank = Some(source_rank);
            }
        }
    }

    fn apply_pending_history(&mut self, peer_id: PeerId, node_identity: NodeIdentityId) {
        let Some(pending) = self.pending_history.get(&peer_id).copied() else {
            return;
        };
        if pending.node_identity != node_identity {
            self.pending_history.remove(&peer_id);
            return;
        }
        if self
            .peers
            .observe_history_capability(peer_id, node_identity, pending.capability)
        {
            self.pending_history.remove(&peer_id);
        }
    }

    fn expire_pending_history(&mut self, now: Instant) {
        self.pending_history.retain(|_, pending| {
            now.checked_duration_since(pending.observed)
                .unwrap_or_default()
                < PENDING_HISTORY_CAPABILITY_TTL
        });
    }
}

fn peer_book_error(error: PeerBookError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error.to_string())
}

#[cfg(test)]
#[path = "tests/discovery/discovery.rs"]
mod tests;
