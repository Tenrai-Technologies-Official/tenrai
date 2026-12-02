mod address_lane;
mod admission;
mod behaviour;
mod bootstrap_serve;
mod connected;
mod cut_position;
mod discovery;
mod identity_gate;
mod inventory;
mod inventory_check;
#[path = "work/live.rs"]
mod live_work;
mod member_limits;
#[path = "work/partial.rs"]
mod partial_work;
mod peerbook;
mod private_relay;
mod reachability;
mod relay;
#[path = "relay/admission.rs"]
mod relay_admission;
#[path = "relay/lane.rs"]
mod relay_lane;
#[path = "relay/service.rs"]
mod relay_service;
mod request_stats;
mod request_tracker;
mod runner;
mod seed_recovery;
mod serve_budget;
mod session;
mod silence;
mod subnet;
#[path = "sync_lane/hedge.rs"]
mod sync_hedge;
mod sync_lane;
#[cfg(test)]
pub(crate) use private_relay::PRIVATE_OFFERS_FOR_TEST;
#[cfg(test)]
pub(crate) use sync_lane::PRIVATE_ITEMS_BEFORE_BUSY;
#[path = "sync_lane/rate.rs"]
mod sync_rate;
#[path = "sync_lane/serve.rs"]
mod sync_serve;
#[cfg(test)]
pub(crate) mod trace;
mod waiting_transactions;
#[path = "work/wanted.rs"]
mod wanted_timeline;
mod work;

#[cfg(test)]
#[path = "tests/relay/relay_integration.rs"]
mod relay_integration_tests;

use super::{
    bootstrap_provider::load_served_snapshot_bridges,
    bootstrap_server::{BootstrapPackageResponder, PackageTrust},
    identity,
    node_auth::NodeIdentityId,
};
use super::{
    handshake::NodeHandshake,
    transport::{self, AuthenticatedTls, QuicCongestionControl},
};
use crate::p2p::host::{NodeHost, host_error};
use identity_gate::PublicGate;
use libp2p::{Multiaddr, PeerId, SwarmBuilder, multiaddr::Protocol};
use serde::Deserialize;
use std::{
    collections::HashSet,
    io,
    net::{Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
    sync::Arc,
};
use tenrai_primitives::params::node::{
    BOOTSTRAP_INBOUND_CONNECTIONS, BOOTSTRAP_OUTBOUND_CONNECTIONS, PUBLIC_CONNECTIONS_PER_IP,
    PUBLIC_MAX_CONNECTIONS, PUBLIC_OUTBOUND_CONNECTIONS, RELAY_FANOUT,
};
use tenrai_traidag_storage::FinalizedStateLocator;

use behaviour::{Behaviour, BehaviourConfig};
use discovery::PeerDiscovery;

pub(crate) use bootstrap_serve::BOOTSTRAP_CHUNK_REFILL;
pub use discovery::peer_book_path;
pub(crate) use peerbook::is_public_discovery_address;
#[cfg(test)]
pub(crate) use relay_service::config as relay_service_config;
#[cfg(test)]
pub(crate) use runner::SYNC_ANTI_ENTROPY_INTERVAL;
mod peer_directory;
pub(crate) use seed_recovery::{discover_directory_peers, discover_snapshot_peers};

mod settings;
pub use settings::*;

const STANDARD_PUBLIC_INBOUND_CONNECTIONS: u32 =
    (PUBLIC_MAX_CONNECTIONS - PUBLIC_OUTBOUND_CONNECTIONS) as u32;
const STANDARD_PUBLIC_OUTBOUND_CONNECTIONS: u32 = PUBLIC_OUTBOUND_CONNECTIONS as u32;
const STANDARD_PUBLIC_PENDING_INBOUND_CONNECTIONS: u32 = 16;
const STANDARD_PUBLIC_PENDING_OUTBOUND_CONNECTIONS: u32 = 8;
const BOOTSTRAP_PUBLIC_PENDING_INBOUND_CONNECTIONS: u32 = 64;
const BOOTSTRAP_PUBLIC_PENDING_OUTBOUND_CONNECTIONS: u32 = 16;
const MAX_BOOTSTRAP_PEERS: usize = 48;
const MAX_RELAY_PEERS: usize = 16;
const MAX_ADDRESSES_PER_PEER: usize = 8;
const MAX_CONNECTIONS_PER_IP_LIMIT: usize = 64;

/// A pinned public peer identity with one or more candidate transport addresses.
#[derive(Clone, Debug)]
pub struct SwarmPeer {
    pub peer_id: PeerId,
    pub node_identity: NodeIdentityId,
    pub addresses: Vec<Multiaddr>,
}

#[derive(Clone, Debug)]
pub struct AddressPeer {
    pub addresses: Vec<Multiaddr>,
    pub sync: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicPeerSettings {
    pub peer_id: String,
    pub node_identity: String,
    pub addresses: Vec<String>,
}

/// Whoever answers at these addresses is bound to them until restart.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressPeerSettings {
    pub addresses: Vec<String>,
    #[serde(default)]
    pub sync: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicP2pSettings {
    pub listen_addrs: Vec<String>,
    #[serde(default)]
    pub bootstrap_peers: Vec<PublicPeerSettings>,
    #[serde(default)]
    pub address_peers: Vec<AddressPeerSettings>,
    /// An optional operator-selected, pinned sync and dial preference.
    #[serde(default)]
    pub sync_peer: Option<PublicPeerSettings>,
    #[serde(default)]
    pub relay_peers: Vec<PublicPeerSettings>,
    #[serde(default = "default_public_swarm_role")]
    pub role: String,
    #[serde(default)]
    pub enable_upnp: bool,
    #[serde(default = "default_relay_service")]
    pub relay_service: bool,
    #[serde(default)]
    pub allow_private_discovery: bool,
    #[serde(default)]
    pub quic_congestion_control: Option<String>,
    #[serde(default)]
    pub quic_receive_buffer_bytes: Option<usize>,
    #[serde(default)]
    pub max_inbound_connections: Option<u32>,
    #[serde(default)]
    pub max_outbound_connections: Option<u32>,
    #[serde(default)]
    pub connections_per_ip: Option<usize>,
    #[serde(default)]
    pub relay_fanout: Option<usize>,
    #[serde(default)]
    pub snapshot_package_dir: Option<PathBuf>,
    /// Writes and serves a snapshot package at each epoch end, by default in the data directory.
    pub snapshot_packages: bool,
}

fn default_public_swarm_role() -> String {
    "standard".into()
}

const fn default_relay_service() -> bool {
    true
}

pub const RELAY_FANOUT_ALL: usize = usize::MAX;

/// Host-local settings for the authenticated public P2P transport.
#[derive(Clone, Debug)]
pub struct PublicP2pConfig {
    pub listen_addrs: Vec<Multiaddr>,
    pub bootstrap_peers: Vec<SwarmPeer>,
    pub address_peers: Vec<AddressPeer>,
    /// An optional operator-selected peer that is dialed and considered for sync first.
    /// It remains subject to the same transport, ML-DSA, and chain validation as every peer.
    pub sync_peer: Option<SwarmPeer>,
    pub relay_peers: Vec<SwarmPeer>,
    pub enable_upnp: bool,
    /// Circuits for committee members, once other nodes reach this node.
    pub relay_service: bool,
    /// Allows private or DNS addresses learned from peers for an isolated test network.
    pub allow_private_discovery: bool,
    /// Also used by the validator overlay; bootstrap downloads keep CUBIC.
    pub quic_congestion_control: QuicCongestionControl,
    quic_receive_buffer_bytes: Option<usize>,
    /// Validators serve history to fewer peers at once so syncing nodes cannot slow consensus.
    pub validator: bool,
    /// No TCP: a validator's links run QUIC only, as TCP under packet loss cannot carry its load.
    pub quic_only: bool,
    snapshot_package_dir: Option<PathBuf>,
    snapshot_packages: bool,
    role: PublicSwarmRole,
    capacity: PublicSwarmCapacity,
    connections_per_ip: usize,
    relay_fanout: usize,
    #[cfg(test)]
    seed_directory_port_override: Option<u16>,
}

#[derive(Clone, Copy, Debug)]
struct PublicSwarmCapacity {
    max_pending_inbound: u32,
    max_pending_outbound: u32,
    max_established_inbound: u32,
    max_established_outbound: u32,
}

#[derive(Clone, Copy, Debug)]
enum PublicSwarmRole {
    Standard,
    Bootstrap,
}

impl PublicSwarmRole {
    fn parse(value: &str) -> io::Result<Self> {
        match value {
            "standard" => Ok(Self::Standard),
            "bootstrap" => Ok(Self::Bootstrap),
            _ => Err(invalid_input(
                "public swarm role must be `standard` or `bootstrap`",
            )),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Bootstrap => "bootstrap",
        }
    }

    fn capacity(self) -> PublicSwarmCapacity {
        match self {
            Self::Standard => PublicSwarmCapacity {
                max_pending_inbound: STANDARD_PUBLIC_PENDING_INBOUND_CONNECTIONS,
                max_pending_outbound: STANDARD_PUBLIC_PENDING_OUTBOUND_CONNECTIONS,
                max_established_inbound: STANDARD_PUBLIC_INBOUND_CONNECTIONS,
                max_established_outbound: STANDARD_PUBLIC_OUTBOUND_CONNECTIONS,
            },
            Self::Bootstrap => PublicSwarmCapacity {
                max_pending_inbound: BOOTSTRAP_PUBLIC_PENDING_INBOUND_CONNECTIONS,
                max_pending_outbound: BOOTSTRAP_PUBLIC_PENDING_OUTBOUND_CONNECTIONS,
                max_established_inbound: BOOTSTRAP_INBOUND_CONNECTIONS,
                max_established_outbound: BOOTSTRAP_OUTBOUND_CONNECTIONS,
            },
        }
    }
}

impl PublicP2pConfig {
    #[cfg(test)]
    pub(in crate::p2p) fn set_seed_directory_port_for_test(&mut self, port: u16) {
        self.seed_directory_port_override = Some(port);
    }

    /// Serves the snapshot packages in `dir`, as the setting does.
    #[cfg(test)]
    pub(crate) fn serve_snapshot_packages(&mut self, dir: PathBuf) {
        self.snapshot_package_dir = Some(dir);
    }

    pub fn from_settings(settings: PublicP2pSettings) -> io::Result<Self> {
        let snapshot_package_dir = settings.snapshot_package_dir;
        let snapshot_packages = settings.snapshot_packages;
        let sync_peer = settings
            .sync_peer
            .map(SwarmPeer::from_settings)
            .transpose()?;
        let listen_addrs = settings
            .listen_addrs
            .into_iter()
            .map(|address| parse_multiaddr(address, "public_p2p.listen_addrs"))
            .collect::<io::Result<Vec<_>>>()?;
        let bootstrap_peers = settings
            .bootstrap_peers
            .into_iter()
            .map(SwarmPeer::from_settings)
            .collect::<io::Result<Vec<_>>>()?;
        let relay_peers = settings
            .relay_peers
            .into_iter()
            .map(SwarmPeer::from_settings)
            .collect::<io::Result<Vec<_>>>()?;
        let address_peers = settings
            .address_peers
            .into_iter()
            .map(AddressPeer::from_settings)
            .collect::<io::Result<Vec<_>>>()?;
        let mut config = Self::new(listen_addrs, bootstrap_peers, relay_peers);
        config.address_peers = address_peers;
        config.sync_peer = sync_peer;
        config.enable_upnp = settings.enable_upnp;
        config.relay_service = settings.relay_service;
        config.allow_private_discovery = settings.allow_private_discovery;
        if let Some(name) = &settings.quic_congestion_control {
            config.quic_congestion_control = QuicCongestionControl::parse(name)?;
        }
        if let Some(bytes) = settings.quic_receive_buffer_bytes {
            if !(16 * 1024..=1024 * 1024).contains(&bytes) {
                return Err(invalid_input(
                    "quic_receive_buffer_bytes must be between 16384 and 1048576",
                ));
            }
            config.quic_receive_buffer_bytes = Some(bytes);
        }
        config.snapshot_package_dir = snapshot_package_dir;
        config.snapshot_packages = snapshot_packages;
        config.configure_capacity(
            &settings.role,
            settings.max_inbound_connections,
            settings.max_outbound_connections,
        )?;
        if let Some(limit) = settings.connections_per_ip {
            config.set_connections_per_ip(limit)?;
        }
        if let Some(fanout) = settings.relay_fanout {
            config.set_relay_fanout(fanout)?;
        }
        Ok(config)
    }

    pub fn new(
        listen_addrs: Vec<Multiaddr>,
        bootstrap_peers: Vec<SwarmPeer>,
        relay_peers: Vec<SwarmPeer>,
    ) -> Self {
        Self {
            listen_addrs,
            bootstrap_peers,
            address_peers: Vec::new(),
            sync_peer: None,
            relay_peers,
            enable_upnp: false,
            relay_service: true,
            allow_private_discovery: false,
            quic_congestion_control: QuicCongestionControl::default(),
            quic_receive_buffer_bytes: None,
            validator: false,
            quic_only: false,
            snapshot_package_dir: None,
            snapshot_packages: false,
            role: PublicSwarmRole::Standard,
            capacity: PublicSwarmRole::Standard.capacity(),
            connections_per_ip: PUBLIC_CONNECTIONS_PER_IP,
            relay_fanout: RELAY_FANOUT,
            #[cfg(test)]
            seed_directory_port_override: None,
        }
    }

    pub(super) const fn connections_per_ip(&self) -> usize {
        self.connections_per_ip
    }

    pub(super) const fn relay_fanout(&self) -> usize {
        self.relay_fanout
    }

    pub fn set_relay_fanout(&mut self, peers: usize) -> io::Result<()> {
        if peers == 0 {
            return Err(invalid_input("relay fanout must be at least one peer"));
        }
        self.relay_fanout = peers;
        Ok(())
    }

    /// Local abuse limit per IPv4 /24 and IPv6 /48 prefix.
    pub fn set_connections_per_ip(&mut self, limit: usize) -> io::Result<()> {
        if limit == 0 || limit > MAX_CONNECTIONS_PER_IP_LIMIT {
            return Err(invalid_input(
                "connections_per_ip must be between one and the supported maximum",
            ));
        }
        self.connections_per_ip = limit;
        Ok(())
    }

    /// Selects a bounded public swarm profile and optional lower connection caps.
    pub fn configure_capacity(
        &mut self,
        role: &str,
        max_inbound_connections: Option<u32>,
        max_outbound_connections: Option<u32>,
    ) -> io::Result<()> {
        let role = PublicSwarmRole::parse(role)?;
        let profile = role.capacity();
        self.role = role;
        self.capacity = PublicSwarmCapacity {
            max_pending_inbound: profile.max_pending_inbound,
            max_pending_outbound: profile.max_pending_outbound,
            max_established_inbound: bounded_connection_limit(
                max_inbound_connections,
                profile.max_established_inbound,
                "max_inbound_connections",
                role,
            )?,
            max_established_outbound: bounded_connection_limit(
                max_outbound_connections,
                profile.max_established_outbound,
                "max_outbound_connections",
                role,
            )?,
        };
        Ok(())
    }

    fn validate(
        &self,
        local_peer_id: PeerId,
        local_node_identity: NodeIdentityId,
    ) -> io::Result<()> {
        if self.listen_addrs.is_empty() {
            return Err(invalid_input(
                "public swarm requires at least one listen address",
            ));
        }
        if self.bootstrap_peers.len() > MAX_BOOTSTRAP_PEERS
            || self.relay_peers.len() > MAX_RELAY_PEERS
            || self.sync_peer.iter().count() + self.bootstrap_peers.len() + self.relay_peers.len()
                > MAX_BOOTSTRAP_PEERS + MAX_RELAY_PEERS
        {
            return Err(invalid_input(
                "public swarm peer configuration exceeds its limit",
            ));
        }
        for address in &self.listen_addrs {
            validate_listen_address(address)?;
        }
        if self.address_peers.len() > MAX_BOOTSTRAP_PEERS
            || self.address_peers.iter().filter(|peer| peer.sync).count()
                + self.sync_peer.iter().count()
                > 1
        {
            return Err(invalid_input(
                "public swarm peer configuration exceeds its limit",
            ));
        }
        for peer in &self.address_peers {
            if peer.addresses.is_empty() || peer.addresses.len() > MAX_ADDRESSES_PER_PEER {
                return Err(invalid_input("public peer must have a bounded address set"));
            }
            for address in &peer.addresses {
                validate_dial_address(address, None)?;
            }
        }
        if self.allow_private_discovery && !self.isolated_network() {
            return Err(invalid_input(
                "private discovery requires an explicitly isolated private-address network",
            ));
        }

        let mut peer_ids = HashSet::new();
        let mut node_identities = HashSet::new();
        if let Some(peer) = &self.sync_peer {
            if peer.peer_id == local_peer_id {
                return Err(invalid_input("local peer cannot be its own sync peer"));
            }
            if peer.node_identity == local_node_identity {
                return Err(invalid_input("local node identity cannot be a sync peer"));
            }
            validate_peer(peer)?;
            if !peer_ids.insert(peer.peer_id) {
                return Err(invalid_input("public swarm peer identities must be unique"));
            }
            if !node_identities.insert(peer.node_identity) {
                return Err(invalid_input("public swarm node identities must be unique"));
            }
        }
        for peer in &self.bootstrap_peers {
            if peer.peer_id == local_peer_id {
                return Err(invalid_input("local peer cannot be its own bootstrap peer"));
            }
            if peer.node_identity == local_node_identity {
                return Err(invalid_input(
                    "local node identity cannot be a bootstrap peer",
                ));
            }
            validate_peer(peer)?;
            if !peer_ids.insert(peer.peer_id) {
                return Err(invalid_input("public swarm peer identities must be unique"));
            }
            if !node_identities.insert(peer.node_identity) {
                return Err(invalid_input("public swarm node identities must be unique"));
            }
        }
        for peer in &self.relay_peers {
            if peer.peer_id == local_peer_id {
                return Err(invalid_input("local peer cannot be its own relay peer"));
            }
            if peer.node_identity == local_node_identity {
                return Err(invalid_input("local node identity cannot be a relay peer"));
            }
            if peer.addresses.len() != 1 {
                return Err(invalid_input(
                    "each relay peer requires one reservation route",
                ));
            }
            validate_peer(peer)?;
            if !peer_ids.insert(peer.peer_id) {
                return Err(invalid_input("public swarm peer identities must be unique"));
            }
            if !node_identities.insert(peer.node_identity) {
                return Err(invalid_input("public swarm node identities must be unique"));
            }
        }
        if peer_ids.len() > MAX_BOOTSTRAP_PEERS + MAX_RELAY_PEERS {
            return Err(invalid_input("public swarm peer identity limit exceeded"));
        }
        Ok(())
    }

    fn require_startup_source(&self, has_authenticated_persisted_peer: bool) -> io::Result<()> {
        if self.bootstrap_peers.is_empty()
            && self.address_peers.is_empty()
            && self.sync_peer.is_none()
            && !has_authenticated_persisted_peer
            && matches!(self.role, PublicSwarmRole::Standard)
        {
            return Err(invalid_input(
                "standard public swarm needs a peer to connect to, or an authenticated persisted peerbook entry",
            ));
        }
        Ok(())
    }

    fn isolated_network(&self) -> bool {
        self.listen_addrs
            .iter()
            .chain(
                self.sync_peer
                    .iter()
                    .chain(self.bootstrap_peers.iter())
                    .chain(self.relay_peers.iter())
                    .flat_map(|peer| &peer.addresses),
            )
            .chain(self.address_peers.iter().flat_map(|peer| &peer.addresses))
            .all(is_isolated_address)
    }
}

#[cfg(test)]
#[path = "tests/swarm.rs"]
mod tests;
