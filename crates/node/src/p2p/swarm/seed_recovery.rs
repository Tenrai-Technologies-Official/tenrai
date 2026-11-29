use super::{
    MAX_ADDRESSES_PER_PEER, MAX_BOOTSTRAP_PEERS, NodeHandshake, PublicGate, PublicP2pConfig,
    PublicSwarmRole, SwarmPeer,
    peer_directory::{DirectoryServer, directory_address, query},
    peerbook::is_public_discovery_address,
};
use crate::p2p::{identity, transport, wire::WireLimits};
use futures_util::StreamExt;
use libp2p::{
    Multiaddr, PeerId, SwarmBuilder,
    identity::Keypair,
    multiaddr::Protocol,
    swarm::{SwarmEvent, dial_opts::DialOpts, dummy},
};
use std::{
    collections::{HashMap, HashSet},
    io,
    path::Path,
    sync::Arc,
};
use tenrai_primitives::{
    Hash384,
    params::network::{MAINNET_CHAIN_ID, MAINNET_SEED_PEERS},
};
use tokio::time::{Instant, timeout_at};

const MAINNET_SEED_DIRECTORY_PORT: u16 = 28_760;

pub(super) type DirectoryPeers = Vec<(PeerId, SwarmPeer)>;

pub(super) struct DirectoryLookup {
    host_key: Keypair,
    handshake: NodeHandshake,
    gate: Arc<PublicGate>,
    chain_id: Hash384,
    wire: WireLimits,
    addresses: Vec<Multiaddr>,
    allow_private: bool,
    quic_only: bool,
}

impl DirectoryLookup {
    pub(super) fn configured(
        config: &PublicP2pConfig,
        host_key: &Keypair,
        handshake: &NodeHandshake,
        chain_id: Hash384,
        wire: WireLimits,
    ) -> Option<Self> {
        let port = config.directory_port(chain_id)?;
        let mut addresses = Vec::new();
        let mut pins = HashMap::new();
        for peer in config.sync_peer.iter().chain(&config.bootstrap_peers) {
            for address in &peer.addresses {
                if config.directory_target(address)
                    && let Some(route) = directory_address(address, port)
                {
                    let route = route
                        .with_p2p(peer.peer_id)
                        .expect("the configured address matches its peer ID");
                    if !addresses.contains(&route) {
                        addresses.push(route);
                    }
                    pins.insert(peer.peer_id, peer.node_identity);
                }
            }
        }
        for address in config.address_peers.iter().flat_map(|peer| &peer.addresses) {
            if config.directory_target(address)
                && let Some(route) = directory_address(address, port)
                && !addresses
                    .iter()
                    .any(|known| known == &route || known.iter().take(3).eq(route.iter()))
            {
                addresses.push(route);
            }
        }
        addresses.truncate(MAX_BOOTSTRAP_PEERS);
        if addresses.is_empty() {
            return None;
        }
        let gate = Arc::new(PublicGate::new(pins));
        Some(Self {
            host_key: host_key.clone(),
            handshake: handshake.with_gate(gate.clone()),
            gate,
            chain_id,
            wire,
            addresses,
            allow_private: config.allow_private_discovery,
            quic_only: config.quic_only,
        })
    }

    pub(super) async fn lookup(&self) -> DirectoryPeers {
        let local_peer = identity::peer_id(&self.host_key);
        let local_identity = self.handshake.local_identity();
        let mut seen_peers = HashSet::from([local_peer]);
        let mut seen_identities = HashSet::from([local_identity]);
        let mut peers = Vec::new();
        for (source, _, advertisements) in query(
            self.host_key.clone(),
            self.handshake.clone(),
            self.gate.clone(),
            self.chain_id,
            self.wire,
            &self.addresses,
        )
        .await
        {
            for advertised in advertisements {
                if advertised.peer_id == source
                    || seen_peers.contains(&advertised.peer_id)
                    || seen_identities.contains(&advertised.node_identity)
                {
                    continue;
                }
                let addresses = advertised
                    .addresses
                    .into_iter()
                    .filter(|address| {
                        valid_directory_route(
                            address,
                            advertised.peer_id,
                            self.allow_private,
                            self.quic_only,
                        )
                    })
                    .collect::<Vec<_>>();
                if addresses.is_empty() {
                    continue;
                }
                seen_peers.insert(advertised.peer_id);
                seen_identities.insert(advertised.node_identity);
                peers.push((
                    source,
                    SwarmPeer {
                        peer_id: advertised.peer_id,
                        node_identity: advertised.node_identity,
                        addresses,
                    },
                ));
                if peers.len() == MAX_BOOTSTRAP_PEERS {
                    return peers;
                }
            }
        }
        peers
    }
}

pub(crate) async fn discover_directory_peers(
    config: &PublicP2pConfig,
    data_dir: &Path,
    chain_id: Hash384,
    wire: WireLimits,
) -> io::Result<Vec<SwarmPeer>> {
    if config.directory_port(chain_id).is_none() {
        return Ok(Vec::new());
    }
    let host_key = identity::load_or_create_host_key(data_dir)?;
    let node_identity = crate::load_or_create_mldsa_identity(data_dir)?;
    let handshake = NodeHandshake::new(
        chain_id,
        node_identity,
        Arc::new(PublicGate::new(HashMap::new())),
    );
    config.validate(identity::peer_id(&host_key), handshake.local_identity())?;
    let Some(lookup) = DirectoryLookup::configured(config, &host_key, &handshake, chain_id, wire)
    else {
        return Ok(Vec::new());
    };
    Ok(lookup
        .lookup()
        .await
        .into_iter()
        .map(|(_, peer)| peer)
        .collect())
}

pub(super) fn directory_server(
    config: &PublicP2pConfig,
    host_key: &Keypair,
    handshake: &NodeHandshake,
    chain_id: Hash384,
    wire: WireLimits,
) -> io::Result<Option<DirectoryServer>> {
    if !matches!(config.role, PublicSwarmRole::Bootstrap) {
        return Ok(None);
    }
    let Some(port) = config.directory_port(chain_id) else {
        return Ok(None);
    };
    let mut addresses = Vec::new();
    for address in &config.listen_addrs {
        if let Some(route) = directory_address(address, port)
            && !addresses.contains(&route)
        {
            addresses.push(route);
        }
    }
    if addresses.is_empty() {
        return Ok(None);
    }
    let gate = Arc::new(PublicGate::new(HashMap::new()));
    DirectoryServer::new(
        host_key.clone(),
        handshake.with_gate(gate.clone()),
        gate,
        chain_id,
        wire,
        &addresses,
    )
    .map(Some)
}

impl PublicP2pConfig {
    fn directory_port(&self, chain_id: Hash384) -> Option<u16> {
        #[cfg(test)]
        if let Some(port) = self.seed_directory_port_override {
            return Some(port);
        }
        (chain_id.to_hex() == MAINNET_CHAIN_ID).then_some(MAINNET_SEED_DIRECTORY_PORT)
    }

    fn directory_target(&self, address: &Multiaddr) -> bool {
        #[cfg(test)]
        if self.seed_directory_port_override.is_some() {
            return true;
        }
        matches!(
            address.iter().next(),
            Some(Protocol::Dns(host) | Protocol::Dns4(host) | Protocol::Dns6(host))
                if MAINNET_SEED_PEERS.contains(&host.as_ref())
        )
    }
}

fn valid_directory_route(
    address: &Multiaddr,
    peer: PeerId,
    allow_private: bool,
    quic_only: bool,
) -> bool {
    if !allow_private && !is_public_discovery_address(address) {
        return false;
    }
    let mut protocols = address.iter();
    match protocols.next() {
        Some(Protocol::Ip4(ip)) if !ip.is_unspecified() => {}
        Some(Protocol::Ip6(ip)) if !ip.is_unspecified() => {}
        _ => return false,
    }
    match protocols.next() {
        Some(Protocol::Tcp(port)) if port != 0 && !quic_only => {}
        Some(Protocol::Udp(port)) if port != 0 && protocols.next() == Some(Protocol::QuicV1) => {}
        _ => return false,
    }
    match protocols.next() {
        None => true,
        Some(Protocol::P2p(target)) if target == peer => protocols.next().is_none(),
        _ => false,
    }
}

pub(crate) async fn discover_snapshot_peers(
    config: &PublicP2pConfig,
    data_dir: &Path,
    chain_id: Hash384,
) -> io::Result<Vec<SwarmPeer>> {
    if config.address_peers.is_empty() {
        return Ok(Vec::new());
    }
    let host_key = identity::load_or_create_host_key(data_dir)?;
    let local_peer = identity::peer_id(&host_key);
    let node_identity = crate::load_or_create_mldsa_identity(data_dir)?;
    let gate = Arc::new(PublicGate::new(HashMap::new()));
    let handshake = NodeHandshake::new(chain_id, node_identity, gate.clone());
    let local_identity = handshake.local_identity();
    config.validate(local_peer, local_identity)?;
    let quic = transport::bounded_quic_config(
        transport::quic_config(&host_key).map_err(io::Error::other)?,
    );
    let tcp_handshake = handshake.clone();
    let quic_only = config.quic_only;
    let mut swarm = SwarmBuilder::with_existing_identity(host_key)
        .with_tokio()
        .with_other_transport(move |keypair| {
            transport::tcp_transport_unless(
                quic_only,
                keypair,
                tcp_handshake,
                transport::bounded_yamux_config(),
            )
        })
        .map_err(io::Error::other)?
        .with_other_transport(move |_| transport::quic_transport(quic, handshake, local_peer))
        .map_err(io::Error::other)?
        .with_dns()
        .map_err(io::Error::other)?
        .with_behaviour(|_| dummy::Behaviour)
        .map_err(io::Error::other)?
        .with_swarm_config(|config| {
            config.with_idle_connection_timeout(transport::DIRECT_IDLE_CONNECTION_TIMEOUT)
        })
        .with_connection_timeout(transport::DIRECT_CONNECTION_TIMEOUT)
        .build();

    let mut seen = HashSet::new();
    let mut pending = HashMap::new();
    for address in config
        .address_peers
        .iter()
        .flat_map(|peer| &peer.addresses)
        .filter(|address| seen.insert(*address))
        .take(MAX_BOOTSTRAP_PEERS)
    {
        let dial = DialOpts::unknown_peer_id().address(address.clone()).build();
        let connection = dial.connection_id();
        if swarm.dial(dial).is_ok() {
            pending.insert(connection, address.clone());
        }
    }

    let deadline = Instant::now() + transport::DIRECT_CONNECTION_TIMEOUT;
    let mut peers: Vec<SwarmPeer> = Vec::new();
    while !pending.is_empty() {
        match timeout_at(deadline, swarm.select_next_some()).await {
            Ok(SwarmEvent::ConnectionEstablished {
                peer_id,
                connection_id,
                endpoint,
                ..
            }) => {
                if let Some(address) = pending.remove(&connection_id)
                    && endpoint.is_dialer()
                    && let Some(node_identity) = gate.identity(&peer_id)
                    && peer_id != local_peer
                    && node_identity != local_identity
                {
                    if let Some(peer) = peers.iter_mut().find(|peer| peer.peer_id == peer_id) {
                        if peer.node_identity == node_identity
                            && peer.addresses.len() < MAX_ADDRESSES_PER_PEER
                        {
                            peer.addresses.push(address.with(Protocol::P2p(peer_id)));
                        }
                    } else if !peers.iter().any(|peer| peer.node_identity == node_identity) {
                        peers.push(SwarmPeer {
                            peer_id,
                            node_identity,
                            addresses: vec![address.with(Protocol::P2p(peer_id))],
                        });
                    }
                }
                swarm.close_connection(connection_id);
            }
            Ok(SwarmEvent::OutgoingConnectionError { connection_id, .. }) => {
                pending.remove(&connection_id);
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    Ok(peers)
}
