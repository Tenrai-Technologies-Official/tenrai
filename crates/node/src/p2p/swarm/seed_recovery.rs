use super::{
    MAX_ADDRESSES_PER_PEER, MAX_BOOTSTRAP_PEERS, NodeHandshake, PublicGate, PublicP2pConfig,
    SwarmPeer,
};
use crate::p2p::{identity, transport};
use futures_util::StreamExt;
use libp2p::{
    SwarmBuilder,
    multiaddr::Protocol,
    swarm::{SwarmEvent, dial_opts::DialOpts, dummy},
};
use std::{
    collections::{HashMap, HashSet},
    io,
    path::Path,
    sync::Arc,
};
use tenrai_primitives::Hash384;
use tokio::time::{Instant, timeout_at};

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
