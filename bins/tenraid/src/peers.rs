use crate::cli::RunArgs;
use anyhow::{Context, Result, anyhow, bail};
use libp2p::{Multiaddr, multiaddr::Protocol};
use serde::Deserialize;
use std::{net::IpAddr, path::PathBuf};
use tenrai_node::{AddressPeerSettings, PublicP2pSettings, PublicPeerSettings, TraiDagNetwork};
use tenrai_primitives::{
    net::{Host, bind_address, host_port},
    params::network::MAINNET_SEED_PEERS,
};

/// `public_p2p` in node.json, addresses written as on the command line.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct P2pSettings {
    #[serde(default)]
    pub(crate) listen_addrs: Vec<String>,
    #[serde(default)]
    pub(crate) bootstrap_peers: Vec<String>,
    #[serde(default)]
    pub(crate) sync_peer: Option<String>,
    #[serde(default)]
    pub(crate) relay_peers: Vec<String>,
    #[serde(default)]
    pub(crate) role: Option<String>,
    #[serde(default)]
    pub(crate) enable_upnp: bool,
    #[serde(default)]
    pub(crate) relay_service: Option<bool>,
    #[serde(default)]
    pub(crate) allow_private_discovery: bool,
    #[serde(default)]
    pub(crate) quic_congestion_control: Option<String>,
    #[serde(default)]
    pub(crate) quic_receive_buffer_bytes: Option<usize>,
    #[serde(default)]
    pub(crate) max_inbound_connections: Option<u32>,
    #[serde(default)]
    pub(crate) max_outbound_connections: Option<u32>,
    #[serde(default)]
    pub(crate) connections_per_ip: Option<usize>,
    #[serde(default)]
    pub(crate) relay_fanout: Option<usize>,
    #[serde(default)]
    pub(crate) snapshot_package_dir: Option<PathBuf>,
    /// Off, this node writes and serves no snapshot packages. New nodes need them to join a
    /// network that keeps no history from genesis.
    #[serde(default)]
    pub(crate) snapshot_packages: Option<bool>,
}

#[derive(Debug)]
pub(crate) enum Peer {
    Pinned(PublicPeerSettings),
    Address(Vec<String>),
}

/// Public networks always run the swarm; development only when asked. A validator's links run
/// QUIC only (`quic_only`): TCP under packet loss cannot carry its load.
pub(crate) fn public_p2p_settings(
    configured: Option<P2pSettings>,
    args: &RunArgs,
    network: TraiDagNetwork,
    quic_only: bool,
) -> Result<Option<PublicP2pSettings>> {
    let enables_swarm =
        !args.listen.is_empty() || !args.peer.is_empty() || args.sync_peer.is_some();
    let tunes_swarm = !args.relay_peer.is_empty()
        || args.max_inbound.is_some()
        || args.max_outbound.is_some()
        || args.connections_per_ip.is_some()
        || args.relay_fanout.is_some()
        || args.p2p_role.is_some()
        || args.quic_congestion_control.is_some()
        || args.upnp
        || args.no_relay_service;
    let file = match configured {
        Some(settings) => settings,
        None if enables_swarm || network != TraiDagNetwork::Development => P2pSettings::default(),
        None if tunes_swarm => bail!(
            "P2P options need a swarm: pass --listen, --peer or --sync-peer, or set public_p2p in the config"
        ),
        None => return Ok(None),
    };
    if quic_only {
        let listen = if args.listen.is_empty() {
            &file.listen_addrs
        } else {
            &args.listen
        };
        let written = listen
            .iter()
            .map(|value| (value.as_str(), "listen address"))
            .chain(
                file.bootstrap_peers
                    .iter()
                    .map(|value| (value.as_str(), "bootstrap peer")),
            )
            .chain(args.peer.iter().map(|value| (value.as_str(), "--peer")))
            .chain(
                args.sync_peer
                    .iter()
                    .chain(&file.sync_peer)
                    .map(|value| (value.as_str(), "sync peer")),
            )
            .chain(
                file.relay_peers
                    .iter()
                    .chain(&args.relay_peer)
                    .map(|value| (value.as_str(), "relay peer")),
            );
        require_quic(written)?;
    }

    let port = network.address_network().ports().p2p;
    let listen = if args.listen.is_empty() {
        &file.listen_addrs
    } else {
        &args.listen
    };
    let listen_addrs = if listen.is_empty() {
        listen_addresses("0.0.0.0", port)?
    } else {
        listen
            .iter()
            .map(|value| listen_addresses(value, port))
            .collect::<Result<Vec<_>>>()?
            .concat()
    };

    let mut bootstrap_peers = Vec::new();
    let mut address_peers = Vec::new();
    let seeds = match network {
        TraiDagNetwork::Mainnet => MAINNET_SEED_PEERS,
        _ => &[],
    };
    let named = file
        .bootstrap_peers
        .iter()
        .map(|value| (value.as_str(), "public_p2p.bootstrap_peers"))
        .chain(args.peer.iter().map(|value| (value.as_str(), "--peer")))
        .chain(seeds.iter().map(|value| (*value, "built-in peer")));
    for (value, source) in named {
        match peer(value, port).with_context(|| format!("{source} {value}"))? {
            Peer::Pinned(pinned) => add_pinned(&mut bootstrap_peers, pinned),
            Peer::Address(addresses) => add_address(&mut address_peers, addresses, false),
        }
    }

    let mut sync_peer = None;
    if let Some(value) = args.sync_peer.as_ref().or(file.sync_peer.as_ref()) {
        match peer(value, port).with_context(|| format!("sync peer {value}"))? {
            Peer::Pinned(pinned) => sync_peer = Some(pinned),
            Peer::Address(addresses) => add_address(&mut address_peers, addresses, true),
        }
    }

    let mut relay_peers = Vec::new();
    for value in file.relay_peers.iter().chain(&args.relay_peer) {
        match peer(value, port).with_context(|| format!("relay peer {value}"))? {
            Peer::Pinned(pinned) => add_pinned(&mut relay_peers, pinned),
            Peer::Address(_) => {
                bail!("relay peer {value} needs its identity: NODE_IDENTITY@MULTIADDR")
            }
        }
    }

    let mut settings = PublicP2pSettings {
        listen_addrs,
        bootstrap_peers,
        address_peers,
        sync_peer,
        relay_peers,
        role: args
            .p2p_role
            .clone()
            .or(file.role)
            .unwrap_or_else(|| "standard".into()),
        enable_upnp: file.enable_upnp || args.upnp,
        relay_service: !args.no_relay_service && file.relay_service.unwrap_or(true),
        allow_private_discovery: file.allow_private_discovery,
        quic_congestion_control: args
            .quic_congestion_control
            .clone()
            .or(file.quic_congestion_control),
        quic_receive_buffer_bytes: file.quic_receive_buffer_bytes,
        max_inbound_connections: args.max_inbound.or(file.max_inbound_connections),
        max_outbound_connections: args.max_outbound.or(file.max_outbound_connections),
        connections_per_ip: args.connections_per_ip.or(file.connections_per_ip),
        relay_fanout: args.relay_fanout.or(file.relay_fanout),
        snapshot_package_dir: file.snapshot_package_dir,
        snapshot_packages: !args.no_snapshot_packages && file.snapshot_packages.unwrap_or(true),
    };
    if quic_only {
        settings.listen_addrs.retain(|address| !is_tcp(address));
        for peer in &mut settings.address_peers {
            peer.addresses.retain(|address| !is_tcp(address));
        }
    }
    Ok(Some(settings))
}

/// Refuses a TCP address written out for a validator, whose links run QUIC only; what HOST:PORT
/// stands for keeps its QUIC route alone.
pub(crate) fn require_quic<'a>(values: impl Iterator<Item = (&'a str, &'a str)>) -> Result<()> {
    for (value, source) in values {
        let address = value.split_once('@').map_or(value, |(_, address)| address);
        if address.starts_with('/') && is_tcp(address) {
            bail!(
                "{source} {value}: a validator connects over QUIC only, as TCP under packet loss cannot carry its load; write /udp/PORT/quic-v1 or HOST:PORT"
            );
        }
    }
    Ok(())
}

pub(crate) fn is_tcp(address: &str) -> bool {
    address.parse::<Multiaddr>().is_ok_and(|address| {
        address
            .iter()
            .any(|protocol| matches!(protocol, Protocol::Tcp(_)))
    })
}

/// One peer named twice keeps every address.
fn add_pinned(peers: &mut Vec<PublicPeerSettings>, peer: PublicPeerSettings) {
    match peers
        .iter_mut()
        .find(|known| known.peer_id == peer.peer_id && known.node_identity == peer.node_identity)
    {
        Some(known) => known.addresses.extend(peer.addresses),
        None => peers.push(peer),
    }
}

fn add_address(peers: &mut Vec<AddressPeerSettings>, addresses: Vec<String>, sync: bool) {
    match peers.iter_mut().find(|known| {
        known
            .addresses
            .iter()
            .any(|known| addresses.contains(known))
    }) {
        Some(known) => known.sync |= sync,
        None => peers.push(AddressPeerSettings { addresses, sync }),
    }
}

/// An IP stands for QUIC and TCP on that port.
pub(crate) fn listen_addresses(value: &str, default_port: u16) -> Result<Vec<String>> {
    if value.starts_with('/') {
        value
            .parse::<Multiaddr>()
            .with_context(|| format!("{value} is not a valid multiaddr"))?;
        return Ok(vec![value.to_owned()]);
    }
    let address = bind_address(value, default_port)
        .ok_or_else(|| anyhow!("{value} is neither an IP, IP:PORT nor a multiaddr"))?;
    Ok(transports(&ip_host(address.ip()), address.port()))
}

/// Only `IDENTITY@MULTIADDR` pins a peer; any other form trusts whoever answers.
pub(crate) fn peer(value: &str, default_port: u16) -> Result<Peer> {
    if let Some((identity, address)) = value.split_once('@') {
        let multiaddr: Multiaddr = address.parse().context("the address is not a multiaddr")?;
        let peer_id =
            peer_id(&multiaddr).ok_or_else(|| anyhow!("the address must end in /p2p/<peer id>"))?;
        return Ok(Peer::Pinned(PublicPeerSettings {
            peer_id,
            node_identity: identity.to_owned(),
            addresses: vec![address.to_owned()],
        }));
    }
    if value.starts_with('/') {
        let multiaddr: Multiaddr = value.parse().context("the address is not a multiaddr")?;
        if peer_id(&multiaddr).is_some() {
            bail!(
                "an address with a peer ID needs the node identity in front: NODE_IDENTITY@MULTIADDR"
            );
        }
        return Ok(Peer::Address(vec![value.to_owned()]));
    }
    let (host, port) = host_port(value, default_port)
        .ok_or_else(|| anyhow!("expected HOST, HOST:PORT or NODE_IDENTITY@MULTIADDR"))?;
    Ok(Peer::Address(transports(&host_route(host), port)))
}

pub(crate) fn direct_routes(value: &str, default_port: u16) -> Result<Vec<String>> {
    if value.starts_with('/') {
        return Ok(vec![value.to_owned()]);
    }
    let (host, port) = host_port(value, default_port)
        .ok_or_else(|| anyhow!("{value} is neither HOST, HOST:PORT nor a multiaddr"))?;
    let host = host_route(host);
    Ok(vec![
        format!("{host}/tcp/{port}"),
        format!("{host}/udp/{port}/quic-v1"),
    ])
}

fn transports(host: &str, port: u16) -> Vec<String> {
    vec![
        format!("{host}/udp/{port}/quic-v1"),
        format!("{host}/tcp/{port}"),
    ]
}

fn host_route(host: Host<'_>) -> String {
    match host {
        Host::Ip(ip) => ip_host(ip),
        Host::Name(name) => format!("/dns/{name}"),
    }
}

fn ip_host(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => format!("/ip4/{ip}"),
        IpAddr::V6(ip) => format!("/ip6/{ip}"),
    }
}

fn peer_id(address: &Multiaddr) -> Option<String> {
    address
        .iter()
        .filter_map(|protocol| match protocol {
            Protocol::P2p(peer_id) => Some(peer_id.to_string()),
            _ => None,
        })
        .last()
}

#[cfg(test)]
#[path = "tests/peers.rs"]
mod tests;
