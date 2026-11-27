use super::*;
use crate::{
    cli::LogArgs,
    config::{ConfigFile, resolve},
};
use tenrai_node::{PublicP2pConfig, QuicCongestionControl};
use tenrai_primitives::params::network::Ports;

const IDENTITY: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const PORT: u16 = 28_700;

fn pinned_address() -> String {
    let peer_id = libp2p::identity::Keypair::generate_ed25519()
        .public()
        .to_peer_id();
    format!("{IDENTITY}@/ip4/192.0.2.1/tcp/28700/p2p/{peer_id}")
}

fn settings(configured: Option<P2pSettings>, args: RunArgs) -> PublicP2pSettings {
    public_p2p_settings(configured, &args, TraiDagNetwork::Development, false)
        .unwrap()
        .unwrap()
}

fn pinned(value: &str) -> PublicPeerSettings {
    match peer(value, PORT).unwrap() {
        Peer::Pinned(peer) => peer,
        Peer::Address(_) => panic!("{value} names an identity"),
    }
}

fn addressed(value: &str) -> Vec<String> {
    match peer(value, PORT).unwrap() {
        Peer::Address(addresses) => addresses,
        Peer::Pinned(_) => panic!("{value} names no identity"),
    }
}

#[test]
fn an_ip_listens_on_quic_and_tcp() {
    assert_eq!(
        listen_addresses("0.0.0.0", PORT).unwrap(),
        ["/ip4/0.0.0.0/udp/28700/quic-v1", "/ip4/0.0.0.0/tcp/28700"]
    );
    assert_eq!(
        listen_addresses("0.0.0.0:9", PORT).unwrap(),
        ["/ip4/0.0.0.0/udp/9/quic-v1", "/ip4/0.0.0.0/tcp/9"]
    );
    assert_eq!(
        listen_addresses("[::]:9", PORT).unwrap(),
        ["/ip6/::/udp/9/quic-v1", "/ip6/::/tcp/9"]
    );
    assert_eq!(
        listen_addresses("/ip4/0.0.0.0/tcp/1", PORT).unwrap(),
        ["/ip4/0.0.0.0/tcp/1"]
    );
    assert!(listen_addresses("localhost", PORT).is_err());
}

#[test]
fn a_host_alone_is_a_peer_on_the_default_port() {
    assert_eq!(
        addressed("198.51.100.7"),
        [
            "/ip4/198.51.100.7/udp/28700/quic-v1",
            "/ip4/198.51.100.7/tcp/28700"
        ]
    );
    assert_eq!(
        addressed("node.example:9"),
        ["/dns/node.example/udp/9/quic-v1", "/dns/node.example/tcp/9"]
    );
    assert_eq!(
        addressed("/ip4/198.51.100.7/tcp/9"),
        ["/ip4/198.51.100.7/tcp/9"]
    );
    for address in addressed("[2001:db8::7]:9") {
        address.parse::<Multiaddr>().unwrap();
    }
    assert!(peer("node example", PORT).is_err());
    assert!(peer("198.51.100.7:0", PORT).is_err());
}

#[test]
fn an_identity_pins_the_peer_at_a_multiaddr_with_its_peer_id() {
    let address = pinned_address();
    let peer = pinned(&address);
    assert_eq!(peer.node_identity, IDENTITY);
    assert!(address.ends_with(&peer.peer_id));
    assert_eq!(peer.addresses, [address.split_once('@').unwrap().1]);

    let bare = address.split_once('@').unwrap().1;
    assert!(super::peer(bare, PORT).is_err());
    assert!(super::peer(&format!("{IDENTITY}@/ip4/192.0.2.1/tcp/28700"), PORT).is_err());
}

#[test]
fn a_peer_on_the_command_line_starts_a_swarm_on_the_default_port() {
    let swarm = settings(
        None,
        RunArgs {
            peer: vec![pinned_address(), "198.51.100.7".into()],
            max_outbound: Some(4),
            ..RunArgs::default()
        },
    );
    assert_eq!(swarm.bootstrap_peers.len(), 1);
    assert_eq!(swarm.address_peers.len(), 1);
    assert!(!swarm.address_peers[0].sync);
    assert_eq!(
        swarm.address_peers[0].addresses[1],
        "/ip4/198.51.100.7/tcp/28710"
    );
    assert_eq!(
        swarm.listen_addrs,
        listen_addresses("0.0.0.0", Ports::DEVELOPMENT.p2p).unwrap()
    );
    assert_eq!(swarm.max_outbound_connections, Some(4));
}

#[test]
fn an_identity_pinned_sync_peer_keeps_the_recovery_pin_while_a_bare_address_is_tail_only() {
    let address = pinned_address();
    let swarm = settings(
        None,
        RunArgs {
            sync_peer: Some(address.clone()),
            ..RunArgs::default()
        },
    );
    assert!(swarm.bootstrap_peers.is_empty());
    assert_eq!(
        swarm.sync_peer.as_ref().unwrap().addresses,
        [address.split_once('@').unwrap().1]
    );
    let config = PublicP2pConfig::from_settings(swarm).unwrap();
    assert!(config.sync_peer.is_some());
    assert!(config.address_peers.is_empty());

    let swarm = settings(
        None,
        RunArgs {
            peer: vec!["198.51.100.7".into()],
            sync_peer: Some("198.51.100.7".into()),
            ..RunArgs::default()
        },
    );
    assert!(swarm.sync_peer.is_none());
    assert_eq!(swarm.address_peers.len(), 1);
    assert!(swarm.address_peers[0].sync);
    let config = PublicP2pConfig::from_settings(swarm).unwrap();
    assert!(config.sync_peer.is_none());
    assert_eq!(config.address_peers.len(), 1);
    assert!(config.address_peers[0].sync);
}

#[test]
fn the_command_line_extends_the_file() {
    let configured: P2pSettings = serde_json::from_value(serde_json::json!({
        "listen_addrs": ["0.0.0.0:1"],
        "bootstrap_peers": [pinned_address(), "node.example"],
        "sync_peer": pinned_address(),
    }))
    .unwrap();
    let line_sync = pinned_address();
    let swarm = settings(
        Some(configured),
        RunArgs {
            listen: vec!["127.0.0.1:2".into()],
            peer: vec![pinned_address(), "node.example".into()],
            sync_peer: Some(line_sync.clone()),
            max_inbound: Some(10),
            ..RunArgs::default()
        },
    );
    assert_eq!(
        swarm.listen_addrs,
        listen_addresses("127.0.0.1:2", PORT).unwrap()
    );
    assert_eq!(swarm.bootstrap_peers.len(), 2);
    assert_eq!(swarm.address_peers.len(), 1);
    assert_eq!(
        swarm.sync_peer.unwrap().addresses,
        [line_sync.split_once('@').unwrap().1]
    );
    assert_eq!(swarm.max_inbound_connections, Some(10));
}

#[test]
fn quic_congestion_control_comes_from_the_file_or_the_command_line() {
    let configured = || -> P2pSettings {
        serde_json::from_value(serde_json::json!({
            "listen_addrs": ["0.0.0.0:1"],
            "quic_congestion_control": "cubic",
        }))
        .unwrap()
    };
    let from_file = settings(Some(configured()), RunArgs::default());
    assert_eq!(from_file.quic_congestion_control.as_deref(), Some("cubic"));
    let from_line = settings(
        Some(configured()),
        RunArgs {
            quic_congestion_control: Some("bbr".into()),
            ..RunArgs::default()
        },
    );
    assert_eq!(from_line.quic_congestion_control.as_deref(), Some("bbr"));
    let unset = settings(
        None,
        RunArgs {
            peer: vec![pinned_address()],
            ..RunArgs::default()
        },
    );
    assert_eq!(unset.quic_congestion_control, None);
    assert_eq!(
        PublicP2pConfig::from_settings(unset)
            .unwrap()
            .quic_congestion_control,
        QuicCongestionControl::Bbr
    );
    assert_eq!(
        PublicP2pConfig::from_settings(from_file)
            .unwrap()
            .quic_congestion_control,
        QuicCongestionControl::Cubic
    );
    assert_eq!(
        PublicP2pConfig::from_settings(from_line)
            .unwrap()
            .quic_congestion_control,
        QuicCongestionControl::Bbr
    );
}

#[test]
fn one_pinned_peer_named_twice_keeps_both_addresses() {
    let address = pinned_address();
    let other = address.replace("192.0.2.1", "192.0.2.9");
    let swarm = settings(
        None,
        RunArgs {
            peer: vec![address, other],
            ..RunArgs::default()
        },
    );
    assert_eq!(swarm.bootstrap_peers.len(), 1);
    assert_eq!(swarm.bootstrap_peers[0].addresses.len(), 2);
}

#[test]
fn a_relay_peer_needs_its_identity() {
    let error = public_p2p_settings(
        None,
        &RunArgs {
            peer: vec!["198.51.100.7".into()],
            relay_peer: vec!["198.51.100.8".into()],
            ..RunArgs::default()
        },
        TraiDagNetwork::Development,
        false,
    )
    .unwrap_err();
    assert!(error.to_string().contains("needs its identity"), "{error}");
}

#[test]
fn a_public_network_runs_its_swarm_without_arguments() {
    let development = public_p2p_settings(
        None,
        &RunArgs::default(),
        TraiDagNetwork::Development,
        false,
    )
    .unwrap();
    assert!(development.is_none());

    let testnet = public_p2p_settings(None, &RunArgs::default(), TraiDagNetwork::Testnet, false)
        .unwrap()
        .unwrap();
    assert_eq!(
        testnet.listen_addrs,
        ["/ip4/0.0.0.0/udp/28705/quic-v1", "/ip4/0.0.0.0/tcp/28705"]
    );
    assert!(testnet.address_peers.is_empty() && testnet.bootstrap_peers.is_empty());

    let mainnet = resolve(
        ConfigFile::default(),
        &RunArgs::default(),
        &LogArgs::default(),
        TraiDagNetwork::Mainnet,
    )
    .unwrap()
    .public_p2p
    .unwrap();
    assert_eq!(mainnet.address_peers.len(), MAINNET_SEED_PEERS.len());
}

#[test]
fn a_validator_route_is_a_host_on_tcp_and_quic() {
    assert_eq!(
        direct_routes("validator.example", 28_704).unwrap(),
        [
            "/dns/validator.example/tcp/28704",
            "/dns/validator.example/udp/28704/quic-v1"
        ]
    );
    assert_eq!(
        direct_routes("/ip4/198.51.100.7/tcp/9", 28_704).unwrap(),
        ["/ip4/198.51.100.7/tcp/9"]
    );
}
