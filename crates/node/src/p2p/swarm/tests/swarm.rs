use super::super::wire::MAX_FRAME_BYTES;
use super::*;
use crate::{
    StorageCapability, StorageMode,
    chain::{
        bootstrap::ChainStore,
        engine::tests::{directory, engine as test_engine, manifest},
    },
};
use libp2p::identity::Keypair;
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

static SNAPSHOT_SOURCE_DIRECTORY_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn peer() -> SwarmPeer {
    peer_with_identity(9, 28700)
}

fn peer_with_identity(identity: u8, port: u16) -> SwarmPeer {
    let key = Keypair::generate_ed25519();
    let peer_id = PeerId::from(key.public());
    SwarmPeer {
        peer_id,
        node_identity: NodeIdentityId::from_bytes([identity; 32]),
        addresses: vec![
            format!("/ip4/192.0.2.10/udp/{port}/quic-v1/p2p/{peer_id}")
                .parse()
                .unwrap(),
        ],
    }
}

fn persisted_peer_with_identity(identity: u8, port: u16) -> SwarmPeer {
    let key = Keypair::generate_ed25519();
    let peer_id = PeerId::from(key.public());
    SwarmPeer {
        peer_id,
        node_identity: NodeIdentityId::from_bytes([identity; 32]),
        addresses: vec![
            format!("/ip4/1.1.1.1/udp/{port}/quic-v1/p2p/{peer_id}")
                .parse()
                .unwrap(),
        ],
    }
}

fn snapshot_source_directory() -> PathBuf {
    let sequence = SNAPSHOT_SOURCE_DIRECTORY_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "tenrai-snapshot-source-{sequence}-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

#[test]
fn public_configuration_rejects_unpinned_peer_identity() {
    let local = PeerId::from(Keypair::generate_ed25519().public());
    let mut remote = peer();
    let other = PeerId::from(Keypair::generate_ed25519().public());
    remote.addresses = vec![
        format!("/ip4/192.0.2.10/tcp/28700/p2p/{other}")
            .parse()
            .unwrap(),
    ];
    let config = PublicP2pConfig::new(
        vec!["/ip4/0.0.0.0/udp/28700/quic-v1".parse().unwrap()],
        vec![remote],
        Vec::new(),
    );
    assert_eq!(
        config
            .validate(local, NodeIdentityId::from_bytes([1; 32]))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
}

#[test]
fn public_configuration_rejects_port_zero() {
    let local = PeerId::from(Keypair::generate_ed25519().public());
    let config = PublicP2pConfig::new(
        vec!["/ip4/0.0.0.0/udp/0/quic-v1".parse().unwrap()],
        vec![peer()],
        Vec::new(),
    );
    assert_eq!(
        config
            .validate(local, NodeIdentityId::from_bytes([1; 32]))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
}

#[test]
fn private_discovery_requires_an_isolated_address_scope() {
    let local = PeerId::from(Keypair::generate_ed25519().public());
    let mut config = PublicP2pConfig::new(
        vec!["/ip4/0.0.0.0/udp/28700/quic-v1".parse().unwrap()],
        vec![peer()],
        Vec::new(),
    );
    config.allow_private_discovery = true;

    assert_eq!(
        config
            .validate(local, NodeIdentityId::from_bytes([1; 32]))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
}

#[test]
fn configured_relay_address_creates_a_circuit_listener_route() {
    let relay = peer();
    let route = relay
        .addresses
        .first()
        .unwrap()
        .clone()
        .with(Protocol::P2pCircuit);

    assert!(matches!(route.iter().last(), Some(Protocol::P2pCircuit)));
}

#[test]
fn relay_configuration_requires_one_pinned_route() {
    let local = PeerId::from(Keypair::generate_ed25519().public());
    let relay = peer();
    let config = PublicP2pConfig::new(
        vec!["/ip4/0.0.0.0/udp/28700/quic-v1".parse().unwrap()],
        vec![peer()],
        vec![SwarmPeer {
            peer_id: relay.peer_id,
            node_identity: relay.node_identity,
            addresses: vec![relay.addresses[0].clone(), relay.addresses[0].clone()],
        }],
    );

    assert_eq!(
        config
            .validate(local, NodeIdentityId::from_bytes([1; 32]))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
}

#[test]
fn public_configuration_rejects_duplicate_mldsa_node_identities() {
    let local = PeerId::from(Keypair::generate_ed25519().public());
    let config = PublicP2pConfig::new(
        vec!["/ip4/0.0.0.0/udp/28700/quic-v1".parse().unwrap()],
        vec![peer(), peer()],
        Vec::new(),
    );

    assert_eq!(
        config
            .validate(local, NodeIdentityId::from_bytes([1; 32]))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
}

#[test]
fn bootstrap_configuration_can_start_without_a_bootstrap_peer() {
    let local = PeerId::from(Keypair::generate_ed25519().public());
    let mut config = PublicP2pConfig::new(
        vec!["/ip4/0.0.0.0/udp/28700/quic-v1".parse().unwrap()],
        Vec::new(),
        Vec::new(),
    );
    config.configure_capacity("bootstrap", None, None).unwrap();

    config
        .validate(local, NodeIdentityId::from_bytes([1; 32]))
        .unwrap();
}

#[test]
fn standard_configuration_requires_a_source_on_first_start() {
    let local = PeerId::from(Keypair::generate_ed25519().public());
    let config = PublicP2pConfig::new(
        vec!["/ip4/0.0.0.0/udp/28700/quic-v1".parse().unwrap()],
        Vec::new(),
        Vec::new(),
    );

    config
        .validate(local, NodeIdentityId::from_bytes([1; 32]))
        .unwrap();
    assert_eq!(
        config.require_startup_source(false).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
}

#[test]
fn standard_configuration_uses_an_authenticated_persisted_peerbook_entry() {
    let directory = snapshot_source_directory();
    let chain_id = "11".repeat(48);
    let persisted = persisted_peer_with_identity(1, 28700);
    let authenticated_at = peerbook::unix_seconds().unwrap();
    peerbook::PeerBookSnapshot::new(
        peer_book_path(&directory),
        chain_id.clone(),
        vec![peerbook::persistence::PersistedPeer {
            peer_id: persisted.peer_id,
            node_identity: Some(persisted.node_identity),
            addresses: persisted.addresses,
            authenticated_at,
            history: None,
        }],
    )
    .write()
    .unwrap();

    let config = PublicP2pConfig::new(
        vec!["/ip4/0.0.0.0/udp/28700/quic-v1".parse().unwrap()],
        Vec::new(),
        Vec::new(),
    );
    let local = PeerId::from(Keypair::generate_ed25519().public());
    config
        .validate(local, NodeIdentityId::from_bytes([2; 32]))
        .unwrap();
    let discovery = PeerDiscovery::new(
        None::<&SwarmPeer>,
        std::iter::empty::<&SwarmPeer>(),
        &[],
        false,
        &directory,
        chain_id,
    )
    .unwrap();

    assert!(discovery.has_authenticated_persisted_peer());
    config
        .require_startup_source(discovery.has_authenticated_persisted_peer())
        .unwrap();

    let _ = fs::remove_dir_all(directory);
}

#[test]
fn standard_configuration_rejects_a_peerbook_entry_without_identity_as_a_startup_source() {
    let directory = snapshot_source_directory();
    let chain_id = "11".repeat(48);
    let persisted = persisted_peer_with_identity(1, 28700);
    peerbook::PeerBookSnapshot::new(
        peer_book_path(&directory),
        chain_id.clone(),
        vec![peerbook::persistence::PersistedPeer {
            peer_id: persisted.peer_id,
            node_identity: None,
            addresses: persisted.addresses,
            authenticated_at: peerbook::unix_seconds().unwrap(),
            history: None,
        }],
    )
    .write()
    .unwrap();

    let config = PublicP2pConfig::new(
        vec!["/ip4/0.0.0.0/udp/28700/quic-v1".parse().unwrap()],
        Vec::new(),
        Vec::new(),
    );
    let discovery = PeerDiscovery::new(
        None::<&SwarmPeer>,
        std::iter::empty::<&SwarmPeer>(),
        &[],
        false,
        &directory,
        chain_id,
    )
    .unwrap();

    assert!(!discovery.has_authenticated_persisted_peer());
    assert_eq!(
        config.require_startup_source(false).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );

    let _ = fs::remove_dir_all(directory);
}

#[test]
fn standard_configuration_accepts_a_pinned_sync_peer() {
    let local = PeerId::from(Keypair::generate_ed25519().public());
    let mut config = PublicP2pConfig::new(
        vec!["/ip4/0.0.0.0/udp/28700/quic-v1".parse().unwrap()],
        Vec::new(),
        Vec::new(),
    );
    config.sync_peer = Some(peer());

    config
        .validate(local, NodeIdentityId::from_bytes([1; 32]))
        .unwrap();
}

#[test]
fn snapshot_recovery_loader_uses_pins_before_authenticated_peerbook_entries() {
    let directory = snapshot_source_directory();
    let chain_id = "11".repeat(48);
    let sync_peer = peer_with_identity(1, 28700);
    let seed = peer_with_identity(2, 28701);
    let archive = persisted_peer_with_identity(3, 28702);
    let without_identity = persisted_peer_with_identity(4, 28703);
    let observed_at = peerbook::unix_seconds().unwrap();
    let mut config = PublicP2pConfig::new(
        vec!["/ip4/0.0.0.0/udp/28700/quic-v1".parse().unwrap()],
        vec![seed.clone()],
        Vec::new(),
    );
    config.sync_peer = Some(sync_peer.clone());

    peerbook::PeerBookSnapshot::new(
        peer_book_path(&directory),
        chain_id.clone(),
        vec![
            peerbook::persistence::PersistedPeer {
                peer_id: archive.peer_id,
                node_identity: Some(archive.node_identity),
                addresses: archive.addresses.clone(),
                authenticated_at: observed_at,
                history: peerbook::HistoryCapability::new(
                    500,
                    0,
                    StorageCapability {
                        mode: StorageMode::Archive,
                        prune_days: None,
                        archive_capable: true,
                    },
                    observed_at,
                ),
            },
            peerbook::persistence::PersistedPeer {
                peer_id: without_identity.peer_id,
                node_identity: None,
                addresses: without_identity.addresses,
                authenticated_at: observed_at,
                history: None,
            },
        ],
    )
    .write()
    .unwrap();

    let sources =
        snapshot_recovery_sources(&config, &directory, &chain_id, StorageMode::Full).unwrap();
    assert_eq!(
        sources.iter().map(|peer| peer.peer_id).collect::<Vec<_>>(),
        vec![sync_peer.peer_id, seed.peer_id, archive.peer_id]
    );
    assert!(
        sources
            .iter()
            .all(|peer| peer.node_identity != without_identity.node_identity)
    );

    let _ = fs::remove_dir_all(directory);
}

#[test]
fn sync_peer_cannot_duplicate_a_seed_identity() {
    let local = PeerId::from(Keypair::generate_ed25519().public());
    let sync_peer = peer();
    let mut config = PublicP2pConfig::new(
        vec!["/ip4/0.0.0.0/udp/28700/quic-v1".parse().unwrap()],
        vec![sync_peer.clone()],
        Vec::new(),
    );
    config.sync_peer = Some(sync_peer);

    assert_eq!(
        config
            .validate(local, NodeIdentityId::from_bytes([1; 32]))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
}

#[test]
fn any_node_may_serve_snapshot_packages() {
    // A network without archive or bootstrap nodes still has to carry new nodes.
    let local = PeerId::from(Keypair::generate_ed25519().public());
    let mut config = PublicP2pConfig::new(
        vec!["/ip4/0.0.0.0/udp/28700/quic-v1".parse().unwrap()],
        vec![peer()],
        Vec::new(),
    );
    config.snapshot_package_dir = Some("snapshot-package".into());

    assert!(
        config
            .validate(local, NodeIdentityId::from_bytes([1; 32]))
            .is_ok()
    );
}

#[test]
fn snapshot_package_target_must_be_retained_by_the_local_archive() {
    let path = directory("snapshot-provider-target");
    let other_path = directory("snapshot-provider-other");
    let chain = ChainStore::open(&path, &manifest()).unwrap();
    let head = chain.finalized_head().unwrap();
    assert!(require_retained_snapshot_target(&chain, head).is_ok());

    let target = test_engine(&other_path).advance().unwrap();
    assert_eq!(
        require_retained_snapshot_target(&chain, target)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );

    drop(chain);
    let _ = std::fs::remove_dir_all(path);
    let _ = std::fs::remove_dir_all(other_path);
}

#[test]
fn standard_capacity_matches_the_default_connection_budget() {
    let config = PublicP2pConfig::new(
        vec!["/ip4/0.0.0.0/udp/28700/quic-v1".parse().unwrap()],
        vec![peer()],
        Vec::new(),
    );

    assert_eq!(config.capacity.max_established_inbound, 24);
    assert_eq!(config.capacity.max_established_outbound, 8);
    assert_eq!(config.capacity.max_pending_inbound, 16);
    assert_eq!(config.capacity.max_pending_outbound, 8);
    assert!(!config.enable_upnp);
}

#[test]
fn bootstrap_capacity_expands_without_exceeding_its_profile() {
    let mut config = PublicP2pConfig::new(
        vec!["/ip4/0.0.0.0/udp/28700/quic-v1".parse().unwrap()],
        vec![peer()],
        Vec::new(),
    );
    config
        .configure_capacity("bootstrap", Some(64), Some(12))
        .unwrap();

    assert_eq!(config.capacity.max_established_inbound, 64);
    assert_eq!(config.capacity.max_established_outbound, 12);
    assert_eq!(config.capacity.max_pending_inbound, 64);
    assert_eq!(config.capacity.max_pending_outbound, 16);
    assert!(
        config
            .configure_capacity("bootstrap", Some(65), None)
            .is_err()
    );
    assert!(
        config
            .configure_capacity("standard", None, Some(9))
            .is_err()
    );
    assert!(
        config
            .configure_capacity("bootstrap", Some(0), None)
            .is_err()
    );
    assert!(config.configure_capacity("unbounded", None, None).is_err());
}

#[test]
fn public_settings_build_the_explicit_swarm_configuration() {
    let peer = peer();
    let settings = PublicP2pSettings {
        listen_addrs: vec!["/ip4/0.0.0.0/udp/28700/quic-v1".into()],
        bootstrap_peers: vec![PublicPeerSettings {
            peer_id: peer.peer_id.to_string(),
            node_identity: "09".repeat(32),
            addresses: vec![peer.addresses[0].to_string()],
        }],
        address_peers: Vec::new(),
        sync_peer: None,
        relay_peers: Vec::new(),
        role: "bootstrap".into(),
        enable_upnp: true,
        relay_service: true,
        allow_private_discovery: false,
        quic_congestion_control: Some("bbr".into()),
        quic_receive_buffer_bytes: Some(512 * 1024),
        max_inbound_connections: Some(48),
        max_outbound_connections: Some(12),
        connections_per_ip: Some(3),
        relay_fanout: Some(4),
        snapshot_package_dir: None,
        snapshot_packages: false,
    };

    let config = PublicP2pConfig::from_settings(settings).unwrap();
    assert!(config.enable_upnp);
    assert_eq!(config.quic_congestion_control, QuicCongestionControl::Bbr);
    assert_eq!(config.quic_receive_buffer_bytes, Some(512 * 1024));
    assert_eq!(config.capacity.max_established_inbound, 48);
    assert_eq!(config.capacity.max_established_outbound, 12);
    assert_eq!(config.connections_per_ip, 3);
    assert_eq!(config.relay_fanout, 4);
}

#[test]
fn public_settings_reject_an_invalid_node_identity() {
    let peer = peer();
    let settings = PublicP2pSettings {
        listen_addrs: vec!["/ip4/0.0.0.0/udp/28700/quic-v1".into()],
        bootstrap_peers: vec![PublicPeerSettings {
            peer_id: peer.peer_id.to_string(),
            node_identity: "not-a-fingerprint".into(),
            addresses: vec![peer.addresses[0].to_string()],
        }],
        address_peers: Vec::new(),
        sync_peer: None,
        relay_peers: Vec::new(),
        role: "standard".into(),
        enable_upnp: false,
        relay_service: false,
        allow_private_discovery: false,
        quic_congestion_control: None,
        quic_receive_buffer_bytes: None,
        max_inbound_connections: None,
        max_outbound_connections: None,
        connections_per_ip: None,
        relay_fanout: None,
        snapshot_package_dir: None,
        snapshot_packages: false,
    };

    assert_eq!(
        PublicP2pConfig::from_settings(settings).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
}

#[test]
fn quic_transport_has_explicit_resource_limits() {
    let key = Keypair::generate_ed25519();
    let config = transport::bounded_quic_config(transport::quic_config(&key).unwrap());

    assert_eq!(
        config.handshake_timeout,
        transport::DIRECT_CONNECTION_TIMEOUT
    );
    assert_eq!(
        config.max_idle_timeout,
        transport::DIRECT_QUIC_IDLE_TIMEOUT_MILLIS
    );
    assert_eq!(
        config.keep_alive_interval,
        transport::DIRECT_QUIC_KEEP_ALIVE_INTERVAL
    );
    assert_eq!(
        config.max_concurrent_stream_limit,
        transport::DIRECT_QUIC_MAX_CONCURRENT_STREAMS
    );
    assert_eq!(
        config.max_stream_data,
        transport::DIRECT_QUIC_MAX_STREAM_DATA
    );
    assert_eq!(
        config.max_connection_data,
        transport::DIRECT_QUIC_MAX_CONNECTION_DATA
    );
    assert!(usize::try_from(config.max_stream_data).unwrap() >= MAX_FRAME_BYTES);
}
