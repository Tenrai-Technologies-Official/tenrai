use super::*;
use libp2p::core::{Endpoint, transport::PortUse};
use std::{
    fs,
    time::{SystemTime, UNIX_EPOCH},
};

fn directory(label: &str) -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("test clock is after the Unix epoch")
        .as_nanos();
    let path = std::env::temp_dir().join(format!("tenrai-discovery-{label}-{stamp}"));
    fs::create_dir(&path).expect("test directory is created");
    path
}

fn address() -> Multiaddr {
    "/ip4/198.51.100.7/tcp/28700"
        .parse()
        .expect("test address is valid")
}

fn outbound(address: Multiaddr) -> ConnectedPoint {
    ConnectedPoint::Dialer {
        address,
        role_override: Endpoint::Dialer,
        port_use: PortUse::New,
    }
}

fn discovery(sync: bool, directory: &Path) -> PeerDiscovery {
    PeerDiscovery::new(
        None::<&SwarmPeer>,
        std::iter::empty::<&SwarmPeer>(),
        &[AddressPeer {
            addresses: vec![address()],
            sync,
        }],
        false,
        directory,
        "11".repeat(48),
    )
    .expect("address peer configuration is valid")
}

fn authenticate_address_peer(discovery: &mut PeerDiscovery, peer: PeerId) {
    discovery.observe_dialed(peer, &outbound(address()));
    discovery.observe_identify(peer, [address()]);
    discovery.authenticate(peer, NodeIdentityId::from_bytes([7; 32]));
}

#[test]
fn configured_address_sync_rank_requires_an_authenticated_outbound_binding() {
    let directory = directory("sync-rank");
    let peer = PeerId::random();
    let mut discovery = discovery(true, &directory);

    discovery.observe_dialed(peer, &outbound(address()));
    assert_eq!(discovery.live_source_rank(peer), None);

    discovery.observe_identify(peer, [address()]);
    discovery.authenticate(peer, NodeIdentityId::from_bytes([7; 32]));
    assert_eq!(discovery.live_source_rank(peer), Some(0));

    let _ = fs::remove_dir_all(directory);
}

#[test]
fn configured_bootstrap_address_is_ranked_after_authentication() {
    let directory = directory("bootstrap-rank");
    let peer = PeerId::random();
    let mut discovery = discovery(false, &directory);

    authenticate_address_peer(&mut discovery, peer);
    assert_eq!(discovery.live_source_rank(peer), Some(1));

    let _ = fs::remove_dir_all(directory);
}

#[test]
fn inbound_address_peers_never_gain_live_rank() {
    let directory = directory("inbound-rank");
    let peer = PeerId::random();
    let mut discovery = discovery(true, &directory);

    let inbound = ConnectedPoint::Listener {
        local_addr: address(),
        send_back_addr: address(),
    };
    discovery.observe_dialed(peer, &inbound);
    discovery.observe_identify(peer, [address()]);
    discovery.authenticate(peer, NodeIdentityId::from_bytes([4; 32]));
    assert_eq!(discovery.live_source_rank(peer), None);

    let _ = fs::remove_dir_all(directory);
}

#[test]
fn conflicting_address_bindings_never_gain_live_rank() {
    let directory = directory("conflicting-rank");
    let peer = PeerId::random();
    let expected = NodeIdentityId::from_bytes([3; 32]);
    let mut discovery = PeerDiscovery::new(
        Some(&SwarmPeer {
            peer_id: peer,
            node_identity: expected,
            addresses: vec![address()],
        }),
        std::iter::empty::<&SwarmPeer>(),
        &[AddressPeer {
            addresses: vec![address()],
            sync: true,
        }],
        false,
        &directory,
        "22".repeat(48),
    )
    .expect("address peer configuration is valid");

    discovery.observe_dialed(peer, &outbound(address()));
    discovery.observe_identify(peer, [address()]);
    discovery.authenticate(peer, NodeIdentityId::from_bytes([4; 32]));
    assert_eq!(discovery.live_source_rank(peer), None);

    let _ = fs::remove_dir_all(directory);
}

#[test]
fn recovery_handoffs_only_trust_sources_known_at_startup() {
    let directory = directory("recovery-startup-source");
    let pinned = PeerId::random();
    let learned = PeerId::random();
    let mut discovery = PeerDiscovery::new(
        Some(&SwarmPeer {
            peer_id: pinned,
            node_identity: NodeIdentityId::from_bytes([3; 32]),
            addresses: vec![address()],
        }),
        std::iter::empty::<&SwarmPeer>(),
        &[],
        false,
        &directory,
        "33".repeat(48),
    )
    .expect("pinned peer is valid");

    assert!(discovery.is_initial_snapshot_recovery_source(pinned));
    assert!(!discovery.is_initial_snapshot_recovery_source(learned));

    discovery.observe_identify(learned, [address()]);
    discovery.authenticate(learned, NodeIdentityId::from_bytes([4; 32]));
    assert!(!discovery.is_initial_snapshot_recovery_source(learned));

    let _ = fs::remove_dir_all(directory);
}
