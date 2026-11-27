use super::address::valid_address_for_peer;
use super::*;
use crate::{StorageCapability, StorageMode};
use libp2p::identity;
use std::net::{IpAddr, Ipv4Addr};

#[path = "peerbook/advertisement.rs"]
mod advertisement;
#[path = "peerbook/history.rs"]
mod history;

fn peer_id() -> PeerId {
    let key = identity::Keypair::generate_ed25519();
    PeerId::from(key.public())
}

fn address(port: u16) -> Multiaddr {
    format!("/ip4/1.1.1.1/tcp/{port}").parse().unwrap()
}

fn node_identity(byte: u8) -> NodeIdentityId {
    NodeIdentityId::from_bytes([byte; 32])
}

fn referral(
    source: PeerId,
    target: PeerId,
    node_identity: NodeIdentityId,
    peers: &mut PeerBook,
) -> bool {
    peers.observe_referral(source, target, node_identity, [address(28700)])
}
