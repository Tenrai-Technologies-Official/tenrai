use super::{
    bootstrap_client::{configured_peers, pinned},
    handshake::{Expectation, IdentityGate},
    node_auth::NodeIdentityId,
    swarm::SwarmPeer,
};
use libp2p::PeerId;

fn peer(seed: u8, identity: u8) -> SwarmPeer {
    let key = libp2p::identity::Keypair::generate_ed25519();
    SwarmPeer {
        peer_id: PeerId::from(key.public()),
        node_identity: NodeIdentityId::from_bytes([identity; 32]),
        addresses: vec![format!("/ip4/127.0.0.{seed}/tcp/28704").parse().unwrap()],
    }
}

#[test]
fn only_configured_peers_get_through_with_their_identity() {
    let local = PeerId::random();
    let expected = peer(1, 7);
    let peer_id = expected.peer_id;
    let peers =
        configured_peers(local, NodeIdentityId::from_bytes([1; 32]), vec![expected]).unwrap();
    let gate = pinned(&peers);

    assert_eq!(
        gate.expect(&peer_id),
        Expectation::Exactly(NodeIdentityId::from_bytes([7; 32]))
    );
    assert_eq!(gate.expect(&PeerId::random()), Expectation::Refuse);
}

#[test]
fn duplicate_peer_or_node_identity_is_rejected() {
    let local = PeerId::random();
    let first = peer(1, 7);
    let mut duplicate_peer = peer(2, 8);
    duplicate_peer.peer_id = first.peer_id;
    assert!(
        configured_peers(
            local,
            NodeIdentityId::from_bytes([1; 32]),
            vec![first.clone(), duplicate_peer],
        )
        .is_err()
    );

    let mut duplicate_identity = peer(3, 9);
    duplicate_identity.node_identity = first.node_identity;
    assert!(
        configured_peers(
            local,
            NodeIdentityId::from_bytes([1; 32]),
            vec![first, duplicate_identity],
        )
        .is_err()
    );
}
