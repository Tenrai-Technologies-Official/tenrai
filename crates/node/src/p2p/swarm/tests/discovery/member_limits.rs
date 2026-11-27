use super::*;
use crate::p2p::{node_auth::NodeIdentityId, validator_address::test_committee};
use libp2p::core::ConnectedPoint;
use tenrai_primitives::Hash384;

const CHAIN: Hash384 = Hash384([0x51; 48]);

fn address() -> Multiaddr {
    "/ip4/203.0.113.1/tcp/28700".parse().unwrap()
}

fn limits(members: &[PeerId], allowance: usize) -> MemberLimits {
    let book = Arc::new(AddressBook::new(CHAIN));
    let members = members
        .iter()
        .zip(1_u8..)
        .map(|(peer, index)| {
            (
                Hash384([index; 48]),
                NodeIdentityId::from_bytes([index; 32]),
                *peer,
            )
        })
        .collect::<Vec<_>>();
    book.set_committee(&test_committee(CHAIN, &members));
    MemberLimits::new(
        ConnectionLimits::default()
            .with_max_established_incoming(Some(1))
            .with_max_established_per_peer(Some(2)),
        book,
        allowance,
    )
}

/// Runs an inbound connection through the limits the way the swarm does.
fn connect(limits: &mut MemberLimits, id: usize, peer: PeerId) -> bool {
    let connection = ConnectionId::new_unchecked(id);
    let local = address();
    let remote = address();
    if limits
        .handle_pending_inbound_connection(connection, &local, &remote)
        .is_err()
    {
        return false;
    }
    match limits.handle_established_inbound_connection(connection, peer, &local, &remote) {
        Ok(_) => {
            let endpoint = ConnectedPoint::Listener {
                local_addr: local,
                send_back_addr: remote,
            };
            limits.on_swarm_event(FromSwarm::ConnectionEstablished(ConnectionEstablished {
                peer_id: peer,
                connection_id: connection,
                endpoint: &endpoint,
                failed_addresses: &[],
                other_established: 0,
            }));
            true
        }
        Err(_) => false,
    }
}

fn close(limits: &mut MemberLimits, id: usize, peer: PeerId) {
    let endpoint = ConnectedPoint::Listener {
        local_addr: address(),
        send_back_addr: address(),
    };
    limits.on_swarm_event(FromSwarm::ConnectionClosed(ConnectionClosed {
        peer_id: peer,
        connection_id: ConnectionId::new_unchecked(id),
        endpoint: &endpoint,
        cause: None,
        remaining_established: 0,
    }));
}

#[test]
fn validators_get_in_while_the_public_slots_are_taken() {
    let (validator, public, other) = (PeerId::random(), PeerId::random(), PeerId::random());
    let mut limits = limits(&[validator], 4);

    assert!(connect(&mut limits, 1, public));
    assert!(!connect(&mut limits, 2, other), "one public slot only");
    assert!(connect(&mut limits, 3, validator));
}

#[test]
fn validators_never_take_a_public_slot() {
    let (first, second, public) = (PeerId::random(), PeerId::random(), PeerId::random());
    let mut limits = limits(&[first, second], 4);

    assert!(connect(&mut limits, 1, first));
    assert!(connect(&mut limits, 2, second));
    assert!(connect(&mut limits, 3, public));
}

#[test]
fn the_validator_allowance_is_bounded_per_member_and_in_total() {
    let (first, second) = (PeerId::random(), PeerId::random());
    let mut limits = limits(&[first, second], 3);

    assert!(connect(&mut limits, 1, first));
    assert!(connect(&mut limits, 2, first));
    assert!(!connect(&mut limits, 3, first), "two per validator");
    assert!(connect(&mut limits, 4, second));
    assert!(!connect(&mut limits, 5, second), "three in total");

    close(&mut limits, 1, first);
    assert!(connect(&mut limits, 6, second));
}
