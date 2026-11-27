use super::*;
use crate::p2p::validator_address::test_committee;
use libp2p::core::{Endpoint, transport::PortUse};
use tenrai_primitives::Hash384;

const CHAIN: Hash384 = Hash384([0x52; 48]);

fn hop() -> Vec<StreamProtocol> {
    vec![relay::HOP_PROTOCOL_NAME]
}

fn address(text: &str) -> Multiaddr {
    text.parse().unwrap()
}

fn identity() -> NodeIdentityId {
    NodeIdentityId::from_bytes([9; 32])
}

#[test]
fn only_peers_that_offer_circuits_become_relay_hints() {
    let peer = PeerId::random();
    let listening = [address("/ip4/45.77.113.4/tcp/28700")];

    assert!(hint(peer, identity(), &[], None, &listening, false).is_none());
    assert!(hint(peer, identity(), &hop(), None, &listening, false).is_some());
}

#[test]
fn the_address_this_node_dialed_comes_first_then_quic() {
    let peer = PeerId::random();
    let dialed = address(&format!("/ip4/45.77.113.5/tcp/28700/p2p/{peer}"));
    let listening = [
        address("/ip4/45.77.113.6/tcp/28700"),
        address("/ip4/45.77.113.6/udp/28700/quic-v1"),
    ];

    let (from_dial, dialed_first) =
        hint(peer, identity(), &hop(), Some(&dialed), &listening, false).unwrap();
    assert!(dialed_first);
    assert_eq!(from_dial.address, address("/ip4/45.77.113.5/tcp/28700"));

    let (announced, from_dial) = hint(peer, identity(), &hop(), None, &listening, false).unwrap();
    assert!(!from_dial);
    assert_eq!(announced.address, listening[1]);
}

#[test]
fn private_and_circuit_addresses_need_a_test_network() {
    let peer = PeerId::random();
    let private = [address("/ip4/192.168.1.4/udp/28700/quic-v1")];
    let relay = PeerId::random();
    let circuit = [address(&format!(
        "/ip4/45.77.113.7/tcp/28700/p2p/{relay}/p2p-circuit"
    ))];

    assert!(hint(peer, identity(), &hop(), None, &private, false).is_none());
    assert!(hint(peer, identity(), &hop(), None, &private, true).is_some());
    assert!(hint(peer, identity(), &hop(), None, &circuit, true).is_none());
}

#[test]
fn only_members_with_their_registered_key_stay_as_relay_clients() {
    let (member, public) = (PeerId::random(), PeerId::random());
    let registered = identity();
    let book = Arc::new(AddressBook::new(CHAIN));
    book.set_committee(&test_committee(
        CHAIN,
        &[(Hash384([1; 48]), registered, member)],
    ));
    let mut clients = RelayClients::new(book);
    let inbound = ConnectedPoint::Listener {
        local_addr: address("/ip4/45.77.113.1/tcp/28700"),
        send_back_addr: address("/ip4/64.23.100.2/tcp/40000"),
    };
    let outbound = ConnectedPoint::Dialer {
        address: address("/ip4/64.23.100.2/tcp/28704"),
        role_override: Endpoint::Dialer,
        port_use: PortUse::New,
    };
    let connection = ConnectionId::new_unchecked;

    assert_eq!(
        clients.established(public, connection(1), &inbound, Some(registered)),
        None
    );
    assert_eq!(
        clients.established(
            member,
            connection(2),
            &inbound,
            Some(NodeIdentityId::from_bytes([8; 32]))
        ),
        Some(false)
    );
    assert_eq!(
        clients.established(member, connection(3), &outbound, Some(registered)),
        Some(false)
    );
    assert_eq!(
        clients.established(member, connection(4), &inbound, Some(registered)),
        Some(true)
    );
    assert!(clients.closed(connection(4)));
    assert!(!clients.closed(connection(4)));
}

#[test]
fn hints_change_only_when_their_content_does() {
    let peer = PeerId::random();
    let listening = [address("/ip4/45.77.113.9/udp/28700/quic-v1")];
    let mut hints = RelayHints::new(false);

    hints.identified(peer, Some(identity()), &hop(), None, &listening);
    assert!(std::mem::take(&mut hints.changed));
    hints.identified(peer, Some(identity()), &hop(), None, &listening);
    assert!(!hints.changed);
    hints.identified(peer, Some(identity()), &[], None, &listening);
    assert!(std::mem::take(&mut hints.changed));
    hints.reachable(Some(address("/ip4/64.23.100.9/tcp/28700")));
    assert!(hints.changed);
}
