use super::*;
use libp2p::PeerId;

fn address(text: &str) -> Multiaddr {
    text.parse().unwrap()
}

fn listen() -> Vec<Multiaddr> {
    vec![
        address("/ip4/0.0.0.0/tcp/28704"),
        address("/ip4/0.0.0.0/udp/28704/quic-v1"),
        address("/ip6/::/tcp/28704"),
    ]
}

#[test]
fn the_public_ip_goes_onto_the_overlay_ports_of_its_family() {
    let public = address("/ip4/45.77.113.20/tcp/28700");

    let own = compose(&[], Some(&public), &listen(), std::iter::empty(), false);

    assert_eq!(
        own,
        vec![
            address("/ip4/45.77.113.20/tcp/28704"),
            address("/ip4/45.77.113.20/udp/28704/quic-v1"),
        ]
    );
}

#[test]
fn forwarded_ports_come_first_and_circuits_last() {
    let relay = PeerId::random();
    let forwarded = [address("/ip4/64.23.100.30/udp/28704/quic-v1")];
    let circuit = address(&format!(
        "/ip4/64.23.100.31/udp/28700/quic-v1/p2p/{relay}/p2p-circuit"
    ));
    let public = address("/ip4/45.77.113.21/udp/28700/quic-v1");

    let own = compose(
        &forwarded,
        Some(&public),
        &listen(),
        std::iter::once(&circuit),
        false,
    );

    assert_eq!(own.first(), Some(&forwarded[0]));
    assert_eq!(own.last(), Some(&circuit));
    assert_eq!(own.len(), 4);
}

#[test]
fn private_addresses_stay_out_unless_the_network_is_a_test_network() {
    let relay = PeerId::random();
    let circuit = address(&format!("/ip4/127.0.0.1/tcp/40000/p2p/{relay}/p2p-circuit"));
    let forwarded = [address("/ip4/192.168.1.5/tcp/28704")];

    assert!(compose(&forwarded, None, &[], std::iter::once(&circuit), false).is_empty());
    assert_eq!(
        compose(&forwarded, None, &[], std::iter::once(&circuit), true).len(),
        2
    );
}
