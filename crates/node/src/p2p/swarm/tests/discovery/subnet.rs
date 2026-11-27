use super::*;
use libp2p::identity;
use std::net::{Ipv4Addr, Ipv6Addr};

#[test]
fn ipv4_uses_a_24_prefix() {
    assert_eq!(
        NetworkGroup::from_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
        NetworkGroup::from_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 254))),
    );
    assert_ne!(
        NetworkGroup::from_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
        NetworkGroup::from_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 101, 1))),
    );
}

#[test]
fn ipv6_uses_a_48_prefix_and_normalizes_mapped_ipv4() {
    let first = "2001:db8:1234:5678::1".parse::<Ipv6Addr>().unwrap();
    let sibling = "2001:db8:1234:9abc::2".parse::<Ipv6Addr>().unwrap();
    let elsewhere = "2001:db8:1235:5678::1".parse::<Ipv6Addr>().unwrap();
    assert_eq!(
        NetworkGroup::from_ip(IpAddr::V6(first)),
        NetworkGroup::from_ip(IpAddr::V6(sibling)),
    );
    assert_ne!(
        NetworkGroup::from_ip(IpAddr::V6(first)),
        NetworkGroup::from_ip(IpAddr::V6(elsewhere)),
    );

    let mapped = "::ffff:198.51.100.1".parse::<Ipv6Addr>().unwrap();
    assert_eq!(
        NetworkGroup::from_ip(IpAddr::V6(mapped)),
        NetworkGroup::from_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
    );
}

#[test]
fn relay_routes_do_not_claim_the_relay_network_for_the_target() {
    let relay = libp2p::PeerId::from(identity::Keypair::generate_ed25519().public());
    let target = libp2p::PeerId::from(identity::Keypair::generate_ed25519().public());
    let address: Multiaddr =
        format!("/ip4/198.51.100.1/tcp/28700/p2p/{relay}/p2p-circuit/p2p/{target}")
            .parse()
            .unwrap();
    assert_eq!(network_group_from_multiaddr(&address), None);
}
