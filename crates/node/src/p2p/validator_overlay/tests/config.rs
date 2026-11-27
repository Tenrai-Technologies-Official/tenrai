use super::*;

#[test]
fn direct_tcp_and_quic_listeners_are_accepted() {
    let config = ValidatorOverlayConfig::from_settings(ValidatorOverlaySettings {
        listen_addrs: vec![
            "/ip4/0.0.0.0/tcp/28704".into(),
            "/ip6/::/udp/28704/quic-v1".into(),
        ],
    })
    .unwrap();

    assert_eq!(config.listen_addrs().len(), 2);
}

#[test]
fn non_direct_or_duplicate_listeners_are_rejected() {
    let duplicate = ValidatorOverlayConfig::from_settings(ValidatorOverlaySettings {
        listen_addrs: vec![
            "/ip4/0.0.0.0/tcp/28704".into(),
            "/ip4/0.0.0.0/tcp/28704".into(),
        ],
    })
    .unwrap_err();
    assert_eq!(duplicate.kind(), io::ErrorKind::InvalidInput);

    let relay = ValidatorOverlayConfig::from_settings(ValidatorOverlaySettings {
        listen_addrs: vec!["/ip4/0.0.0.0/tcp/28704/p2p-circuit".into()],
    })
    .unwrap_err();
    assert_eq!(relay.kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn advertised_routes_accept_direct_tcp_and_quic_only() {
    assert!(parse_advertised_route("/ip4/198.51.100.7/tcp/28704").is_ok());
    assert!(parse_advertised_route("/dns4/validator.example/udp/28704/quic-v1").is_ok());
    assert!(parse_advertised_route("/ip4/198.51.100.7/tcp/28704/p2p/12D3KooW").is_err());
    assert!(parse_advertised_route("/ip4/198.51.100.7/udp/28704").is_err());
}
