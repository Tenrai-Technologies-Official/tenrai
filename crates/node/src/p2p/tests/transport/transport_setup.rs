use super::*;

#[test]
fn only_the_hybrid_group_is_accepted() {
    assert!(require_group(Some(rustls::NamedGroup::X25519MLKEM768)).is_ok());
    assert!(matches!(
        require_group(Some(rustls::NamedGroup::X25519)),
        Err(BoundTlsError::KeyExchange)
    ));
    assert!(matches!(
        require_group(Some(rustls::NamedGroup::secp256r1)),
        Err(BoundTlsError::KeyExchange)
    ));
    assert!(matches!(
        require_group(None),
        Err(BoundTlsError::KeyExchange)
    ));
}

#[test]
fn the_default_quic_receive_buffer_respects_the_system_limits() {
    assert_eq!(quic_receive_buffer_request(212_992, 212_992), Some(212_992));
    assert_eq!(quic_receive_buffer_request(524_288, 212_992), Some(524_288));
    assert_eq!(
        quic_receive_buffer_request(4_194_304, 212_992),
        Some(524_288)
    );
    assert_eq!(quic_receive_buffer_request(4_194_304, 4_194_304), None);
    assert_eq!(quic_receive_buffer_request(1_048_576, 1_048_576), None);
    assert_eq!(quic_receive_buffer_request(16_384, 212_992), None);
}

fn handshake() -> NodeHandshake {
    NodeHandshake::new(
        tenrai_primitives::Hash384([7; 48]),
        tenrai_auth::MlDsa65KeygenSeed::from_bytes([9; 32]),
        Arc::new(super::super::handshake::PinnedPeers::new(
            std::collections::HashMap::new(),
        )),
    )
}

#[tokio::test]
async fn a_quic_only_node_neither_listens_nor_dials_over_tcp() {
    let keypair = Keypair::generate_ed25519();
    let address: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
    let dial = TransportDialOpts {
        role: Endpoint::Dialer,
        port_use: PortUse::New,
    };
    let mut only =
        tcp_transport_unless(true, &keypair, handshake(), bounded_yamux_config()).unwrap();
    assert!(matches!(
        only.listen_on(ListenerId::next(), address.clone()),
        Err(TransportError::MultiaddrNotSupported(_))
    ));
    assert!(matches!(
        only.dial("/ip4/127.0.0.1/tcp/9".parse().unwrap(), dial),
        Err(TransportError::MultiaddrNotSupported(_))
    ));

    let mut both =
        tcp_transport_unless(false, &keypair, handshake(), bounded_yamux_config()).unwrap();
    let listener = ListenerId::next();
    assert!(
        both.listen_on(listener, address).is_ok(),
        "a node that may use TCP still listens on it"
    );
    assert!(both.remove_listener(listener));
}
