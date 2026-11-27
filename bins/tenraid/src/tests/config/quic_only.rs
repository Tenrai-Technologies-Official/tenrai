use super::node_file::IDENTITY;
use super::*;

fn validator(args: RunArgs) -> RunArgs {
    RunArgs {
        validator_key_file: Some("validator.key".into()),
        validator_key_password_file: Some("validator.pass".into()),
        ..args
    }
}

fn texts(addresses: &[libp2p::Multiaddr]) -> Vec<String> {
    addresses.iter().map(ToString::to_string).collect()
}

#[test]
fn a_validator_listens_and_connects_over_quic_only() {
    let runtime = resolve_args(
        ConfigFile::default(),
        validator(RunArgs {
            listen: vec!["0.0.0.0:9".into()],
            peer: vec!["198.51.100.7:28700".into()],
            ..RunArgs::default()
        }),
    )
    .unwrap();
    let p2p = runtime.public_p2p.unwrap();
    assert!(p2p.quic_only, "the swarm carries no TCP transport");
    assert_eq!(texts(&p2p.listen_addrs), ["/ip4/0.0.0.0/udp/9/quic-v1"]);
    let overlay = runtime.validator_overlay.unwrap();
    assert!(
        overlay
            .listen_addrs()
            .iter()
            .all(|address| !crate::peers::is_tcp(&address.to_string()))
    );

    let node = resolve_args(
        ConfigFile::default(),
        RunArgs {
            listen: vec!["0.0.0.0:9".into()],
            ..RunArgs::default()
        },
    )
    .unwrap();
    let p2p = node.public_p2p.unwrap();
    assert!(!p2p.quic_only, "a node that does not validate keeps TCP");
    assert_eq!(p2p.listen_addrs.len(), 2);
}

#[test]
fn a_validator_refuses_every_tcp_address_written_out() {
    let peer_id = libp2p::identity::Keypair::generate_ed25519()
        .public()
        .to_peer_id();
    let pinned = format!("{IDENTITY}@/ip4/192.0.2.1/tcp/28700/p2p/{peer_id}");
    for args in [
        RunArgs {
            listen: vec!["/ip4/0.0.0.0/tcp/9".into()],
            ..RunArgs::default()
        },
        RunArgs {
            peer: vec!["/ip4/198.51.100.7/tcp/28700".into()],
            ..RunArgs::default()
        },
        RunArgs {
            sync_peer: Some(pinned.clone()),
            ..RunArgs::default()
        },
        RunArgs {
            relay_peer: vec![pinned.clone()],
            peer: vec!["198.51.100.8".into()],
            ..RunArgs::default()
        },
    ] {
        let error = resolve_args(ConfigFile::default(), validator(args)).unwrap_err();
        assert!(format!("{error:#}").contains("QUIC only"), "{error:#}");
    }

    let error = resolve_args(
        ConfigFile {
            validator_overlay: Some(OverlaySettings {
                listen_addrs: vec!["/ip4/0.0.0.0/tcp/28714".into()],
            }),
            ..ConfigFile::default()
        },
        validator(RunArgs::default()),
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("QUIC only"), "{error:#}");
}
