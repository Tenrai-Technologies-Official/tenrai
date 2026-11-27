use super::*;

#[test]
fn quic_addresses_are_dialed_before_tcp() {
    let addresses = vec![
        "/ip4/192.0.2.1/tcp/28700".parse().unwrap(),
        "/ip4/192.0.2.1/udp/28700/quic-v1".parse().unwrap(),
        "/dns/node.example.org/tcp/28700".parse().unwrap(),
        "/ip6/2001:db8::1/udp/28700/quic-v1".parse().unwrap(),
    ];

    let ordered = quic_first(addresses);

    assert!(
        ordered[..2]
            .iter()
            .all(|address| address.to_string().ends_with("quic-v1"))
    );
    assert!(ordered[2].to_string().starts_with("/ip4/192.0.2.1/tcp"));
    assert!(ordered[3].to_string().starts_with("/dns/"));
}

/// Each side may see the two connections in either order.
#[test]
fn both_sides_keep_the_connection_the_smaller_peer_opened() {
    let (a, b) = (PeerId::random(), PeerId::random());
    let opened_by_smaller = if a < b { "a" } else { "b" };
    let kept = |local: &PeerId, remote: &PeerId, me: &str, order: [&'static str; 2]| {
        if keeps_new(
            local,
            remote,
            order[0] == me,
            order[1] == me,
            Duration::ZERO,
        ) {
            order[1]
        } else {
            order[0]
        }
    };
    for a_order in [["a", "b"], ["b", "a"]] {
        for b_order in [["a", "b"], ["b", "a"]] {
            assert_eq!(kept(&a, &b, "a", a_order), opened_by_smaller);
            assert_eq!(kept(&b, &a, "b", b_order), opened_by_smaller);
        }
    }
}

#[test]
fn a_reconnect_replaces_the_old_connection() {
    let (a, b) = (PeerId::random(), PeerId::random());

    assert!(keeps_new(&a, &b, true, true, Duration::ZERO));
    assert!(keeps_new(&a, &b, false, false, Duration::ZERO));
}

/// The smaller peer dialed long ago; the other one lost that connection and dials anew.
#[test]
fn a_peer_back_from_a_new_address_replaces_its_stale_connection() {
    let (a, b) = (PeerId::random(), PeerId::random());
    let (small, large) = if a < b { (a, b) } else { (b, a) };

    assert!(!keeps_new(
        &small,
        &large,
        true,
        false,
        Duration::from_secs(1)
    ));
    assert!(keeps_new(
        &small,
        &large,
        true,
        false,
        CROSSED_DIALS + Duration::from_secs(1)
    ));
}

fn swarm() -> Swarm<libp2p::swarm::dummy::Behaviour> {
    use libp2p::core::{Transport, muxing::StreamMuxerBox, transport::dummy::DummyTransport};
    let transport = DummyTransport::<(PeerId, StreamMuxerBox)>::new().boxed();
    Swarm::new(
        transport,
        libp2p::swarm::dummy::Behaviour,
        PeerId::random(),
        libp2p::swarm::Config::with_tokio_executor(),
    )
}

#[test]
fn only_a_duplicate_the_peer_opened_waits_for_the_peer() {
    let mut swarm = swarm();
    let mut duplicates = Duplicates::default();

    duplicates.close(&mut swarm, ConnectionId::new_unchecked(1), true);
    duplicates.close(&mut swarm, ConnectionId::new_unchecked(2), false);
    assert_eq!(duplicates.held.len(), 1);

    duplicates.close_overdue(&mut swarm, Instant::now());
    assert_eq!(
        duplicates.held.len(),
        1,
        "the peer still has time to close it"
    );
    duplicates.close_overdue(&mut swarm, Instant::now() + DUPLICATE_LINGER);
    assert!(duplicates.held.is_empty());
}

#[test]
fn a_duplicate_the_peer_closed_is_not_closed_again() {
    let mut swarm = swarm();
    let mut duplicates = Duplicates::default();
    duplicates.close(&mut swarm, ConnectionId::new_unchecked(3), false);

    duplicates.closed(ConnectionId::new_unchecked(3));

    assert!(duplicates.held.is_empty());
}

#[test]
fn only_the_first_failed_dial_of_an_outage_counts_as_new() {
    let peer = PeerId::random();
    let mut failures = DialFailures::default();

    assert!(failures.note(peer));
    assert!(!failures.note(peer));
    failures.connected(&peer);
    assert!(
        failures.note(peer),
        "a new outage starts after a connection"
    );
}
