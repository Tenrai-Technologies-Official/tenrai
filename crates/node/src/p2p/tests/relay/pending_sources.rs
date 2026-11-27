use super::*;

fn address(text: &str) -> Multiaddr {
    text.parse().unwrap()
}

fn arrive(limiter: &mut PendingPerSource, from: &str) -> Result<ConnectionId, ConnectionDenied> {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(1);
    let connection =
        ConnectionId::new_unchecked(NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
    limiter
        .handle_pending_inbound_connection(
            connection,
            &address("/ip4/127.0.0.1/tcp/28704"),
            &address(from),
        )
        .map(|()| connection)
}

#[test]
fn one_address_cannot_hold_more_handshakes_than_the_limit() {
    let mut limiter = PendingPerSource::new(2);

    arrive(&mut limiter, "/ip4/192.0.2.1/tcp/1000").unwrap();
    arrive(&mut limiter, "/ip4/192.0.2.1/tcp/1001").unwrap();
    assert!(arrive(&mut limiter, "/ip4/192.0.2.1/tcp/1002").is_err());
    arrive(&mut limiter, "/ip4/192.0.2.2/tcp/1000").unwrap();
}

#[test]
fn a_finished_or_failed_handshake_frees_its_slot() {
    let mut limiter = PendingPerSource::new(1);
    let first = arrive(&mut limiter, "/ip4/192.0.2.1/tcp/1000").unwrap();
    limiter
        .handle_established_inbound_connection(
            first,
            PeerId::random(),
            &address("/ip4/127.0.0.1/tcp/28704"),
            &address("/ip4/192.0.2.1/tcp/1000"),
        )
        .unwrap();

    let second = arrive(&mut limiter, "/ip4/192.0.2.1/tcp/1001").unwrap();
    let error = libp2p::swarm::ListenError::Aborted;
    limiter.on_swarm_event(FromSwarm::ListenFailure(ListenFailure {
        local_addr: &address("/ip4/127.0.0.1/tcp/28704"),
        send_back_addr: &address("/ip4/192.0.2.1/tcp/1001"),
        error: &error,
        connection_id: second,
        peer_id: None,
    }));

    arrive(&mut limiter, "/ip4/192.0.2.1/tcp/1002").unwrap();
    assert_eq!(limiter.pending.len(), 1);
    assert_eq!(limiter.per_source.len(), 1);
}

#[test]
fn ipv6_hosts_of_one_64_share_their_slots() {
    let mut limiter = PendingPerSource::new(1);

    arrive(&mut limiter, "/ip6/2001:db8:1:2::1/udp/1000/quic-v1").unwrap();
    assert!(arrive(&mut limiter, "/ip6/2001:db8:1:2::9/udp/1000/quic-v1").is_err());
    arrive(&mut limiter, "/ip6/2001:db8:1:3::1/udp/1000/quic-v1").unwrap();
    assert!(arrive(&mut limiter, "/ip6/::ffff:192.0.2.1/tcp/1000").is_ok());
    assert!(arrive(&mut limiter, "/ip4/192.0.2.1/tcp/1001").is_err());
}
