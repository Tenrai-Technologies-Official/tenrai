use super::*;
use libp2p::identity;
use tenrai_primitives::params::node::PUBLIC_CONNECTIONS_PER_IP;

fn peer_id() -> PeerId {
    PeerId::from(identity::Keypair::generate_ed25519().public())
}

fn endpoint(address: &str) -> ConnectedPoint {
    ConnectedPoint::Dialer {
        address: address.parse().unwrap(),
        role_override: libp2p::core::Endpoint::Dialer,
        port_use: libp2p::core::transport::PortUse::Reuse,
    }
}

#[test]
fn protocol_violation_quarantines_the_peer_identity() {
    let peer = peer_id();
    let mut admission = IpAdmission::new(PUBLIC_CONNECTIONS_PER_IP);

    admission.penalize(peer);

    assert!(admission.peer_is_quarantined(peer, Instant::now()));
}

#[test]
fn a_closed_connection_leaves_the_peer_dialable() {
    let peer = peer_id();
    let mut admission = IpAdmission::new(PUBLIC_CONNECTIONS_PER_IP);
    let endpoint = endpoint("/ip4/127.0.0.1/tcp/4001");

    admission
        .admit(peer, ConnectionId::new_unchecked(1), &endpoint)
        .expect("a first connection is welcome");
    admission.release(ConnectionId::new_unchecked(1));

    assert!(!admission.peer_is_quarantined(peer, Instant::now()));
    admission
        .admit(peer, ConnectionId::new_unchecked(2), &endpoint)
        .expect("a peer that merely disconnected may come back");
}

#[test]
fn repeated_violations_extend_the_quarantine() {
    let peer = peer_id();
    let now = Instant::now();
    let mut admission = IpAdmission::new(PUBLIC_CONNECTIONS_PER_IP);

    let first = admission.record_peer_penalty(peer, now);
    let second = admission.record_peer_penalty(peer, now);

    assert!(second > first);
}

/// Offends from `source` with fresh identities, one connection each.
fn offend(admission: &mut IpAdmission, source: &ConnectedPoint, times: u64, at: Instant) {
    for index in 0..times {
        let offender = peer_id();
        let connection = ConnectionId::new_unchecked(1_000 + index as usize);
        admission.admit(offender, connection, source).unwrap();
        admission.penalize_at(offender, at);
        admission.release(connection);
    }
}

#[test]
fn one_offender_does_not_close_its_address_for_the_neighbours() {
    let offender = peer_id();
    let mut admission = IpAdmission::new(PUBLIC_CONNECTIONS_PER_IP);
    let source = endpoint("/ip4/192.0.2.10/tcp/4001");

    admission
        .admit(offender, ConnectionId::new_unchecked(1), &source)
        .unwrap();
    admission.penalize(offender);
    admission.release(ConnectionId::new_unchecked(1));

    assert_eq!(
        admission.admit(offender, ConnectionId::new_unchecked(2), &source),
        Err(Refusal::PeerQuarantined)
    );
    assert!(
        admission
            .admit(peer_id(), ConnectionId::new_unchecked(3), &source)
            .is_ok()
    );
}

#[test]
fn identities_cycled_from_one_address_close_that_address() {
    let mut admission = IpAdmission::new(PUBLIC_CONNECTIONS_PER_IP);
    let source = endpoint("/ip4/192.0.2.10/tcp/4001");
    let sibling = endpoint("/ip4/192.0.2.11/tcp/4001");

    offend(
        &mut admission,
        &source,
        SOURCE_OFFENDERS as u64 - 1,
        Instant::now(),
    );
    assert!(
        admission
            .admit(peer_id(), ConnectionId::new_unchecked(1), &source)
            .is_ok()
    );
    admission.release(ConnectionId::new_unchecked(1));

    offend(&mut admission, &source, 1, Instant::now());
    assert_eq!(
        admission.admit(peer_id(), ConnectionId::new_unchecked(2), &source),
        Err(Refusal::SourceQuarantined)
    );
    assert!(
        admission
            .admit(peer_id(), ConnectionId::new_unchecked(3), &sibling)
            .is_ok()
    );
}

#[test]
fn offenders_spread_over_time_never_close_an_address() {
    let mut admission = IpAdmission::new(PUBLIC_CONNECTIONS_PER_IP);
    let source = endpoint("/ip4/192.0.2.10/tcp/4001");
    let now = Instant::now();

    offend(&mut admission, &source, SOURCE_OFFENDERS as u64 - 1, now);
    offend(&mut admission, &source, 1, now + SOURCE_WINDOW);

    assert!(
        admission
            .admit(peer_id(), ConnectionId::new_unchecked(1), &source)
            .is_ok()
    );
}

#[test]
fn ipv6_hosts_share_a_single_connection_budget_per_48() {
    let mut admission = IpAdmission::new(1);
    let first = endpoint("/ip6/2001:db8:1234:5678::1/tcp/4001");
    let sibling = endpoint("/ip6/2001:db8:1234:9abc::2/tcp/4001");
    let elsewhere = endpoint("/ip6/2001:db8:1235:5678::1/tcp/4001");

    admission
        .admit(peer_id(), ConnectionId::new_unchecked(1), &first)
        .unwrap();
    assert_eq!(
        admission.admit(peer_id(), ConnectionId::new_unchecked(2), &sibling),
        Err(Refusal::TooManyFromNetwork)
    );
    assert!(
        admission
            .admit(peer_id(), ConnectionId::new_unchecked(3), &elsewhere)
            .is_ok()
    );
}

#[test]
fn a_closed_ipv6_address_leaves_its_neighbours_open() {
    let mut admission = IpAdmission::new(PUBLIC_CONNECTIONS_PER_IP);
    let source = endpoint("/ip6/2001:db8:1234:5678::1/tcp/4001");
    let sibling = endpoint("/ip6/2001:db8:1234:5678::2/tcp/4001");

    offend(
        &mut admission,
        &source,
        SOURCE_OFFENDERS as u64,
        Instant::now(),
    );

    assert_eq!(
        admission.admit(peer_id(), ConnectionId::new_unchecked(1), &source),
        Err(Refusal::SourceQuarantined)
    );
    assert!(
        admission
            .admit(peer_id(), ConnectionId::new_unchecked(2), &sibling)
            .is_ok()
    );
}

fn retention_peer(index: usize) -> PeerId {
    // Deterministic SHA-256 multihash IDs avoid thousands of key-generation
    // operations. These are local structure fixtures, never network messages.
    let mut bytes = [0_u8; 34];
    bytes[0] = 0x12;
    bytes[1] = 32;
    bytes[26..].copy_from_slice(&u64::try_from(index + 1).unwrap().to_be_bytes());
    PeerId::from_bytes(&bytes).unwrap()
}

fn retention_source(index: usize) -> IpAddr {
    let host = u16::try_from(index).unwrap().to_be_bytes();
    IpAddr::V4(std::net::Ipv4Addr::new(198, 18, host[0], host[1]))
}

#[test]
fn full_peer_quarantine_evicts_the_earliest_deadline_and_reopens_after_expiry() {
    let now = Instant::now() + Duration::from_secs(3_600);
    let mut admission = IpAdmission::new(PUBLIC_CONNECTIONS_PER_IP);
    for index in 0..MAX_QUARANTINED_PEERS {
        admission.record_peer_penalty(
            retention_peer(index),
            now + Duration::from_nanos(index as u64),
        );
    }
    assert_eq!(admission.peer_quarantine.len(), MAX_QUARANTINED_PEERS);
    let refresh_at = now + Duration::from_nanos(MAX_QUARANTINED_PEERS as u64);
    let refreshed_until = admission.record_peer_penalty(retention_peer(0), refresh_at);
    assert_eq!(admission.peer_quarantine.len(), MAX_QUARANTINED_PEERS);
    let replacement = retention_peer(MAX_QUARANTINED_PEERS);
    admission.record_peer_penalty(replacement, refresh_at);
    assert_eq!(admission.peer_quarantine.len(), MAX_QUARANTINED_PEERS);
    assert!(admission.peer_is_quarantined(retention_peer(0), refresh_at));
    assert!(!admission.peer_is_quarantined(retention_peer(1), refresh_at));
    assert!(admission.peer_is_quarantined(replacement, refresh_at));

    let source = endpoint("/ip4/192.0.2.25/tcp/4001");
    assert_eq!(
        admission.admit(replacement, ConnectionId::new_unchecked(10), &source),
        Err(Refusal::PeerQuarantined)
    );
    admission
        .admit(retention_peer(1), ConnectionId::new_unchecked(11), &source)
        .unwrap();
    admission.release(ConnectionId::new_unchecked(11));

    admission.expire_quarantines(refreshed_until - Duration::from_nanos(1));
    assert_eq!(admission.peer_quarantine.len(), 1);
    assert!(
        admission.peer_is_quarantined(retention_peer(0), refreshed_until - Duration::from_nanos(1))
    );
    admission.expire_quarantines(refreshed_until);
    assert!(admission.peer_quarantine.is_empty());
    admission
        .admit(replacement, ConnectionId::new_unchecked(12), &source)
        .unwrap();
    admission.release(ConnectionId::new_unchecked(12));
    admission.record_peer_penalty(replacement, refreshed_until);
    assert_eq!(admission.peer_quarantine.len(), 1);
    assert_eq!(admission.peer_quarantine[&replacement].strikes, 1);
}

#[test]
fn full_source_quarantine_evicts_the_earliest_deadline_and_reopens_after_expiry() {
    let now = Instant::now() + Duration::from_secs(3_600);
    let mut admission = IpAdmission::new(PUBLIC_CONNECTIONS_PER_IP);
    for index in 0..MAX_QUARANTINED_SOURCES {
        admission.record_source_penalty(
            retention_source(index),
            now + QUARANTINE_BASE + Duration::from_nanos(index as u64),
        );
    }
    assert_eq!(admission.source_quarantine.len(), MAX_QUARANTINED_SOURCES);
    let refreshed_until = now + QUARANTINE_BASE + QUARANTINE_BASE;
    admission.record_source_penalty(retention_source(0), refreshed_until);
    // A later, shorter penalty must not accidentally shorten this quarantine.
    admission.record_source_penalty(retention_source(0), now + QUARANTINE_BASE);
    assert_eq!(
        admission.source_quarantine[&retention_source(0)],
        refreshed_until
    );
    let replacement = retention_source(MAX_QUARANTINED_SOURCES);
    admission.record_source_penalty(replacement, now + QUARANTINE_BASE);
    assert_eq!(admission.source_quarantine.len(), MAX_QUARANTINED_SOURCES);
    assert!(!admission.source_is_quarantined(retention_source(1), now));
    assert!(admission.source_is_quarantined(retention_source(0), now));
    assert!(admission.source_is_quarantined(replacement, now));

    let source = endpoint(&format!("/ip4/{replacement}/tcp/4001"));
    let peer = retention_peer(0);
    assert_eq!(
        admission.admit(peer, ConnectionId::new_unchecked(20), &source),
        Err(Refusal::SourceQuarantined)
    );
    admission.expire_quarantines(refreshed_until - Duration::from_nanos(1));
    assert_eq!(admission.source_quarantine.len(), 1);
    admission.expire_quarantines(refreshed_until);
    assert!(admission.source_quarantine.is_empty());
    admission
        .admit(peer, ConnectionId::new_unchecked(21), &source)
        .unwrap();
    admission.release(ConnectionId::new_unchecked(21));
    admission.record_source_penalty(replacement, refreshed_until + QUARANTINE_BASE);
    assert_eq!(admission.source_quarantine.len(), 1);
}

#[test]
fn full_source_offender_table_reclaims_the_oldest_window_and_resets_after_expiry() {
    let now = Instant::now();
    let mut admission = IpAdmission::new(PUBLIC_CONNECTIONS_PER_IP);
    let first_peer = retention_peer(0);
    for index in 0..MAX_QUARANTINED_SOURCES {
        assert!(!admission.record_offender(
            retention_source(index),
            first_peer,
            now + Duration::from_nanos(index as u64)
        ));
    }
    assert_eq!(admission.source_offenders.len(), MAX_QUARANTINED_SOURCES);
    assert!(!admission.record_offender(retention_source(0), first_peer, now));
    assert_eq!(
        admission.source_offenders[&retention_source(0)].peers.len(),
        1
    );
    assert!(!admission.record_offender(retention_source(0), retention_peer(1), now));
    assert!(admission.record_offender(retention_source(0), retention_peer(2), now));

    let inserted_at = now + Duration::from_nanos(MAX_QUARANTINED_SOURCES as u64 + 1);
    assert!(!admission.record_offender(
        retention_source(MAX_QUARANTINED_SOURCES),
        first_peer,
        inserted_at
    ));
    assert_eq!(admission.source_offenders.len(), MAX_QUARANTINED_SOURCES);
    assert!(
        !admission
            .source_offenders
            .contains_key(&retention_source(0))
    );
    assert!(
        admission
            .source_offenders
            .contains_key(&retention_source(1))
    );
    let restored_at = inserted_at + Duration::from_nanos(1);
    assert!(!admission.record_offender(retention_source(0), first_peer, restored_at));
    assert_eq!(admission.source_offenders.len(), MAX_QUARANTINED_SOURCES);
    assert!(
        !admission
            .source_offenders
            .contains_key(&retention_source(1))
    );
    assert_eq!(
        admission.source_offenders[&retention_source(0)].peers,
        vec![first_peer]
    );
    assert_eq!(
        admission.source_offenders[&retention_source(0)].since,
        restored_at
    );

    let expires_at = restored_at + SOURCE_WINDOW;
    admission.expire_quarantines(expires_at - Duration::from_nanos(1));
    assert_eq!(admission.source_offenders.len(), 1);
    admission.expire_quarantines(expires_at);
    assert!(admission.source_offenders.is_empty());
    assert!(!admission.record_offender(retention_source(0), first_peer, expires_at));
    assert_eq!(admission.source_offenders.len(), 1);
    assert_eq!(
        admission.source_offenders[&retention_source(0)].peers.len(),
        1
    );
}
