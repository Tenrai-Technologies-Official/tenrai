use super::*;

fn hint(text: &str) -> RelayHint {
    RelayHint {
        peer: PeerId::random(),
        identity: NodeIdentityId::from_bytes([3; 32]),
        address: text.parse().unwrap(),
    }
}

fn reserve(relays: &mut Relays, hint: &RelayHint) {
    relays.reservations.insert(
        ListenerId::next(),
        Reservation {
            relay: hint.peer,
            identity: hint.identity,
            network: network(&hint.address),
            circuits: Vec::new(),
        },
    );
}

#[test]
fn a_second_relay_comes_from_another_network() {
    let local = PeerId::random();
    let now = Instant::now();
    let first = hint("/ip4/203.0.113.10/tcp/28700");
    let same_network = hint("/ip4/203.0.200.11/tcp/28700");
    let other_network = hint("/ip4/198.51.100.12/tcp/28700");
    let mut relays = Relays::default();
    reserve(&mut relays, &first);

    let hints = [first.clone(), same_network.clone(), other_network.clone()];
    assert_eq!(
        relays.next_relay(&hints, &local, now).map(|hint| hint.peer),
        Some(other_network.peer)
    );

    let crowded = [first, same_network.clone()];
    assert_eq!(
        relays
            .next_relay(&crowded, &local, now)
            .map(|hint| hint.peer),
        Some(same_network.peer),
        "one network is still better than one relay"
    );
}

#[test]
fn a_failed_relay_waits_longer_each_time() {
    let relay = hint("/ip4/203.0.113.13/tcp/28700");
    let local = PeerId::random();
    let now = Instant::now();
    let mut relays = Relays::default();

    relays.failed(relay.peer, now);
    assert!(
        relays
            .next_relay(std::slice::from_ref(&relay), &local, now)
            .is_none()
    );
    let first_wait = relays.failures[&relay.peer].retry_at - now;
    relays.failed(relay.peer, now);
    let second_wait = relays.failures[&relay.peer].retry_at - now;

    assert_eq!(first_wait, RETRY_BASE);
    assert_eq!(second_wait, 2 * RETRY_BASE);
    for _ in 0..10 {
        relays.failed(relay.peer, now);
    }
    assert_eq!(relays.failures[&relay.peer].retry_at - now, RETRY_MAX);
}

#[test]
fn a_circuit_in_a_record_carries_no_local_peer() {
    let relay = PeerId::random();
    let local = PeerId::random();
    let listened: Multiaddr =
        format!("/ip4/203.0.113.14/tcp/28700/p2p/{relay}/p2p-circuit/p2p/{local}")
            .parse()
            .unwrap();

    assert_eq!(
        without_local_peer(&listened).to_string(),
        format!("/ip4/203.0.113.14/tcp/28700/p2p/{relay}/p2p-circuit")
    );
}

#[test]
fn the_gate_knows_picked_relays_by_identity_and_named_ones_by_peer_only() {
    let picked = hint("/ip4/203.0.113.15/tcp/28700");
    let named = PeerId::random();
    let mut relays = Relays::default();
    relays.know_hints(std::slice::from_ref(&picked));
    relays.set_named([named].into_iter().collect());

    let entries = relays.gate_entries();

    assert_eq!(entries[&picked.peer], Some(picked.identity));
    assert_eq!(entries[&named], None);
    assert!(relays.is_relay(&named) && relays.is_relay(&picked.peer));
}

/// Listening fails immediately without opening sockets, through the real maintenance path.
fn unavailable_swarm() -> Swarm<Behaviour> {
    use crate::p2p::{
        availability::AvailabilityWireLimits, consensus::ConsensusWireLimits, metrics::SwarmMetrics,
    };
    use libp2p::{
        core::{Transport as _, muxing::StreamMuxerBox, transport::dummy::DummyTransport},
        identity::Keypair,
        relay,
        swarm::Config,
    };
    use tenrai_primitives::Hash384;

    let peer = PeerId::from(Keypair::generate_ed25519().public());
    let (_, relay_client) = relay::client::new(peer);
    let profile = crate::p2p::load_fixture::profile_for(tenrai_traidag::Network::Mainnet);
    let behaviour = Behaviour::new(
        Hash384([4; 48]),
        ConsensusWireLimits::for_rules(profile.into()),
        AvailabilityWireLimits::for_rules(profile.into()),
        SwarmMetrics::new(),
        super::super::behaviour::BehaviourConfig::validator_overlay(),
        relay_client,
        false,
    );
    Swarm::new(
        DummyTransport::<(PeerId, StreamMuxerBox)>::new().boxed(),
        behaviour,
        peer,
        Config::with_tokio_executor(),
    )
}

#[test]
fn relay_reservation_retries_keep_their_backoff_across_maintenance() {
    let mut swarm = unavailable_swarm();
    let local = *swarm.local_peer_id();
    let relay = hint("/ip4/203.0.113.16/tcp/28700");
    let hints = std::slice::from_ref(&relay);
    let mut relays = Relays::default();
    let mut now = Instant::now();

    for (index, seconds) in [30, 60, 120, 240, 480, 600, 600, 600, 600, 600]
        .into_iter()
        .enumerate()
    {
        let attempt = u32::try_from(index + 1).unwrap();
        assert!(!relays.maintain(&mut swarm, hints, &local, now));
        let wait = Duration::from_secs(seconds);
        assert_eq!(relays.failures.len(), 1);
        assert_eq!(relays.failures[&relay.peer].count, attempt.min(8));
        let retry_at = relays.failures[&relay.peer].retry_at;
        assert_eq!(retry_at, now + wait);

        assert!(!relays.maintain(
            &mut swarm,
            hints,
            &local,
            retry_at - Duration::from_nanos(1),
        ));
        assert_eq!(relays.failures[&relay.peer].retry_at, retry_at);
        assert_eq!(relays.failures[&relay.peer].count, attempt.min(8));
        now = retry_at;
    }
}

#[test]
fn relay_backoff_keeps_only_current_hints_and_active_reservations() {
    let mut swarm = unavailable_swarm();
    let local = *swarm.local_peer_id();
    let active = hint("/ip4/198.51.100.17/tcp/28700");
    let mut relays = Relays::default();
    let now = Instant::now();
    reserve(&mut relays, &active);
    relays.failed(active.peer, now);
    let listener = *relays.reservations.keys().next().unwrap();

    for _ in 0..64 {
        let current = hint("/ip4/203.0.113.18/tcp/28700");
        assert!(!relays.maintain(&mut swarm, std::slice::from_ref(&current), &local, now));
        assert_eq!(relays.failures.len(), 2);
        assert!(relays.failures.contains_key(&active.peer));
        assert!(relays.failures.contains_key(&current.peer));
    }
    assert!(!relays.maintain(&mut swarm, &[], &local, now));
    assert_eq!(relays.failures.len(), 1);
    assert!(relays.failures.contains_key(&active.peer));
    assert!(relays.closed(listener, now));
    assert!(!relays.maintain(&mut swarm, &[], &local, now));
    assert!(relays.failures.is_empty());
}

#[test]
fn a_confirmed_relay_reservation_resets_the_retry_history() {
    let relay = hint("/ip4/203.0.113.19/tcp/28700");
    let local = PeerId::random();
    let mut relays = Relays::default();
    let now = Instant::now();
    relays.failed(relay.peer, now);
    relays.failed(relay.peer, now);
    assert_eq!(relays.failures[&relay.peer].count, 2);
    reserve(&mut relays, &relay);
    let listener = *relays.reservations.keys().next().unwrap();
    let address = relay
        .address
        .clone()
        .with(Protocol::P2p(relay.peer))
        .with(Protocol::P2pCircuit)
        .with(Protocol::P2p(local));
    assert!(relays.listening(listener, &address));
    assert!(!relays.failures.contains_key(&relay.peer));
    assert!(relays.closed(listener, now));
    assert_eq!(relays.failures[&relay.peer].count, 1);
    assert_eq!(relays.failures[&relay.peer].retry_at, now + RETRY_BASE);
}
