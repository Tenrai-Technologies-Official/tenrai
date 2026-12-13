use super::*;

#[test]
fn advertisements_exclude_the_requesting_peer() {
    let first = peer_id();
    let second = peer_id();
    let mut peers = PeerBook::new();
    peers
        .insert_pinned(first, node_identity(1), [address(28700)])
        .unwrap();
    peers
        .insert_pinned(second, node_identity(2), [address(28701)])
        .unwrap();
    assert!(peers.observe_authenticated(first, node_identity(1), None, [address(28700)]));
    assert!(peers.observe_authenticated(second, node_identity(2), None, [address(28701)]));

    let advertised = peers.advertisements(first, 16);
    assert_eq!(advertised.len(), 1);
    assert_eq!(advertised[0].peer_id, second);
}

#[test]
fn a_peer_away_for_an_hour_is_no_longer_advertised() {
    let recipient = peer_id();
    let away = peer_id();
    let now = Instant::now();
    let mut peers = PeerBook::new();
    assert!(peers.observe_authenticated(away, node_identity(1), None, [address(28700)]));
    assert!(peers.disconnected_at(away, now));

    assert_eq!(
        peers
            .advertisements_at(recipient, 16, now + Duration::from_secs(60))
            .len(),
        1,
        "a peer that only just left is still worth a try"
    );
    assert!(
        peers
            .advertisements_at(recipient, 16, now + ADVERTISED_ABSENCE)
            .is_empty()
    );
    assert!(
        peers.peers.contains_key(&away),
        "it stays a local dial hint"
    );
}

#[test]
fn unverified_referrals_are_not_advertised_or_merged_into_pins() {
    let pinned = peer_id();
    let referral = peer_id();
    let source = peer_id();
    let mut peers = PeerBook::new();
    peers
        .insert_pinned(pinned, node_identity(1), [address(28700)])
        .unwrap();
    assert!(!peers.observe_referral(source, pinned, node_identity(1), [address(28701)]));
    assert!(peers.observe_referral(source, referral, node_identity(2), [address(28702)]));

    let pinned_record = &peers.peers[&pinned].record;
    assert_eq!(pinned_record.addresses, vec![address(28700)]);
    assert!(peers.advertisements(pinned, 16).is_empty());
}

#[test]
fn advertisements_respect_the_wire_address_limit() {
    let recipient = peer_id();
    let advertised_peer = peer_id();
    let mut peers = PeerBook::new();
    let addresses = (0..8).map(|offset| address(28700 + offset));
    assert!(peers.observe_authenticated(advertised_peer, node_identity(1), None, addresses));

    let advertised = peers.advertisements(recipient, 16);
    assert_eq!(advertised.len(), 1);
    assert_eq!(advertised[0].addresses.len(), MAX_PEER_ADDRESSES);
}

#[test]
fn relayed_addresses_must_end_with_the_authenticated_peer() {
    let target_peer = peer_id();
    let relay_peer = peer_id();
    let other_peer = peer_id();
    let valid: Multiaddr =
        format!("/ip4/192.0.2.1/tcp/28700/p2p/{relay_peer}/p2p-circuit/p2p/{target_peer}")
            .parse()
            .unwrap();
    let mismatched: Multiaddr =
        format!("/ip4/192.0.2.1/tcp/28700/p2p/{relay_peer}/p2p-circuit/p2p/{other_peer}")
            .parse()
            .unwrap();

    assert!(valid_address_for_peer(target_peer, &valid));
    assert!(!valid_address_for_peer(target_peer, &mismatched));
}

#[test]
fn one_peer_cannot_fill_the_referral_book() {
    let source = peer_id();
    let mut peers = PeerBook::new();

    for subnet in 0..MAX_UNAUTHENTICATED_REFERRALS_PER_SOURCE {
        let address: Multiaddr = format!("/ip4/1.1.{subnet}.1/tcp/28700").parse().unwrap();
        assert!(peers.observe_referral(source, peer_id(), node_identity(1), [address]));
    }
    assert!(!referral(source, peer_id(), node_identity(1), &mut peers));
    assert_eq!(peers.unverified_referral_count(source), 64);
}

#[test]
fn one_network_cannot_fill_the_learned_peerbook() {
    let network = NetworkGroup::from_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
    let mut peers = PeerBook::new();

    for index in 0..MAX_LEARNED_PEERS_PER_NETWORK {
        let peer = peer_id();
        let identity = node_identity((index + 1) as u8);
        let address: Multiaddr = format!("/ip4/1.1.1.{}/tcp/28700", index + 1)
            .parse()
            .unwrap();
        assert!(peers.observe_authenticated(peer, identity, Some(network), [address]));
    }

    assert!(!peers.observe_authenticated(
        peer_id(),
        node_identity(99),
        Some(network),
        ["/ip4/1.1.1.99/tcp/28700".parse().unwrap()],
    ));
    assert_eq!(peers.learned_network_count(Some(network)), 16);
}

#[test]
fn referrals_are_bounded_across_sources_from_one_network() {
    let network = NetworkGroup::from_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
    let mut peers = PeerBook::new();
    let sources = [peer_id(), peer_id(), peer_id()];
    for (index, source) in sources.iter().enumerate() {
        assert!(peers.observe_authenticated(
            *source,
            node_identity((index + 1) as u8),
            Some(network),
            [address(28700 + index as u16)],
        ));
    }

    for index in 0..MAX_UNAUTHENTICATED_REFERRALS_PER_NETWORK {
        let source = sources[index % sources.len()];
        let target = peer_id();
        let address: Multiaddr = format!("/ip4/8.8.{index}.1/tcp/28700").parse().unwrap();
        assert!(peers.observe_referral(source, target, node_identity(99), [address]));
    }

    assert!(!peers.observe_referral(
        sources[0],
        peer_id(),
        node_identity(99),
        ["/ip4/9.9.9.9/tcp/28700".parse().unwrap()],
    ));
    assert_eq!(peers.unverified_referral_network_count(network), 128);
}

#[test]
fn selection_keeps_network_diversity_before_filling_remaining_slots() {
    let clustered = NetworkGroup::from_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
    let independent = NetworkGroup::from_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
    let independent_peer = peer_id();
    let mut candidates = (0..16)
        .map(|_| (peer_id(), Some(clustered)))
        .collect::<Vec<_>>();
    candidates.push((independent_peer, Some(independent)));

    let selected = select_network_diverse(candidates, 8);

    assert_eq!(selected.len(), 8);
    assert!(selected.contains(&independent_peer));
}

#[test]
fn unauthenticated_connections_do_not_refresh_a_referral() {
    let source = peer_id();
    let target = peer_id();
    let now = Instant::now();
    let mut peers = PeerBook::new();
    assert!(peers.observe_referral(source, target, node_identity(1), [address(28700)]));
    peers.peers.get_mut(&target).unwrap().last_observed = now;

    assert!(peers.connected(target));
    assert!(peers.disconnected_at(target, now));
    assert!(
        peers
            .due_dials(now + UNAUTHENTICATED_REFERRAL_TTL, MAX_DIALS_PER_TICK)
            .is_empty()
    );
    assert!(!peers.peers.contains_key(&target));
}

#[test]
fn authentication_rebinds_a_referral_to_its_transport_network() {
    let source = peer_id();
    let target = peer_id();
    let actual = NetworkGroup::from_ip(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)));
    let mut peers = PeerBook::new();
    assert!(peers.observe_referral(
        source,
        target,
        node_identity(1),
        ["/ip4/8.8.8.8/tcp/28700".parse().unwrap()],
    ));

    assert!(peers.observe_authenticated(
        target,
        node_identity(2),
        Some(actual),
        ["/ip4/8.8.8.8/tcp/28700".parse().unwrap()],
    ));
    assert_eq!(peers.peers[&target].network_group, Some(actual));
}

/// Dials `peer_id` whenever it is due and fails the dial at once; the wait before each next dial.
fn failed_dial_waits(
    peers: &mut PeerBook,
    peer_id: PeerId,
    start: Instant,
    rounds: usize,
) -> Vec<Duration> {
    let mut now = start;
    let mut waits = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        assert_eq!(peers.due_dials(now, MAX_DIALS_PER_TICK).len(), 1);
        assert!(peers.disconnected_at(peer_id, now));
        let next = peers.peers[&peer_id].next_dial;
        waits.push(next.duration_since(now));
        now = next;
    }
    waits
}

#[test]
fn a_known_peer_is_dialed_every_few_seconds_while_no_connection_is_open() {
    let peer_id = peer_id();
    let now = Instant::now();
    let mut peers = PeerBook::new();
    assert!(peers.observe_authenticated(peer_id, node_identity(1), None, [address(28700)]));
    peers.lost_every_connection();
    assert!(peers.disconnected_at(peer_id, now));

    let start = peers.peers[&peer_id].next_dial;
    let waits = failed_dial_waits(&mut peers, peer_id, start, 12);
    assert!(waits.iter().all(|wait| *wait <= ISOLATED_RETRY));
}

#[test]
fn with_a_connection_open_a_failing_peer_backs_off_further() {
    let peer_id = peer_id();
    let now = Instant::now();
    let mut peers = PeerBook::new();
    assert!(peers.observe_authenticated(peer_id, node_identity(1), None, [address(28700)]));
    peers.regained_a_connection(now);
    assert!(peers.disconnected_at(peer_id, now));

    let start = peers.peers[&peer_id].next_dial;
    let waits = failed_dial_waits(&mut peers, peer_id, start, 12);
    assert!(waits.last().is_some_and(|wait| *wait > ISOLATED_RETRY * 10));
}

#[test]
fn a_regained_connection_dials_known_peers_at_once_but_keeps_quarantine() {
    let (first, second, offender) = (peer_id(), peer_id(), peer_id());
    let now = Instant::now();
    let mut peers = PeerBook::new();
    for (peer, marker) in [(first, 1_u8), (second, 2), (offender, 3)] {
        assert!(peers.observe_authenticated(
            peer,
            node_identity(marker),
            None,
            [address(28700 + u16::from(marker))]
        ));
    }
    peers.regained_a_connection(now);
    for peer in [first, second] {
        assert!(peers.disconnected_at(peer, now));
        let entry = peers.peers.get_mut(&peer).unwrap();
        entry.failures = 9;
        entry.next_dial = now + Duration::from_secs(3_000);
    }
    assert!(peers.penalize_at(offender, now));
    assert!(peers.due_dials(now, MAX_DIALS_PER_TICK).is_empty());

    peers.lost_every_connection();
    peers.regained_a_connection(now);
    let due = peers
        .due_dials(now, MAX_DIALS_PER_TICK)
        .into_iter()
        .map(|record| record.peer_id)
        .collect::<BTreeSet<_>>();
    assert_eq!(due, BTreeSet::from([first, second]));
}
