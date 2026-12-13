use super::*;

pub(super) fn archive_storage() -> StorageCapability {
    StorageCapability {
        mode: StorageMode::Archive,
        prune_days: None,
        archive_capable: true,
    }
}

pub(super) fn pruned_storage(days: u16) -> StorageCapability {
    StorageCapability {
        mode: StorageMode::Pruned,
        prune_days: Some(days),
        archive_capable: false,
    }
}

#[test]
fn pinned_peers_are_deduplicated_and_due_immediately() {
    let peer_id = peer_id();
    let address = address(28700);
    let mut peers = PeerBook::new();
    peers
        .insert_pinned(peer_id, node_identity(1), [address.clone(), address])
        .unwrap();

    let due = peers.due_dials(Instant::now(), MAX_DIALS_PER_TICK);
    assert_eq!(due.len(), 1);
    assert!(due[0].pinned);
    assert_eq!(due[0].addresses.len(), 1);
}

#[test]
fn explicit_sync_peer_dials_before_seed_and_authenticated_learned_peers() {
    let preferred = peer_id();
    let seed = peer_id();
    let learned = peer_id();
    let mut peers = PeerBook::new();
    peers
        .insert_pinned(seed, node_identity(1), [address(28700)])
        .unwrap();
    peers
        .insert_preferred_pinned(preferred, node_identity(2), [address(28701)])
        .unwrap();
    assert!(peers.observe_authenticated(seed, node_identity(1), None, [address(28700)]));
    assert!(peers.observe_authenticated(preferred, node_identity(2), None, [address(28701)]));
    assert!(peers.observe_authenticated(learned, node_identity(3), None, [address(28702)]));
    let now = Instant::now();
    assert!(peers.disconnected_at(seed, now));
    assert!(peers.disconnected_at(preferred, now));
    assert!(peers.disconnected_at(learned, now));
    let retry_at = peers
        .peers
        .values()
        .map(|entry| entry.next_dial)
        .max()
        .unwrap();

    let due = peers.due_dials(retry_at, MAX_DIALS_PER_TICK);
    assert_eq!(due.len(), 3);
    assert_eq!(due[0].peer_id, preferred);
    assert_eq!(due[1].peer_id, seed);
    assert_eq!(due[2].peer_id, learned);
}

#[test]
fn snapshot_recovery_sources_keep_pins_ahead_of_history_hints() {
    let preferred = peer_id();
    let seed = peer_id();
    let archive_new = peer_id();
    let archive_old = peer_id();
    let pruned_near = peer_id();
    let pruned_far = peer_id();
    let without_identity = peer_id();
    let observed_at = persistence::unix_seconds().unwrap();
    let mut peers = PeerBook::new();

    peers
        .insert_pinned(seed, node_identity(1), [address(28700)])
        .unwrap();
    peers
        .insert_preferred_pinned(preferred, node_identity(2), [address(28701)])
        .unwrap();
    assert!(peers.restore_persisted(
        archive_old,
        Some(node_identity(3)),
        [address(28702)],
        observed_at,
        HistoryCapability::new(100, 0, archive_storage(), observed_at.saturating_sub(1)),
    ));
    assert!(peers.restore_persisted(
        archive_new,
        Some(node_identity(4)),
        [address(28703)],
        observed_at,
        HistoryCapability::new(200, 0, archive_storage(), observed_at),
    ));
    assert!(peers.restore_persisted(
        pruned_near,
        Some(node_identity(5)),
        [address(28704)],
        observed_at,
        HistoryCapability::new(500, 100, pruned_storage(2), observed_at),
    ));
    assert!(peers.restore_persisted(
        pruned_far,
        Some(node_identity(6)),
        [address(28705)],
        observed_at,
        HistoryCapability::new(900, 300, pruned_storage(3), observed_at),
    ));
    assert!(peers.restore_persisted(without_identity, None, [address(28706)], observed_at, None));

    // Within a kind the newer tip goes first: it serves the newer packages.
    let sources = peers.snapshot_recovery_records();
    assert_eq!(
        sources
            .iter()
            .map(|record| record.peer_id)
            .collect::<Vec<_>>(),
        vec![
            preferred,
            seed,
            archive_new,
            archive_old,
            pruned_far,
            pruned_near,
        ]
    );
    assert!(sources.iter().all(|record| record.node_identity.is_some()));
}

#[test]
fn snapshot_recovery_sources_deduplicate_bindings_and_addresses() {
    let preferred = peer_id();
    let seed = peer_id();
    let duplicate_identity = peer_id();
    let shared_address = peer_id();
    let referral = peer_id();
    let observed_at = persistence::unix_seconds().unwrap();
    let mut peers = PeerBook::new();

    peers
        .insert_preferred_pinned(preferred, node_identity(1), [address(28700)])
        .unwrap();
    peers
        .insert_pinned(seed, node_identity(2), [address(28701)])
        .unwrap();
    assert!(peers.restore_persisted(
        duplicate_identity,
        Some(node_identity(2)),
        [address(28702)],
        observed_at,
        None,
    ));
    assert!(peers.restore_persisted(
        shared_address,
        Some(node_identity(3)),
        [address(28701), address(28703)],
        observed_at,
        None,
    ));
    assert!(peers.observe_referral(preferred, referral, node_identity(4), [address(28704)],));

    let sources = peers.snapshot_recovery_records();
    assert_eq!(
        sources
            .iter()
            .map(|record| record.peer_id)
            .collect::<Vec<_>>(),
        vec![preferred, seed, shared_address]
    );
    assert_eq!(sources[2].addresses, vec![address(28703)]);
}

#[test]
fn snapshot_recovery_sources_are_bounded() {
    let observed_at = persistence::unix_seconds().unwrap();
    let mut peers = PeerBook::new();

    for index in 0..=MAX_SNAPSHOT_RECOVERY_SOURCES {
        let peer = peer_id();
        let address: Multiaddr = format!("/ip4/1.1.{}.1/tcp/28700", index + 1)
            .parse()
            .unwrap();
        assert!(peers.restore_persisted(
            peer,
            Some(node_identity((index + 1) as u8)),
            [address],
            observed_at,
            None,
        ));
    }

    assert_eq!(
        peers.snapshot_recovery_records().len(),
        MAX_SNAPSHOT_RECOVERY_SOURCES
    );
}

#[test]
fn unusable_addresses_are_never_stored() {
    let peer_id = peer_id();
    let mut peers = PeerBook::new();
    let unspecified: Multiaddr = "/ip4/0.0.0.0/tcp/28700".parse().unwrap();
    let zero_port: Multiaddr = "/ip4/192.0.2.1/tcp/0".parse().unwrap();

    assert_eq!(
        peers.insert_pinned(peer_id, node_identity(1), [unspecified]),
        Err(PeerBookError::NoUsableAddress)
    );
    assert!(!peers.observe_authenticated(peer_id, node_identity(1), None, [zero_port]));
    assert!(peers.peers.is_empty());
}

#[test]
fn authenticated_candidates_back_off_after_disconnect() {
    let peer_id = peer_id();
    let now = Instant::now();
    let mut peers = PeerBook::new();
    assert!(peers.observe_authenticated(peer_id, node_identity(1), None, [address(28700)]));
    assert!(peers.due_dials(now, MAX_DIALS_PER_TICK).is_empty());

    assert!(peers.disconnected_at(peer_id, now));
    let retry_delay = peers.peers[&peer_id]
        .next_dial
        .checked_duration_since(now)
        .unwrap();
    assert!((RETRY_BASE / 2..=RETRY_BASE).contains(&retry_delay));
    assert!(
        peers
            .due_dials(
                now + retry_delay - Duration::from_millis(1),
                MAX_DIALS_PER_TICK
            )
            .is_empty()
    );
    assert_eq!(
        peers.due_dials(now + retry_delay, MAX_DIALS_PER_TICK).len(),
        1
    );
}

#[test]
fn retry_jitter_is_local_deterministic_and_bounded() {
    let peer_id = peer_id();
    let first = RetryJitter::with_seed(0x11a2_b3c4_d5e6_f708);
    let same_seed = RetryJitter::with_seed(0x11a2_b3c4_d5e6_f708);
    let other_seed = RetryJitter::with_seed(0x8877_6655_4433_2211);

    let delay = first.delay(peer_id, 1, 1);
    assert_eq!(delay, same_seed.delay(peer_id, 1, 1));
    assert!((RETRY_BASE / 2..=RETRY_BASE).contains(&delay));
    assert_ne!(
        first.sample(peer_id, 1, 1),
        other_seed.sample(peer_id, 1, 1)
    );

    let capped = first.delay(peer_id, u8::MAX, u64::MAX);
    assert!((RETRY_MAX / 2..=RETRY_MAX).contains(&capped));
}

#[test]
fn timed_out_dials_use_the_same_bounded_jitter() {
    let peer_id = peer_id();
    let mut peers = PeerBook::new();
    peers
        .insert_pinned(peer_id, node_identity(1), [address(28700)])
        .unwrap();
    let now = Instant::now();
    assert_eq!(peers.due_dials(now, MAX_DIALS_PER_TICK).len(), 1);

    assert!(
        peers
            .due_dials(now + DIAL_ATTEMPT_TIMEOUT, MAX_DIALS_PER_TICK)
            .is_empty()
    );
    let retry_delay = peers.peers[&peer_id]
        .next_dial
        .checked_duration_since(now + DIAL_ATTEMPT_TIMEOUT)
        .unwrap();
    assert!((RETRY_BASE / 2..=RETRY_BASE).contains(&retry_delay));
}

#[test]
fn protocol_violations_quarantine_known_peers() {
    let peer_id = peer_id();
    let now = Instant::now();
    let mut peers = PeerBook::new();
    assert!(peers.observe_authenticated(peer_id, node_identity(1), None, [address(28700)]));

    assert!(peers.penalize_at(peer_id, now));
    assert!(
        peers
            .due_dials(
                now + MISCONDUCT_RETRY_BASE - Duration::from_millis(1),
                MAX_DIALS_PER_TICK
            )
            .is_empty()
    );
    assert_eq!(
        peers
            .due_dials(now + MISCONDUCT_RETRY_BASE, MAX_DIALS_PER_TICK)
            .len(),
        1
    );

    assert!(peers.penalize_at(peer_id, now + MISCONDUCT_RETRY_BASE));
    assert!(
        peers
            .due_dials(
                now + MISCONDUCT_RETRY_BASE * 2 - Duration::from_millis(1),
                MAX_DIALS_PER_TICK
            )
            .is_empty()
    );
}

#[test]
fn stale_unverified_referrals_are_removed_before_dialing() {
    let referral = peer_id();
    let source = peer_id();
    let now = Instant::now();
    let mut peers = PeerBook::new();
    assert!(peers.observe_referral(source, referral, node_identity(1), [address(28700)]));
    peers.peers.get_mut(&referral).unwrap().last_observed = now;

    assert!(
        peers
            .due_dials(now + UNAUTHENTICATED_REFERRAL_TTL, MAX_DIALS_PER_TICK)
            .is_empty()
    );
    assert!(!peers.peers.contains_key(&referral));
}

#[test]
fn transport_connection_does_not_clear_a_peer_penalty() {
    let referral = peer_id();
    let source = peer_id();
    let mut peers = PeerBook::new();
    let identity = node_identity(1);
    assert!(peers.observe_referral(source, referral, identity, [address(28700)]));
    peers.peers.get_mut(&referral).unwrap().failures = 3;

    assert!(peers.connected(referral));
    assert_eq!(peers.peers[&referral].failures, 3);

    assert!(peers.observe_authenticated(referral, identity, None, [address(28700)]));
    assert_eq!(peers.peers[&referral].failures, 0);
}

#[test]
fn referrals_are_dial_candidates_without_being_marked_connected() {
    let referral = peer_id();
    let source = peer_id();
    let mut peers = PeerBook::new();

    assert!(peers.observe_referral(source, referral, node_identity(1), [address(28700)]));
    let due = peers.due_dials(Instant::now(), MAX_DIALS_PER_TICK);
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].peer_id, referral);
    assert!(!due[0].pinned);
}

#[test]
fn restored_peers_are_dial_hints_until_they_authenticate_again() {
    let restored = peer_id();
    let claimed = node_identity(1);
    let authenticated = node_identity(2);
    let mut peers = PeerBook::new();

    assert!(peers.restore_persisted(
        restored,
        Some(claimed),
        [address(28700)],
        persistence::unix_seconds().unwrap_or(0),
        None,
    ));
    assert!(peers.accepts_node_identity(restored, authenticated));
    assert!(peers.advertisements(peer_id(), 16).is_empty());
    assert!(peers.observe_authenticated(restored, authenticated, None, [address(28700)]));
    assert!(!peers.accepts_node_identity(restored, claimed));
}

#[test]
fn restored_hints_keep_the_peer_address_binding() {
    let peer = peer_id();
    let other = peer_id();
    let mismatched: Multiaddr = format!("/ip4/1.1.1.1/tcp/28700/p2p/{other}")
        .parse()
        .unwrap();
    let mut peers = PeerBook::new();

    assert!(!peers.restore_persisted(
        peer,
        None,
        [mismatched],
        persistence::unix_seconds().unwrap_or(0),
        None,
    ));
}

#[test]
fn history_capabilities_require_the_authenticated_binding() {
    let peer = peer_id();
    let identity = node_identity(1);
    let capability = HistoryCapability::new(
        100,
        0,
        archive_storage(),
        persistence::unix_seconds().unwrap_or_default(),
    )
    .unwrap();
    let mut peers = PeerBook::new();
    peers
        .insert_pinned(peer, identity, [address(28700)])
        .unwrap();

    assert!(!peers.observe_history_capability(peer, identity, capability));
    assert!(peers.observe_authenticated(peer, identity, None, [address(28700)]));
    assert!(!peers.observe_history_capability(peer, node_identity(2), capability));
    assert!(peers.observe_history_capability(peer, identity, capability));
    assert_eq!(peers.peers[&peer].history, Some(capability));
}

#[test]
fn fresh_history_capabilities_prefer_archive_dial_hints() {
    let archive = peer_id();
    let pruned = peer_id();
    let now = Instant::now();
    let observed_at = persistence::unix_seconds().unwrap_or_default();
    let mut peers = PeerBook::new();

    assert!(peers.observe_authenticated(archive, node_identity(1), None, [address(28700)]));
    assert!(peers.observe_authenticated(pruned, node_identity(2), None, [address(28701)]));
    assert!(peers.observe_history_capability(
        archive,
        node_identity(1),
        HistoryCapability::new(100, 0, archive_storage(), observed_at).unwrap(),
    ));
    assert!(peers.observe_history_capability(
        pruned,
        node_identity(2),
        HistoryCapability::new(200, 150, pruned_storage(2), observed_at).unwrap(),
    ));
    assert!(peers.disconnected_at(archive, now));
    assert!(peers.disconnected_at(pruned, now));
    peers.peers.get_mut(&archive).unwrap().next_dial = now;
    peers.peers.get_mut(&pruned).unwrap().next_dial = now;

    let due = peers.due_dials(now, MAX_DIALS_PER_TICK);
    assert_eq!(due.first().map(|record| record.peer_id), Some(archive));
}

#[test]
fn expired_history_capabilities_are_not_reused() {
    let peer = peer_id();
    let identity = node_identity(1);
    let mut peers = PeerBook::new();

    assert!(peers.observe_authenticated(peer, identity, None, [address(28700)]));
    peers.peers.get_mut(&peer).unwrap().history =
        HistoryCapability::new(100, 0, archive_storage(), 0);

    assert!(
        peers
            .due_dials(Instant::now(), MAX_DIALS_PER_TICK)
            .is_empty()
    );
    assert!(peers.peers[&peer].history.is_none());
}

#[test]
fn history_capabilities_are_not_relayed_in_peer_advertisements() {
    let peer = peer_id();
    let identity = node_identity(1);
    let observed_at = persistence::unix_seconds().unwrap_or_default();
    let mut peers = PeerBook::new();

    assert!(peers.observe_authenticated(peer, identity, None, [address(28700)]));
    assert!(peers.observe_history_capability(
        peer,
        identity,
        HistoryCapability::new(100, 0, archive_storage(), observed_at).unwrap(),
    ));

    assert_eq!(
        peers.advertisements(peer_id(), 1),
        vec![PeerRecord {
            peer_id: peer,
            node_identity: Some(identity),
            addresses: vec![address(28700)],
            pinned: false,
        }]
    );
}

#[test]
fn public_peerbook_rejects_private_referrals() {
    let referral = peer_id();
    let source = peer_id();
    let private: Multiaddr = "/ip4/192.168.1.10/tcp/28700".parse().unwrap();
    let mut public = PeerBook::new();
    let mut isolated = PeerBook::with_private_discovery(true);

    assert!(!public.observe_referral(source, referral, node_identity(1), [private.clone()]));
    assert!(isolated.observe_referral(source, referral, node_identity(1), [private]));
}

#[test]
fn referral_identity_claims_do_not_poison_authentication() {
    let known = peer_id();
    let target = peer_id();
    let source = peer_id();
    let claimed = node_identity(1);
    let authenticated = node_identity(2);
    let mut peers = PeerBook::new();

    assert!(peers.observe_authenticated(known, claimed, None, [address(28700)]));
    assert!(peers.observe_referral(source, target, claimed, [address(28701)]));
    assert!(peers.accepts_node_identity(target, authenticated));
    assert!(peers.observe_authenticated(target, authenticated, None, [address(28701)]));
    assert_eq!(
        peers.peers[&target].record.node_identity,
        Some(authenticated)
    );
    assert!(!peers.accepts_node_identity(target, claimed));
}

#[test]
fn pinned_node_identity_cannot_change() {
    let peer_id = peer_id();
    let mut peers = PeerBook::new();
    peers
        .insert_pinned(peer_id, node_identity(1), [address(28700)])
        .unwrap();

    assert!(peers.accepts_node_identity(peer_id, node_identity(1)));
    assert!(!peers.accepts_node_identity(peer_id, node_identity(2)));
    assert!(!peers.observe_authenticated(peer_id, node_identity(2), None, [address(28701)]));
    assert_eq!(peers.peers[&peer_id].record.addresses, vec![address(28700)]);
}

#[test]
fn authenticated_node_identity_cannot_change() {
    let peer_id = peer_id();
    let mut peers = PeerBook::new();
    assert!(peers.observe_authenticated(peer_id, node_identity(1), None, [address(28700)]));

    assert!(!peers.accepts_node_identity(peer_id, node_identity(2)));
    assert!(!peers.observe_authenticated(peer_id, node_identity(2), None, [address(28701)]));
    assert_eq!(
        peers.peers[&peer_id].record.node_identity,
        Some(node_identity(1))
    );
}

#[test]
fn only_free_slots_start_dial_timers() {
    let mut peers = PeerBook::new();
    for i in 1..=12 {
        peers
            .insert_pinned(peer_id(), node_identity(i), [address(28700 + u16::from(i))])
            .unwrap();
    }
    let now = Instant::now();
    assert!(peers.due_dials(now, 0).is_empty());
    assert_eq!(peers.due_dials(now, 3).len(), 3);
    assert_eq!(peers.due_dials(now, 16).len(), MAX_DIALS_PER_TICK);
    assert_eq!(peers.due_dials(now, 1).len(), 1);
    assert!(peers.due_dials(now, 1).is_empty());
}
