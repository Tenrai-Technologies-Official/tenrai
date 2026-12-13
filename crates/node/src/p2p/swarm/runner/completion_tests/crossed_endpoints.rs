use super::*;

fn crossed_endpoint(outbound: bool) -> ConnectedPoint {
    if outbound {
        ConnectedPoint::Dialer {
            address: "/ip4/127.0.0.1/tcp/28701".parse().unwrap(),
            role_override: libp2p::core::Endpoint::Dialer,
            port_use: libp2p::core::transport::PortUse::Reuse,
        }
    } else {
        ConnectedPoint::Listener {
            local_addr: "/ip4/127.0.0.1/tcp/28700".parse().unwrap(),
            send_back_addr: "/ip4/127.0.0.1/tcp/28702".parse().unwrap(),
        }
    }
}

fn establish_crossed_link(
    fixture: &Fixture,
    swarm: &mut Swarm<Behaviour>,
    runner: &mut RunnerState,
    peer: PeerId,
    connection: ConnectionId,
    outbound: bool,
    established: u32,
) {
    handle_swarm_event(
        &fixture.node,
        swarm,
        runner,
        "test",
        &queues(),
        SwarmEvent::ConnectionEstablished {
            peer_id: peer,
            connection_id: connection,
            endpoint: crossed_endpoint(outbound),
            num_established: established.try_into().unwrap(),
            concurrent_dial_errors: None,
            established_in: Duration::ZERO,
        },
    );
}

#[test]
fn a_late_hello_on_a_crossed_duplicate_keeps_the_selected_connection() {
    use crate::p2p::handshake::IdentityGate;

    let _fixture_lock = ENGINE_FIXTURE_LOCK.lock().unwrap();
    let fixture = Fixture::new("runner-late-crossed-hello");
    let mut keys = [Keypair::generate_ed25519(), Keypair::generate_ed25519()];
    keys.sort_by_key(|key| PeerId::from(key.public()));
    for local_index in 0..2 {
        for first_outbound in [false, true] {
            let mut swarm = swarm_with_key(&fixture.node, keys[local_index].clone());
            let local = *swarm.local_peer_id();
            let peer = PeerId::from(keys[1 - local_index].public());
            let mut runner = state(&fixture.node, &fixture.path, local);
            runner.admission = IpAdmission::new(4);
            let identity = NodeIdentityId::from_bytes([0x41; 32]);
            assert!(runner.gate.admit(peer, identity));
            let first = ConnectionId::new_unchecked(101);
            let second = ConnectionId::new_unchecked(102);
            establish_crossed_link(
                &fixture,
                &mut swarm,
                &mut runner,
                peer,
                first,
                first_outbound,
                1,
            );
            establish_crossed_link(
                &fixture,
                &mut swarm,
                &mut runner,
                peer,
                second,
                !first_outbound,
                2,
            );
            let (winner, loser) = if first_outbound == (local < peer) {
                (first, second)
            } else {
                (second, first)
            };
            let selected = runner.sessions.get(&peer).unwrap();
            assert_eq!(selected.connection(), Some(winner));
            assert_eq!(selected.node_identity(), Some(identity));
            let generation = selected.generation();
            let next_generation = runner.next_session_generation;
            let retired = runner.retired_connections.clone();
            let held = runner.adoptable.contains_key(&loser);

            // This is the Hello-triggered adoption path after both establishment events,
            // including the held inbound loser that used to retire the live winner.
            adopt_duplicate(&fixture.node, &mut swarm, &mut runner, peer, loser);

            let selected = runner.sessions.get(&peer).unwrap();
            assert_eq!(selected.connection(), Some(winner));
            assert_eq!(selected.generation(), generation);
            assert_eq!(selected.node_identity(), Some(identity));
            assert!(selected.node_authenticated());
            assert_eq!(runner.next_session_generation, next_generation);
            assert_eq!(runner.retired_connections, retired);
            assert_eq!(runner.adoptable.contains_key(&loser), held);
            assert!(!runner.was_retired(winner));

            handle_swarm_event(
                &fixture.node,
                &mut swarm,
                &mut runner,
                "test",
                &queues(),
                SwarmEvent::ConnectionClosed {
                    peer_id: peer,
                    connection_id: loser,
                    endpoint: crossed_endpoint(!(local < peer)),
                    num_established: 1,
                    cause: None,
                },
            );
            let selected = runner.sessions.get(&peer).unwrap();
            assert_eq!(selected.connection(), Some(winner));
            assert_eq!(selected.generation(), generation);
            assert!(selected.node_authenticated());
        }
    }
    fixture.close();
}

#[test]
fn a_held_duplicate_can_take_over_after_the_selected_connection_closes() {
    use crate::p2p::handshake::IdentityGate;

    let _fixture_lock = ENGINE_FIXTURE_LOCK.lock().unwrap();
    let fixture = Fixture::new("runner-crossed-fallback");
    let mut keys = [Keypair::generate_ed25519(), Keypair::generate_ed25519()];
    keys.sort_by_key(|key| PeerId::from(key.public()));
    let mut swarm = swarm_with_key(&fixture.node, keys[0].clone());
    let local = *swarm.local_peer_id();
    let peer = PeerId::from(keys[1].public());
    let mut runner = state(&fixture.node, &fixture.path, local);
    runner.admission = IpAdmission::new(4);
    let identity = NodeIdentityId::from_bytes([0x42; 32]);
    assert!(runner.gate.admit(peer, identity));
    let winner = ConnectionId::new_unchecked(201);
    let held = ConnectionId::new_unchecked(202);
    establish_crossed_link(&fixture, &mut swarm, &mut runner, peer, winner, true, 1);
    establish_crossed_link(&fixture, &mut swarm, &mut runner, peer, held, false, 2);
    assert!(runner.adoptable.contains_key(&held));
    let generation = runner.sessions.get(&peer).unwrap().generation();

    handle_swarm_event(
        &fixture.node,
        &mut swarm,
        &mut runner,
        "test",
        &queues(),
        SwarmEvent::ConnectionClosed {
            peer_id: peer,
            connection_id: winner,
            endpoint: crossed_endpoint(true),
            num_established: 1,
            cause: None,
        },
    );
    assert!(!runner.sessions.contains_key(&peer));
    assert!(runner.adoptable.contains_key(&held));

    adopt_duplicate(&fixture.node, &mut swarm, &mut runner, peer, held);

    let replacement = runner.sessions.get(&peer).unwrap();
    assert_eq!(replacement.connection(), Some(held));
    assert!(replacement.generation() > generation);
    assert_eq!(replacement.node_identity(), Some(identity));
    assert!(replacement.node_authenticated());
    assert!(!runner.adoptable.contains_key(&held));
    assert!(!runner.was_retired(held));
    fixture.close();
}

#[test]
fn a_failed_pending_dial_keeps_the_inbound_session_and_discovery_until_its_last_close() {
    use crate::p2p::handshake::IdentityGate;

    let _fixture_lock = ENGINE_FIXTURE_LOCK.lock().unwrap();
    let fixture = Fixture::new("runner-pending-dial-after-inbound");
    let mut swarm = swarm(&fixture.node);
    let local = *swarm.local_peer_id();
    let peer = PeerId::random();
    let mut runner = state(&fixture.node, &fixture.path, local);
    runner.admission = IpAdmission::new(4);
    let identity = NodeIdentityId::from_bytes([0x43; 32]);
    assert!(runner.gate.admit(peer, identity));
    let inbound = ConnectionId::new_unchecked(301);
    let pending = ConnectionId::new_unchecked(302);
    establish_crossed_link(&fixture, &mut swarm, &mut runner, peer, inbound, false, 1);
    let selected = runner.sessions.get(&peer).unwrap();
    assert_eq!(selected.connection(), Some(inbound));
    assert_eq!(selected.node_identity(), Some(identity));
    assert!(selected.node_authenticated());
    let generation = selected.generation();
    let advertised: libp2p::Multiaddr = "/ip4/203.0.113.35/tcp/28701".parse().unwrap();
    runner
        .discovery
        .observe_identify(peer, [advertised.clone()]);
    let connected = runner.discovery.connection_state_for_test(peer);
    assert_eq!(connected, (true, Some(vec![advertised]), false));

    handle_swarm_event(
        &fixture.node,
        &mut swarm,
        &mut runner,
        "test",
        &queues(),
        SwarmEvent::OutgoingConnectionError {
            connection_id: pending,
            peer_id: Some(peer),
            error: libp2p::swarm::DialError::Aborted,
        },
    );
    let selected = runner.sessions.get(&peer).unwrap();
    assert_eq!(selected.connection(), Some(inbound));
    assert_eq!(selected.generation(), generation);
    assert_eq!(selected.node_identity(), Some(identity));
    assert!(selected.node_authenticated());
    assert_eq!(runner.discovery.connection_state_for_test(peer), connected);

    handle_swarm_event(
        &fixture.node,
        &mut swarm,
        &mut runner,
        "test",
        &queues(),
        SwarmEvent::ConnectionClosed {
            peer_id: peer,
            connection_id: inbound,
            endpoint: crossed_endpoint(false),
            num_established: 0,
            cause: None,
        },
    );
    assert!(!runner.sessions.contains_key(&peer));
    assert_eq!(
        runner.discovery.connection_state_for_test(peer),
        (false, None, true)
    );
    fixture.close();
}

#[test]
fn a_status_response_during_a_local_install_schedules_its_own_retry() {
    use libp2p::request_response::{Event, Message};

    let _fixture_lock = ENGINE_FIXTURE_LOCK
        .lock()
        .expect("the engine fixture lock is healthy");
    let fixture = Fixture::new("runner-busy-status-response");
    let mut swarm = swarm(&fixture.node);
    let mut runner = state(&fixture.node, &fixture.path, *swarm.local_peer_id());
    let work = queues();
    let head = fixture.node.head().expect("the fixture has a head");
    let peer = PeerId::random();
    let remote_height = head.height() + 1;
    let remote = Hello {
        version: crate::p2p::P2P_WIRE_VERSION,
        chain_id: head.chain_id(),
        height: remote_height + 20,
        tip: Hash384([0x31; 48]),
        history_floor: 0,
        storage: Default::default(),
        catching_up: false,
        rules: fixture.node.rules_announcement(),
    };
    // Both a valid status answer and a remote busy answer can arrive while a local
    // install owns the store. Taking either response must leave a retry wakeup.
    for response in [PeerMessage::Hello(remote), PeerMessage::Reject(REJECT_BUSY)] {
        runner
            .sessions
            .insert(peer, authenticated_session(&fixture, remote_height, 1));
        assert!(
            !runner
                .sessions
                .get_mut(&peer)
                .unwrap()
                .take_due_status_refresh_at(Instant::now())
        );
        let request = PeerMessage::Hello(remote);
        let request_id = swarm
            .behaviour_mut()
            .sync
            .send_request(&peer, WireRequest::from(PeerMessage::Hello(remote)));
        assert!(runner.requests.insert(
            ProtocolLane::Sync,
            request_id,
            PendingRequest::sync(peer, &request).unwrap(),
        ));
        assert!(!runner.requests.can_insert(ProtocolLane::Sync, peer));
        let before = Instant::now();
        fixture.node.with_busy_head_for_test(|| {
            super::super::super::sync_lane::handle_sync_event(
                &fixture.node,
                &mut swarm,
                &mut runner,
                &work,
                Event::Message {
                    peer,
                    connection_id: ConnectionId::new_unchecked(1),
                    message: Message::Response {
                        request_id,
                        response: WireResponse(response),
                    },
                },
            );
        });
        assert!(runner.requests.can_insert(ProtocolLane::Sync, peer));
        assert!(
            runner
                .requests
                .waited(ProtocolLane::Sync, request_id)
                .is_none()
        );
        let session = runner
            .sessions
            .get_mut(&peer)
            .expect("the peer remains connected");
        assert!(session.node_authenticated());
        assert_eq!(session.remote_height(), Some(remote_height));
        let after = Instant::now();
        assert!(!session.take_due_status_refresh_at(before));
        assert!(session.take_due_status_refresh_at(after + Duration::from_secs(1)));
        assert!(!session.take_due_status_refresh_at(after + Duration::from_secs(1)));
    }
    fixture.close();
}

#[test]
fn an_anti_entropy_tick_during_a_local_install_wakes_the_status_dispatcher() {
    let _fixture_lock = ENGINE_FIXTURE_LOCK
        .lock()
        .expect("the engine fixture lock is healthy");
    let fixture = Fixture::new("runner-busy-anti-entropy");
    let mut swarm = swarm(&fixture.node);
    let mut runner = state(&fixture.node, &fixture.path, *swarm.local_peer_id());
    let head = fixture.node.head().expect("the fixture has a head");
    let peer = PeerId::random();
    let unauthenticated = PeerId::random();
    let active = PeerId::random();
    runner
        .sessions
        .insert(peer, authenticated_session(&fixture, head.height(), 1));
    runner
        .sessions
        .insert(unauthenticated, PeerSession::new(runner.relay_limits));
    let mut downloading = authenticated_session(&fixture, head.height() + 1, 2);
    downloading.cut_request = Some(CutRequest {
        from_height: head.height() + 1,
        from_cut_id: head.cut_id(),
    });
    runner.sessions.insert(active, downloading);
    // A cached status exists, but a fresh retention-floor read is mandatory.
    fixture
        .node
        .try_sync_status()
        .expect("the status is available");
    fixture.node.with_busy_sync_status_for_test(|| {
        assert!(matches!(
            fixture.node.try_sync_status(),
            Err(HostError::Busy)
        ));
        refresh_sync_status(&fixture.node, &mut swarm, &mut runner);
    });
    assert!(runner.requests.can_insert(ProtocolLane::Sync, peer));
    assert!(
        runner
            .requests
            .can_insert(ProtocolLane::Sync, unauthenticated)
    );
    assert!(runner.requests.can_insert(ProtocolLane::Sync, active));
    // Releasing the local store and dispatching retries is enough. No inventory,
    // new network event, or second fifteen-second anti-entropy tick is needed.
    send_due_status_refreshes(&fixture.node, &mut swarm, &mut runner);
    assert!(!runner.requests.can_insert(ProtocolLane::Sync, peer));
    assert!(
        runner
            .requests
            .can_insert(ProtocolLane::Sync, unauthenticated)
    );
    assert!(runner.requests.can_insert(ProtocolLane::Sync, active));
    let now = Instant::now();
    assert!(
        !runner
            .sessions
            .get_mut(&peer)
            .unwrap()
            .take_due_status_refresh_at(now)
    );
    let downloading = runner.sessions.get_mut(&active).unwrap();
    downloading.cut_request = None;
    assert!(!downloading.take_due_status_refresh_at(now));
    fixture.close();
}

#[test]
fn raw_status_and_pending_ranges_never_become_catching_up_authority() {
    let _guard = ENGINE_FIXTURE_LOCK.lock().unwrap();
    let fixture = Fixture::new("runner-certified-advisory");
    let swarm = swarm(&fixture.node);
    let mut runner = state(&fixture.node, &fixture.path, *swarm.local_peer_id());
    let head = fixture.node.head().unwrap();
    let peer = PeerId::random();
    for marker in [1, 2] {
        runner.sessions.insert(
            PeerId::random(),
            authenticated_session(&fixture, u64::MAX, marker),
        );
    }
    let mut session = PeerSession::new(runner.relay_limits);
    session.cut_request = Some(CutRequest {
        from_height: head.height() + 1,
        from_cut_id: head.cut_id(),
    });
    runner.sessions.insert(peer, session);
    runner.active_sync_peer = Some(peer);
    assert!(!runner.has_local_sync_backlog());
    let PeerMessage::Hello(hello) = local_hello(&fixture.node, &runner).unwrap() else {
        panic!("hello")
    };
    assert!(!hello.catching_up);
    fixture
        .node
        .plan_sync_cut(&fixture.cuts[0], &[], 71)
        .unwrap();
    let PeerMessage::Hello(hello) = local_hello(&fixture.node, &runner).unwrap() else {
        panic!("hello")
    };
    assert!(hello.catching_up);
    fixture.close();
}

#[test]
fn automatic_selection_prefers_a_current_history_bridge() {
    let _fixture_lock = ENGINE_FIXTURE_LOCK
        .lock()
        .expect("the engine fixture lock is healthy");
    let fixture = Fixture::new("runner-catch-up-source-rank");
    let swarm = swarm(&fixture.node);
    let mut runner = state(&fixture.node, &fixture.path, *swarm.local_peer_id());
    let seed = PeerId::random();
    let current = PeerId::random();
    runner.seed_peers.insert(seed);

    let catching_seed = sync_source_rank(&runner, seed, (0, 1, 1, std::cmp::Reverse(100)));
    let current_peer = sync_source_rank(&runner, current, (0, 0, 1, std::cmp::Reverse(100)));
    let unavailable_peer = sync_source_rank(&runner, current, (1, 0, 1, std::cmp::Reverse(100)));

    assert!(current_peer < catching_seed);
    assert!(catching_seed < unavailable_peer);
    runner.preferred_sync_peer = Some(seed);
    assert!(sync_source_rank(&runner, seed, (0, 1, 1, std::cmp::Reverse(100))) < current_peer);
    fixture.close();
}

#[test]
fn among_equal_sources_the_sync_takes_the_closest_peer() {
    let _fixture_lock = ENGINE_FIXTURE_LOCK
        .lock()
        .expect("the engine fixture lock is healthy");
    let fixture = Fixture::new("runner-sync-source-round-trip");
    let swarm = swarm(&fixture.node);
    let mut runner = state(&fixture.node, &fixture.path, *swarm.local_peer_id());
    let (near, far, unmeasured) = (PeerId::random(), PeerId::random(), PeerId::random());
    for (peer, millis) in [(near, Some(80)), (far, Some(300)), (unmeasured, None)] {
        let mut session = PeerSession::new(runner.relay_limits);
        if let Some(millis) = millis {
            session.note_round_trip(Duration::from_millis(millis));
        }
        runner.sessions.insert(peer, session);
    }
    runner
        .sessions
        .get_mut(&near)
        .unwrap()
        .note_round_trip(Duration::from_millis(900));

    let rank = |peer, height| sync_source_rank(&runner, peer, (0, 0, 1, std::cmp::Reverse(height)));
    assert!(
        rank(near, 100) < rank(far, 101),
        "a closer peer goes before one a cut further ahead, also after a busy moment"
    );
    assert!(rank(far, 100) < rank(unmeasured, 100));
    assert!(
        sync_source_rank(&runner, far, (0, 0, 1, std::cmp::Reverse(100)))
            < sync_source_rank(&runner, near, (1, 0, 1, std::cmp::Reverse(100))),
        "only a peer that can serve the cuts counts"
    );

    // Two longer pings in a row mean the link itself changed, as when a route moves.
    runner
        .sessions
        .get_mut(&near)
        .unwrap()
        .note_round_trip(Duration::from_millis(900));
    assert!(
        sync_source_rank(&runner, far, (0, 0, 1, std::cmp::Reverse(100)))
            < sync_source_rank(&runner, near, (0, 0, 1, std::cmp::Reverse(100)))
    );
    fixture.close();
}

#[test]
fn historical_serving_workers_are_fair_across_transport_reconnects() {
    let _fixture_lock = ENGINE_FIXTURE_LOCK
        .lock()
        .expect("the engine fixture lock is healthy");
    let fixture = Fixture::new("runner-history-worker-fairness");
    let swarm = swarm(&fixture.node);
    let mut runner = state(&fixture.node, &fixture.path, *swarm.local_peer_id());
    let first_connection = PeerId::random();
    let reconnect = PeerId::random();
    let other_syncer = PeerId::random();
    let height = fixture
        .node
        .head()
        .expect("the fixture has a head")
        .height();
    runner
        .sessions
        .insert(first_connection, authenticated_session(&fixture, height, 1));
    runner
        .sessions
        .insert(reconnect, authenticated_session(&fixture, height, 1));
    runner
        .sessions
        .insert(other_syncer, authenticated_session(&fixture, height, 2));

    let first = runner
        .reserve_historical_sync_worker(first_connection)
        .expect("the first authenticated syncer gets a worker");
    assert!(
        runner.reserve_historical_sync_worker(reconnect).is_none(),
        "a reconnect under the same node identity cannot take a second worker"
    );
    assert!(
        runner
            .reserve_historical_sync_worker(other_syncer)
            .is_some(),
        "another authenticated syncer can still make progress"
    );
    assert!(runner.release_historical_sync_worker(first));
    assert!(
        runner.reserve_historical_sync_worker(reconnect).is_some(),
        "completion releases the identity worker for the replacement connection"
    );
    fixture.close();
}
