//! Real request/runner routing regressions. These inject worker verdicts, not proof validity.
use super::*;
use crate::p2p::{
    codec::WireRequest,
    swarm::{
        relay_lane::private_response_for_test,
        request_tracker::{ExpectedRelayResponse, PendingKind, PendingRequest, ProtocolLane},
        runner::{
            completion_tests::{
                ENGINE_FIXTURE_LOCK, Fixture, authenticated_session, deliver_private_completion,
                queues, state, swarm,
            },
            relay_request_failed,
        },
        work::WorkCompletion,
    },
};

fn origin(peer: PeerId, generation: u64) -> PrivateItemSource {
    PrivateItemSource {
        peer,
        session_generation: Some(generation),
    }
}

fn lease(
    relay: &mut PrivateRelay,
    source: PrivateItemSource,
    now: Instant,
    id: Tsp2ItemId,
) -> PrivateFetchTicket {
    let ticket = relay.next_fetch_ticket(source).unwrap();
    relay.fetching.insert(
        source.peer,
        PrivateFetch {
            ticket,
            started: now,
            ids: vec![id],
            answered: false,
        },
    );
    ticket
}

#[test]
fn private_fetch_tokens_never_repeat_at_the_same_instant_or_after_reconnect() {
    let peer = PeerId::random();
    let mut relay = PrivateRelay::default();
    let now = Instant::now();
    let id = statement(1);
    let first = lease(&mut relay, origin(peer, 17), now, id);
    relay.forget_peer(peer);
    let second = lease(&mut relay, origin(peer, 18), now, id);
    assert_ne!(
        first.id, second.id,
        "clocks and item IDs cannot alias fetch ownership"
    );
    relay.fetch_ended(first);
    assert!(relay.owns_fetch(second));
    relay.fetch_ended(second);
    assert!(!relay.owns_fetch(second));
    relay.next_fetch = u64::MAX - 1;
    assert_eq!(
        relay.next_fetch_ticket(origin(peer, 18)).unwrap().id,
        u64::MAX
    );
    relay.forget_peer(peer);
    assert!(
        relay.next_fetch_ticket(origin(peer, 19)).is_none(),
        "exhaustion must never wrap"
    );
}

#[test]
fn an_old_private_timeout_cannot_release_a_newer_fetch() {
    let _lock = ENGINE_FIXTURE_LOCK.lock().unwrap();
    let fixture = Fixture::new("private-fetch-timeout-owner");
    let network = swarm(&fixture.node);
    let mut runner = state(&fixture.node, &fixture.path, *network.local_peer_id());
    let head = fixture.node.head().unwrap();
    let peer = PeerId::random();
    let id = statement(1);
    let now = Instant::now();
    runner.sessions.insert(
        peer,
        authenticated_session(&fixture, head.height(), 1).with_generation(17),
    );
    let old = lease(&mut runner.private_relay, origin(peer, 17), now, id);
    runner.private_relay.forget_peer(peer);
    runner.sessions.insert(
        peer,
        authenticated_session(&fixture, head.height(), 1).with_generation(18),
    );
    let current = lease(&mut runner.private_relay, origin(peer, 18), now, id);
    relay_request_failed(
        &mut runner,
        PendingRequest::private_fetch(old, &[id]).unwrap(),
        true,
    );
    assert!(
        runner.private_relay.owns_fetch(current),
        "stale timeout released the replacement fetch"
    );
    assert!(runner.sessions[&peer].matches_generation(18));
    relay_request_failed(
        &mut runner,
        PendingRequest::private_fetch(current, &[id]).unwrap(),
        true,
    );
    assert!(
        runner.private_relay.fetching.is_empty(),
        "the current timeout must still release its lease"
    );
    assert_eq!(fixture.node.head().unwrap(), head);
    drop(runner);
    drop(network);
    fixture.close();
}

/// What each end of a fetch does to the peer's offers, through the runner's own paths.
#[test]
fn an_answer_a_refusal_and_a_timeout_settle_what_the_peer_offered() {
    let _lock = ENGINE_FIXTURE_LOCK.lock().unwrap();
    let fixture = Fixture::new("private-fetch-settles");
    let mut network = swarm(&fixture.node);
    let work = queues();
    let mut runner = state(&fixture.node, &fixture.path, *network.local_peer_id());
    let head = fixture.node.head().unwrap();
    let peer = PeerId::random();
    runner.sessions.insert(
        peer,
        authenticated_session(&fixture, head.height(), 1).with_generation(7),
    );
    let now = Instant::now();
    for (response, offered_after, fruitless_after) in [
        (Some(PeerMessage::Reject(1)), 3, 1),
        (Some(PeerMessage::PrivateItems(Vec::new())), 2, 2),
        (None, 1, 3),
    ] {
        let id = statement(offered_after + 1);
        runner
            .private_relay
            .offer(peer, (1..=offered_after + 1).map(statement).collect(), now);
        let ticket = lease(&mut runner.private_relay, origin(peer, 7), now, id);
        let pending = PendingRequest::private_fetch(ticket, &[id]).unwrap();
        match response {
            Some(response) => {
                let refused = matches!(response, PeerMessage::Reject(_));
                let request = network.behaviour_mut().relay.send_request(
                    &peer,
                    WireRequest::from(PeerMessage::GetPrivateItems { ids: vec![id] }),
                );
                assert!(
                    runner
                        .requests
                        .insert(ProtocolLane::Relay, request, pending)
                );
                private_response_for_test(
                    &fixture.node,
                    &mut network,
                    &mut runner,
                    &work,
                    peer,
                    request,
                    response,
                );
                assert_eq!(
                    runner.private_relay.offers.peers_of(id).len(),
                    usize::from(refused)
                );
                runner.private_relay.offers.withdraw(peer, id);
            }
            None => {
                relay_request_failed(&mut runner, pending, true);
                assert!(runner.private_relay.offers.peers_of(id).is_empty());
            }
        }
        assert!(runner.private_relay.fetching.is_empty());
        assert_eq!(
            runner.private_relay.offers.held_by(peer),
            usize::from(offered_after)
        );
        assert_eq!(
            runner.private_relay.fruitless[&peer].fetches,
            fruitless_after
        );
        assert!(
            runner.sessions[&peer].is_authenticated(),
            "none of it is misconduct"
        );
    }
    assert!(
        runner.private_relay.offers_wait(peer, Instant::now()),
        "three in a row"
    );
    // A request lost with its connection says nothing about the peer.
    let (id, fetches) = (statement(1), runner.private_relay.fruitless[&peer].fetches);
    let ticket = lease(&mut runner.private_relay, origin(peer, 7), now, id);
    relay_request_failed(
        &mut runner,
        PendingRequest::private_fetch(ticket, &[id]).unwrap(),
        false,
    );
    assert!(runner.private_relay.fetching.is_empty());
    assert_eq!(
        runner.private_relay.offers.peers_of(id),
        BTreeSet::from([peer])
    );
    assert_eq!(runner.private_relay.fruitless[&peer].fetches, fetches);
    drop(runner);
    drop(work);
    drop(network);
    fixture.close();
}

#[test]
fn a_retired_private_response_cannot_borrow_the_current_fetch_or_punish_its_peer() {
    let _lock = ENGINE_FIXTURE_LOCK.lock().unwrap();
    let fixture = Fixture::new("private-response-fetch-owner");
    let mut network = swarm(&fixture.node);
    let work = queues();
    let head = fixture.node.head().unwrap();
    let initial_worker_slots = work.private_items.available_permits();
    // A retry within one authenticated session can share peer, generation,
    // item IDs and clock time. Use the individual request to identify it.
    for kind in 0..4 {
        let peer = PeerId::random();
        let id = statement(1);
        let now = Instant::now();
        let mut runner = state(&fixture.node, &fixture.path, *network.local_peer_id());
        runner.sessions.insert(
            peer,
            authenticated_session(&fixture, head.height(), 1).with_generation(17),
        );
        let old = lease(&mut runner.private_relay, origin(peer, 17), now, id);
        let request = network.behaviour_mut().relay.send_request(
            &peer,
            WireRequest::from(PeerMessage::GetPrivateItems { ids: vec![id] }),
        );
        assert!(runner.requests.insert(
            ProtocolLane::Relay,
            request,
            PendingRequest::private_fetch(old, &[id]).unwrap()
        ));
        let current = lease(&mut runner.private_relay, origin(peer, 17), now, id);
        let response = match kind {
            0 => PeerMessage::PrivateItems(Vec::new()),
            1 => PeerMessage::Reject(1),
            2 => PeerMessage::Ack,
            3 => PeerMessage::PrivateItems(vec![PrivateItem {
                id: statement(9),
                bytes: vec![9],
            }]),
            _ => unreachable!(),
        };
        private_response_for_test(
            &fixture.node,
            &mut network,
            &mut runner,
            &work,
            peer,
            request,
            response,
        );
        assert!(
            runner.private_relay.owns_fetch(current),
            "old response {kind} settled the replacement lease"
        );
        assert!(runner.sessions.get(&peer).is_some_and(|session|
            session.is_authenticated() && session.matches_generation(17)), "old response {kind} punished its peer");
        assert!(
            runner.private_relay.checking.is_empty(),
            "old response {kind} started verification"
        );
        assert_eq!(work.private_items.available_permits(), initial_worker_slots);
        let request = network.behaviour_mut().relay.send_request(
            &peer,
            WireRequest::from(PeerMessage::GetPrivateItems { ids: vec![id] }),
        );
        assert!(runner.requests.insert(
            ProtocolLane::Relay,
            request,
            PendingRequest::private_fetch(current, &[id]).unwrap()
        ));
        private_response_for_test(
            &fixture.node,
            &mut network,
            &mut runner,
            &work,
            peer,
            request,
            PeerMessage::PrivateItems(Vec::new()),
        );
        assert!(
            runner.private_relay.fetching.is_empty(),
            "a current empty answer must complete normally"
        );
        assert_eq!(fixture.node.head().unwrap(), head);
    }
    drop(work);
    drop(network);
    fixture.close();
}

#[test]
fn an_old_private_worker_cannot_finish_or_punish_the_reconnected_admission() {
    let _lock = ENGINE_FIXTURE_LOCK.lock().unwrap();
    let fixture = Fixture::new("private-completion-session-owner");
    let mut network = swarm(&fixture.node);
    let work = queues();
    let head = fixture.node.head().unwrap();
    for invalid in [false, true] {
        let peer = PeerId::random();
        let id = statement(1);
        let now = Instant::now();
        let old_source = origin(peer, 17);
        let new_source = origin(peer, 18);
        let mut runner = state(&fixture.node, &fixture.path, *network.local_peer_id());
        runner.sessions.insert(
            peer,
            authenticated_session(&fixture, head.height(), 1).with_generation(17),
        );
        let old = lease(&mut runner.private_relay, old_source, now, id);
        runner
            .private_relay
            .checking
            .insert(id, (old_source, Some(old), now));
        runner.private_relay.forget_peer(peer);
        runner.sessions.insert(
            peer,
            authenticated_session(&fixture, head.height(), 1).with_generation(18),
        );
        let current = lease(&mut runner.private_relay, new_source, now, id);
        runner
            .private_relay
            .checking
            .insert(id, (new_source, Some(current), now));
        // Identical timestamps exercise source ownership separately from the fetch token.
        deliver_private_completion(
            &fixture.node,
            &mut network,
            &mut runner,
            &work,
            WorkCompletion::PrivateItemsAdmitted {
                source: old_source,
                invalid,
                checked: vec![id],
                fetch: Some(old),
                check_started: now,
                busy: Vec::new(),
                early: if invalid {
                    Vec::new()
                } else {
                    vec![PrivateItem { id, bytes: vec![9] }]
                },
            },
        );
        assert!(runner.private_relay.owns_fetch(current));
        assert_eq!(
            runner.private_relay.checking.get(&id),
            Some(&(new_source, Some(current), now))
        );
        assert!(
            runner.private_relay.ahead.is_empty(),
            "old completion restored payload into the new check"
        );
        assert!(runner.sessions.get(&peer).is_some_and(|session|
            session.is_authenticated() && session.matches_generation(18)), "old invalid result punished replacement session");
        deliver_private_completion(
            &fixture.node,
            &mut network,
            &mut runner,
            &work,
            WorkCompletion::PrivateItemsAdmitted {
                source: new_source,
                invalid: false,
                checked: vec![id],
                fetch: Some(current),
                check_started: now,
                busy: Vec::new(),
                early: vec![PrivateItem { id, bytes: vec![7] }],
            },
        );
        assert!(runner.private_relay.fetching.is_empty());
        assert!(runner.private_relay.checking.is_empty());
        assert_eq!(
            runner.private_relay.ahead.get(&id),
            Some(&(new_source, vec![7]))
        );
        // Current invalid results must still enter the real protocol-violation path.
        runner
            .private_relay
            .checking
            .insert(id, (new_source, None, now));
        deliver_private_completion(
            &fixture.node,
            &mut network,
            &mut runner,
            &work,
            WorkCompletion::PrivateItemsAdmitted {
                source: new_source,
                invalid: true,
                checked: vec![id],
                fetch: None,
                check_started: now,
                busy: Vec::new(),
                early: Vec::new(),
            },
        );
        assert!(
            !runner.sessions.contains_key(&peer),
            "current misconduct was incorrectly ignored"
        );
        assert_eq!(fixture.node.head().unwrap(), head);
    }
    drop(work);
    drop(network);
    fixture.close();
}

#[test]
fn cached_private_bodies_keep_their_origin_and_remain_usable_after_disconnect() {
    let _lock = ENGINE_FIXTURE_LOCK.lock().unwrap();
    let fixture = Fixture::new("private-ahead-source-owner");
    let mut network = swarm(&fixture.node);
    let work = queues();
    let head = fixture.node.head().unwrap();
    let peer = PeerId::random();
    let id = statement(1);
    let now = Instant::now();
    let original = origin(peer, 17);
    let mut runner = state(&fixture.node, &fixture.path, *network.local_peer_id());
    runner
        .private_relay
        .checking
        .insert(id, (original, None, now));
    deliver_private_completion(
        &fixture.node,
        &mut network,
        &mut runner,
        &work,
        WorkCompletion::PrivateItemsAdmitted {
            source: original,
            invalid: false,
            checked: vec![id],
            fetch: None,
            check_started: now,
            busy: Vec::new(),
            early: vec![PrivateItem { id, bytes: vec![7] }],
        },
    );
    runner.private_relay.forget_peer(peer);
    let due = runner.private_relay.take_due(&[id], now, 1);
    assert_eq!(
        due.len(),
        1,
        "received bytes remain available without any live source session"
    );
    assert_eq!(
        due[0].0, original,
        "a deferred retry must preserve the authenticated origin generation"
    );
    assert_eq!(due[0].1[0].bytes, vec![7]);
    runner.sessions.insert(
        peer,
        authenticated_session(&fixture, head.height(), 1).with_generation(18),
    );
    deliver_private_completion(
        &fixture.node,
        &mut network,
        &mut runner,
        &work,
        WorkCompletion::PrivateItemsAdmitted {
            source: due[0].0,
            invalid: true,
            checked: vec![id],
            fetch: None,
            check_started: now,
            busy: Vec::new(),
            early: Vec::new(),
        },
    );
    assert!(
        runner.private_relay.checking.is_empty(),
        "the original cached check releases its own bookkeeping"
    );
    assert!(
        runner
            .sessions
            .get(&peer)
            .is_some_and(|session| session.is_authenticated() && session.matches_generation(18)),
        "old cached bytes punished reconnect session"
    );
    assert_eq!(fixture.node.head().unwrap(), head);
    drop(runner);
    drop(work);
    drop(network);
    fixture.close();
}

/// An announcement lost with its connection, or one that timed out, while the session to its peer
/// stays authenticated, is made again on the next turn, naming only what was lost; the other items
/// told to that peer stay told.
#[test]
fn a_private_announcement_that_never_arrived_is_made_again() {
    let _lock = ENGINE_FIXTURE_LOCK.lock().unwrap();
    let fixture = Fixture::new("private-announcement-lost");
    let mut network = swarm(&fixture.node);
    let mut runner = state(&fixture.node, &fixture.path, *network.local_peer_id());
    let head = fixture.node.head().unwrap();
    let (peer, other) = (PeerId::random(), PeerId::random());
    runner
        .sessions
        .insert(peer, authenticated_session(&fixture, head.height(), 1));
    let (lost, kept) = (registration(1), registration(2));
    let held = BTreeSet::from([lost, kept]);
    runner.private_relay.announced.insert(peer, held.clone());
    runner
        .private_relay
        .announced
        .insert(other, BTreeSet::from([lost]));
    relay_request_failed(
        &mut runner,
        PendingRequest::private_inventory(peer, &[lost]).unwrap(),
        true,
    );
    assert_eq!(
        runner.private_relay.announced[&peer],
        BTreeSet::from([kept])
    );
    assert_eq!(
        runner.private_relay.announced[&other],
        BTreeSet::from([lost])
    );
    assert!(runner.sessions[&peer].is_authenticated());
    announce(&mut network, &mut runner, &[peer], &held);
    assert_eq!(runner.private_relay.announced[&peer], held);
    let sent: Vec<_> = runner
        .requests
        .remove_peer(peer)
        .into_iter()
        .map(|pending| (pending.kind, pending.expected_relay_response))
        .collect();
    assert_eq!(
        sent,
        vec![(
            PendingKind::PrivateInventory,
            ExpectedRelayResponse::PrivateInventory(vec![lost])
        )]
    );
    drop(runner);
    drop(network);
    fixture.close();
}

#[test]
fn an_item_whose_check_found_the_node_busy_is_asked_for_again() {
    let _lock = ENGINE_FIXTURE_LOCK.lock().unwrap();
    let fixture = Fixture::new("private-admission-busy");
    let mut network = swarm(&fixture.node);
    let work = queues();
    let mut runner = state(&fixture.node, &fixture.path, *network.local_peer_id());
    let head = fixture.node.head().unwrap();
    let peer = PeerId::random();
    runner.sessions.insert(
        peer,
        authenticated_session(&fixture, head.height(), 1).with_generation(7),
    );
    let source = origin(peer, 7);
    let (busy, done) = (registration(1), registration(2));
    let now = Instant::now();
    let fetch = lease(&mut runner.private_relay, source, now, busy);
    runner
        .private_relay
        .asked
        .entry(busy)
        .or_default()
        .insert(peer, now);
    for id in [busy, done] {
        runner
            .private_relay
            .checking
            .insert(id, (source, Some(fetch), now));
    }
    deliver_private_completion(
        &fixture.node,
        &mut network,
        &mut runner,
        &work,
        WorkCompletion::PrivateItemsAdmitted {
            source,
            invalid: false,
            early: Vec::new(),
            busy: vec![busy],
            checked: vec![busy, done],
            fetch: Some(fetch),
            check_started: now,
        },
    );
    assert!(runner.private_relay.checking.is_empty());
    assert_eq!(
        runner.private_relay.offers.peers_of(busy),
        BTreeSet::from([peer])
    );
    assert!(runner.private_relay.offers.peers_of(done).is_empty());
    assert!(
        runner.sessions[&peer].is_authenticated(),
        "a busy check is no misconduct of the peer"
    );
    assert_eq!(
        runner
            .private_relay
            .plan(&[peer], 0, &[], &BTreeSet::new(), now + ASK_AGAIN_AFTER),
        vec![(peer, vec![busy])],
        "the peer that sent it is asked again"
    );
    drop(work);
    drop(network);
    fixture.close();
}

/// Turns over the whole table come at most every `TURN_INTERVAL`, however many messages arrive.
#[test]
fn a_flood_of_messages_brings_no_more_turns() {
    let _lock = ENGINE_FIXTURE_LOCK.lock().unwrap();
    let fixture = Fixture::new("private-relay-turns");
    let mut network = swarm(&fixture.node);
    let work = queues();
    let mut runner = state(&fixture.node, &fixture.path, *network.local_peer_id());
    let peer = PeerId::random();
    let now = Instant::now();
    // Without private rules a turn drops every offer, which shows whether one ran.
    runner.private_relay.offer(peer, vec![statement(1)], now);
    runner.private_relay.turned = Some(now + FETCH_DEADLINE);
    for _ in 0..1_000 {
        dispatch(&fixture.node, &mut network, &mut runner, &work);
    }
    assert_eq!(
        runner.private_relay.offers.held_by(peer),
        1,
        "too soon after the last turn"
    );
    runner.private_relay.turned = now.checked_sub(TURN_INTERVAL);
    dispatch(&fixture.node, &mut network, &mut runner, &work);
    assert_eq!(runner.private_relay.offers.held_by(peer), 0, "a turn ran");
    assert!(runner.private_relay.turned.is_some_and(|last| last >= now));
    drop(runner);
    drop(work);
    drop(network);
    fixture.close();
}

#[test]
fn what_the_pool_still_holds_is_announced_again_after_a_while() {
    let _lock = ENGINE_FIXTURE_LOCK.lock().unwrap();
    let fixture = Fixture::new("private-announcement-again");
    let mut network = swarm(&fixture.node);
    let mut runner = state(&fixture.node, &fixture.path, *network.local_peer_id());
    let head = fixture.node.head().unwrap();
    let peer = PeerId::random();
    runner
        .sessions
        .insert(peer, authenticated_session(&fixture, head.height(), 1));
    let item = registration(1);
    let held = BTreeSet::from([item]);
    announce(&mut network, &mut runner, &[peer], &held);
    assert_eq!(runner.requests.remove_peer(peer).len(), 1);
    announce(&mut network, &mut runner, &[peer], &held);
    assert!(
        runner.requests.remove_peer(peer).is_empty(),
        "a peer that was told is not told at every turn"
    );
    runner.private_relay.told_since = Instant::now().checked_sub(ANNOUNCE_AGAIN_AFTER);
    announce(&mut network, &mut runner, &[peer], &held);
    let sent: Vec<_> = runner
        .requests
        .remove_peer(peer)
        .into_iter()
        .map(|pending| pending.expected_relay_response)
        .collect();
    assert_eq!(
        sent,
        vec![ExpectedRelayResponse::PrivateInventory(vec![item])],
        "a peer that refused or lost the announcement hears of the item again"
    );
    drop(runner);
    drop(network);
    fixture.close();
}
