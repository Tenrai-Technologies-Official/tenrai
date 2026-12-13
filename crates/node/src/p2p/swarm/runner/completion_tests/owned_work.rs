use super::*;

fn owned_work_session(fixture: &Fixture, generation: u64) -> (PeerSession, WorkTicket) {
    let mut session = PeerSession::new(RelayLimits::for_rules(
        fixture.node.rules().expect("the test node has rules"),
    ))
    .with_generation(generation);
    let head = fixture.node.head().expect("the test node has a head");
    session.cut_request = Some(CutRequest {
        from_height: head.height() + 1,
        from_cut_id: head.cut_id(),
    });
    session
        .accept_cuts(&fixture.node, fixture.cuts.clone())
        .expect("the source cuts are valid");
    fixture
        .node
        .submit_cut(fixture.cuts[0].clone())
        .expect("the first source cut applies");
    session
        .cut_applied(&fixture.node)
        .expect("the next source cut plans");
    let ticket = session
        .take_next_work_request()
        .expect("the planned cut requests work")
        .tickets[0];
    session.validating_work = vec![ticket];
    assert!(session.owns_work_validation(ticket));
    (session, ticket)
}

/// Mirrors dispatch after a retired stage has been handed to the cleanup worker.
fn begin_cleanup(state: &mut RunnerState, ticket: CutPlanTicket) {
    assert_eq!(state.retired_sync_stages.pop_front(), Some(ticket));
    state.active_sync_stage = Some(ticket);
}

#[test]
fn self_authenticated_height_claims_never_pause_live_work_or_transactions() {
    let _guard = ENGINE_FIXTURE_LOCK.lock().unwrap();
    let fixture = Fixture::new("runner-toxic-claims");
    let swarm = swarm(&fixture.node);
    let mut runner = state(&fixture.node, &fixture.path, *swarm.local_peer_id());
    let local = fixture.node.head().unwrap().height();
    for marker in [1, 2] {
        runner.sessions.insert(
            PeerId::random(),
            authenticated_session(&fixture, u64::MAX, marker),
        );
    }
    assert!(!runner.too_far_behind_for_live_work(&fixture.node, local));
    assert!(!runner.too_far_behind_for_transactions(&fixture.node, local));
    assert!(!runner.advertises_catching_up_at(&fixture.node, local));
    assert_eq!(fixture.node.verified_sync_height(), None);
    fixture.close();
}
#[test]
fn a_verified_backlog_past_the_live_window_defers_live_work_until_the_node_is_back_within_it() {
    use crate::p2p::swarm::inventory::InventoryId;
    use tenrai_primitives::params::node::LIVE_WORK_CATCH_UP_CUTS;
    let _guard = ENGINE_FIXTURE_LOCK.lock().unwrap();
    let fixture = Fixture::new("runner-certified-live-gate");
    let mut swarm = swarm(&fixture.node);
    let mut runner = state(&fixture.node, &fixture.path, *swarm.local_peer_id());
    let local = fixture.node.head().unwrap().height();
    let source = PeerId::random();
    runner
        .sessions
        .insert(source, authenticated_session(&fixture, u64::MAX, 1));
    fixture
        .node
        .plan_sync_cut(&fixture.cuts[0], &[], 41)
        .unwrap();
    assert!(
        !runner.too_far_behind_for_live_work(&fixture.node, local),
        "a node one verified cut behind still fetches live blocks"
    );
    assert!(
        runner.too_far_behind_for_transactions(&fixture.node, local),
        "but no transactions, which it could only check on an old state"
    );
    fixture
        .node
        .note_verified_sync_height(local + 1 + LIVE_WORK_CATCH_UP_CUTS);
    assert!(runner.too_far_behind_for_live_work(&fixture.node, local));
    let block = Hash384([9; 48]);
    runner
        .relay
        .observe_remote(source, InventoryId::Work(block), std::time::Instant::now());
    dispatch_relay(&fixture.node, &mut swarm, &mut runner, &queues());
    assert_eq!(runner.request_stats.peer(source).relay_blocks_asked, 0);
    fixture
        .node
        .submit_owned_sync_cut(fixture.cuts[0].clone(), 41)
        .unwrap();
    let current = fixture.node.head().unwrap().height();
    assert!(!runner.too_far_behind_for_live_work(&fixture.node, current));
    dispatch_relay(&fixture.node, &mut swarm, &mut runner, &queues());
    assert_eq!(runner.request_stats.peer(source).relay_blocks_asked, 1);
    fixture.close();
}
#[test]
fn two_toxic_height_claims_do_not_hold_live_transaction_fetches() {
    use crate::p2p::swarm::inventory::InventoryId;
    let _guard = ENGINE_FIXTURE_LOCK.lock().unwrap();
    let fixture = Fixture::new("runner-toxic-live-transactions");
    let mut swarm = swarm(&fixture.node);
    let mut runner = state(&fixture.node, &fixture.path, *swarm.local_peer_id());
    let source = PeerId::random();
    runner
        .sessions
        .insert(source, authenticated_session(&fixture, u64::MAX, 1));
    runner.sessions.insert(
        PeerId::random(),
        authenticated_session(&fixture, u64::MAX, 2),
    );
    let now = std::time::Instant::now();
    runner
        .relay
        .observe_remote(source, InventoryId::Work(Hash384([10; 48])), now);
    runner
        .relay
        .observe_remote(source, InventoryId::Transaction(Hash384([11; 48])), now);
    dispatch_relay(&fixture.node, &mut swarm, &mut runner, &queues());
    let asked = runner.request_stats.peer(source);
    assert_eq!(asked.relay_blocks_asked, 1);
    assert_eq!(asked.transactions_asked, 1);
    fixture.close();
}

#[test]
fn work_turned_down_for_good_is_not_fetched_again() {
    use crate::chain::work_pool::WorkPoolError;
    use crate::p2p::host::{HostError, LiveWorkAdmission};
    use crate::p2p::swarm::{inventory::InventoryId, relay::FetchReadiness};
    use tenrai_traidag::AvailabilityTransitionError;

    let _fixture_lock = ENGINE_FIXTURE_LOCK
        .lock()
        .expect("the engine fixture lock is healthy");
    let fixture = Fixture::new("runner-final-work-rejection");
    let peer = PeerId::random();
    let mut swarm = swarm(&fixture.node);
    let mut runner = state(&fixture.node, &fixture.path, *swarm.local_peer_id());
    let work = queues();
    let ready = |_, _| FetchReadiness::Ready;
    runner.sessions.insert(
        peer,
        authenticated_session(&fixture, fixture.node.head().unwrap().height(), 1)
            .with_generation(1),
    );

    for (marker, error, asked_again) in [
        (
            1,
            WorkPoolError::Availability(AvailabilityTransitionError::AnchorSaturated),
            false,
        ),
        (2, WorkPoolError::Full, true),
    ] {
        let id = Hash384([marker; 48]);
        let now = std::time::Instant::now();
        runner
            .relay
            .observe_remote(peer, InventoryId::Work(id), now);
        let fetch = runner
            .relay
            .next_fetch(now, ready)
            .expect("the announced block is fetched");
        assert!(runner.relay.reserve_fetch(&fetch, now));

        handle_completion(
            &fixture.node,
            &mut swarm,
            &mut runner,
            &work,
            WorkCompletion::LiveRawWork {
                peer,
                session_generation: 1,
                expected_id: id,
                result: LiveWorkAdmission::Rejected(HostError::Work(error)),
            },
        );

        let later = std::time::Instant::now() + Duration::from_millis(500);
        assert_eq!(
            runner.relay.next_fetch(later, ready).is_some(),
            asked_again,
            "block {marker}"
        );
    }
    fixture.close();
}

#[test]
fn an_answer_on_a_replaced_connection_costs_the_peer_nothing() {
    use libp2p::request_response::{Event, Message};

    let _fixture_lock = ENGINE_FIXTURE_LOCK
        .lock()
        .expect("the engine fixture lock is healthy");
    let fixture = Fixture::new("runner-replaced-connection-answer");
    let peer = PeerId::random();
    let mut swarm = swarm(&fixture.node);
    let mut runner = state(&fixture.node, &fixture.path, *swarm.local_peer_id());
    let work = queues();
    let height = fixture
        .node
        .head()
        .expect("the fixture has a head")
        .height();
    runner
        .sessions
        .insert(peer, authenticated_session(&fixture, height, 1));
    let ids = [Hash384([3; 48])];
    let request_id = swarm.behaviour_mut().relay.send_request(
        &peer,
        WireRequest::from(PeerMessage::WorkInventory(ids.to_vec())),
    );
    assert!(runner.requests.insert(
        ProtocolLane::Relay,
        request_id,
        PendingRequest::work_inventory(peer, &ids).expect("one identifier"),
    ));

    // Crossing dials after a restart: the newer connection takes over the session.
    end_session(&mut runner, peer);
    runner
        .sessions
        .insert(peer, authenticated_session(&fixture, height, 1));
    super::super::super::relay_lane::handle_relay_event(
        &fixture.node,
        &mut swarm,
        &mut runner,
        &work,
        Event::Message {
            peer,
            connection_id: ConnectionId::new_unchecked(1),
            message: Message::Response {
                request_id,
                response: WireResponse(PeerMessage::Ack),
            },
        },
    );

    assert!(
        runner.sessions.contains_key(&peer),
        "the answer to the old connection is dropped, not held against the peer"
    );
    fixture.close();
}

#[test]
fn stale_sync_work_completion_after_reset_is_a_noop() {
    let _fixture_lock = ENGINE_FIXTURE_LOCK
        .lock()
        .expect("the engine fixture lock is healthy");
    let fixture = Fixture::new("runner-stale-work-reset");
    let (session, ticket) = owned_work_session(&fixture, 17);
    let peer = PeerId::random();
    let mut swarm = swarm(&fixture.node);
    let mut runner = state(&fixture.node, &fixture.path, *swarm.local_peer_id());
    let work = queues();
    runner.sessions.insert(peer, session);
    runner.active_sync_stage = Some(ticket.into());

    runner
        .sessions
        .get_mut(&peer)
        .expect("the source session exists")
        .reset_sync()
        .expect("the epoch advances");
    runner.collect_retired_sync_stages();
    begin_cleanup(&mut runner, ticket.into());
    let epoch_after_reset = runner
        .sessions
        .get(&peer)
        .expect("the reset session remains")
        .sync_epoch;

    handle_completion(
        &fixture.node,
        &mut swarm,
        &mut runner,
        &work,
        WorkCompletion::SyncWork {
            peer,
            session_generation: 17,
            ticket,
            result: Err(crate::p2p::host::HostError::StoragePressure),
            took: Duration::ZERO,
            times: crate::p2p::host::SyncWorkTimes::default(),
        },
    );

    let session = runner
        .sessions
        .get(&peer)
        .expect("the reset session remains");
    assert_eq!(session.sync_epoch, epoch_after_reset);
    assert!(!session.owns_work_validation(ticket));
    assert_eq!(runner.active_sync_stage, Some(ticket.into()));
    fixture.close();
}

#[test]
fn stale_sync_work_completion_after_reconnect_is_a_noop() {
    let _fixture_lock = ENGINE_FIXTURE_LOCK
        .lock()
        .expect("the engine fixture lock is healthy");
    let fixture = Fixture::new("runner-stale-work-reconnect");
    let (session, ticket) = owned_work_session(&fixture, 23);
    let peer = PeerId::random();
    let mut swarm = swarm(&fixture.node);
    let mut runner = state(&fixture.node, &fixture.path, *swarm.local_peer_id());
    let work = queues();
    runner.sessions.insert(peer, session);
    runner.active_sync_stage = Some(ticket.into());

    remove_peer_state(&mut runner, peer);
    begin_cleanup(&mut runner, ticket.into());
    let replacement_generation = 24;
    runner.sessions.insert(
        peer,
        PeerSession::new(runner.relay_limits).with_generation(replacement_generation),
    );

    handle_completion(
        &fixture.node,
        &mut swarm,
        &mut runner,
        &work,
        WorkCompletion::SyncWork {
            peer,
            session_generation: 23,
            ticket,
            result: Err(crate::p2p::host::HostError::StoragePressure),
            took: Duration::ZERO,
            times: crate::p2p::host::SyncWorkTimes::default(),
        },
    );

    let replacement = runner
        .sessions
        .get(&peer)
        .expect("the replacement session remains");
    assert_eq!(replacement.generation(), replacement_generation);
    assert_eq!(replacement.sync_epoch, 0);
    assert!(!replacement.sync_active());
    assert_eq!(runner.active_sync_stage, Some(ticket.into()));
    fixture.close();
}

#[test]
fn a_sync_cut_waits_a_bounded_time_for_its_private_items() {
    let ticket = |height: u8| CutPlanTicket {
        owner: 1,
        session_generation: 1,
        sync_epoch: 1,
        cut_id: Hash384([height; 48]),
        cut_height: u64::from(height),
    };
    let (mut wait, now) = (None, std::time::Instant::now());
    assert!(waits_for_private_items(&mut wait, ticket(5), now));
    let almost = now + PRIVATE_ITEMS_WAIT - Duration::from_millis(1);
    assert!(waits_for_private_items(&mut wait, ticket(5), almost));
    assert!(
        !waits_for_private_items(&mut wait, ticket(5), now + PRIVATE_ITEMS_WAIT),
        "then the sync starts over"
    );
    assert!(
        waits_for_private_items(&mut wait, ticket(6), now + PRIVATE_ITEMS_WAIT),
        "the next cut waits afresh"
    );
}

#[test]
fn failed_sync_stage_cleanup_keeps_the_fence_and_schedules_a_retry() {
    let _fixture_lock = ENGINE_FIXTURE_LOCK
        .lock()
        .expect("the engine fixture lock is healthy");
    let fixture = Fixture::new("runner-sync-stage-cleanup-failure");
    let mut swarm = swarm(&fixture.node);
    let mut runner = state(&fixture.node, &fixture.path, *swarm.local_peer_id());
    let work = queues();
    let ticket = CutPlanTicket {
        owner: 31,
        session_generation: 7,
        sync_epoch: 4,
        cut_id: Hash384([3; 48]),
        cut_height: 9,
    };
    runner.active_sync_stage = Some(ticket);

    handle_completion(
        &fixture.node,
        &mut swarm,
        &mut runner,
        &work,
        WorkCompletion::SyncStageDiscarded {
            ticket,
            result: Err(crate::p2p::host::HostError::StoragePressure),
        },
    );

    assert_eq!(runner.active_sync_stage, Some(ticket));
    let retry = runner
        .sync_stage_cleanup_retry
        .as_ref()
        .expect("a failed cleanup schedules a retry");
    assert_eq!(retry.ticket, ticket);
    assert_eq!(retry.delay, SYNC_STAGE_CLEANUP_RETRY_INITIAL);
    fixture.close();
}

#[test]
fn a_peer_that_speaks_no_ping_is_not_silent() {
    use libp2p::core::upgrade::NegotiationError;
    use libp2p::ping::Failure;

    let stream_failed = |error: io::Error| Failure::Other {
        error: Box::new(error),
    };
    assert!(speaks_no_ping(&Failure::Unsupported));
    assert!(speaks_no_ping(&stream_failed(
        NegotiationError::Failed.into()
    )));
    assert!(!speaks_no_ping(&Failure::Timeout));
    assert!(!speaks_no_ping(&stream_failed(
        io::ErrorKind::ConnectionReset.into()
    )));
}
