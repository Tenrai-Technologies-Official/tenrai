use super::*;
use crate::p2p::swarm::runner::completion_tests::{
    ENGINE_FIXTURE_LOCK, Fixture, authenticated_session, state, swarm,
};
use crate::p2p::swarm::session::Deferred;
use std::time::{Duration, Instant};

fn queued(owner: &PeerSession, marker: u8) -> WorkTicket {
    WorkTicket {
        owner: 11,
        session_generation: owner.generation(),
        sync_epoch: owner.sync_epoch,
        cut_id: Hash384([7; 48]),
        cut_height: 7,
        expected_id: Hash384([marker; 48]),
    }
}

#[test]
fn lower_head_announcements_only_receive_exact_existing_tickets_with_existing_limits() {
    let _guard = ENGINE_FIXTURE_LOCK.lock().unwrap();
    let fixture = Fixture::new("sync-announced-sharing");
    let mut swarm = swarm(&fixture.node);
    let mut state = state(&fixture.node, &fixture.path, *swarm.local_peer_id());
    let (owner, lower) = (PeerId::random(), PeerId::random());
    let mut owning = authenticated_session(&fixture, 7, 1).with_generation(1);
    let tickets = [1, 2, 3].map(|id| queued(&owning, id));
    owning.queued_requests.extend(tickets);
    owning.defer(Deferred::Bodies);
    state.sessions.insert(owner, owning);
    state
        .sessions
        .insert(lower, authenticated_session(&fixture, 1, 2));
    let now = Instant::now();
    let before_tip = fixture.node.verified_sync_height();
    state
        .relay
        .observe_remote(lower, InventoryId::Work(Hash384([99; 48])), now);
    share_sync_bodies(&mut swarm, &mut state, owner, &[lower, owner], now);
    assert_eq!(state.requests.pending_work_sync(lower), 0);
    assert_eq!(state.sessions[&owner].queued_work(), 3);
    for ticket in [tickets[0], tickets[2]] {
        state
            .relay
            .observe_remote(lower, InventoryId::Work(ticket.expected_id), now);
    }
    for _ in 0..32 {
        share_sync_bodies(&mut swarm, &mut state, owner, &[lower, owner], now);
    }
    assert_eq!(state.requests.pending_work_sync(lower), 1);
    assert_eq!(state.requests.owed_sync_bodies(lower), 2);
    assert_eq!(state.sessions[&owner].queued_work(), 1);
    assert_eq!(state.sessions[&owner].queued_requests[0], tickets[1]);
    let sent = state.requests.remove_peer(lower);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].owner, Some(owner));
    assert_eq!(sent[0].work_tickets, [tickets[0], tickets[2]]);
    assert_eq!(
        fixture.node.verified_sync_height(),
        before_tip,
        "a source claim cannot create lag authority"
    );
    fixture.close();
}

#[test]
fn a_lower_head_source_can_hedge_only_the_announced_subset_of_a_slow_request() {
    let _guard = ENGINE_FIXTURE_LOCK.lock().unwrap();
    let fixture = Fixture::new("sync-announced-hedge");
    let mut swarm = swarm(&fixture.node);
    let mut state = state(&fixture.node, &fixture.path, *swarm.local_peer_id());
    let (owner, lower) = (PeerId::random(), PeerId::random());
    let mut owning = authenticated_session(&fixture, 7, 1).with_generation(1);
    let tickets = [1, 2].map(|id| queued(&owning, id));
    owning.in_flight.extend(tickets);
    state.sessions.insert(owner, owning);
    state
        .sessions
        .insert(lower, authenticated_session(&fixture, 1, 2));
    send_work_sync_request(
        &mut swarm,
        &mut state,
        owner,
        &WorkSyncRequest {
            tickets: tickets.to_vec(),
        },
    )
    .unwrap();
    let now = Instant::now();
    state
        .relay
        .observe_remote(lower, InventoryId::Work(tickets[1].expected_id), now);
    let later = now + Duration::from_secs(9);
    hedge_slow_sync_bodies(&mut swarm, &mut state, owner, &[lower, owner], later);
    hedge_slow_sync_bodies(&mut swarm, &mut state, owner, &[lower, owner], later);
    assert_eq!(state.requests.pending_work_sync(owner), 1);
    assert_eq!(state.requests.pending_work_sync(lower), 1);
    let sent = state.requests.remove_peer(lower);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].owner, Some(owner));
    assert_eq!(sent[0].work_tickets, [tickets[1]]);
    assert!(state.sessions[&owner].awaits_body(tickets[0]));
    assert!(state.sessions[&owner].awaits_body(tickets[1]));
    fixture.close();
}

#[test]
fn an_already_hedged_subset_does_not_hide_another_announced_provider() {
    let _guard = ENGINE_FIXTURE_LOCK.lock().unwrap();
    let fixture = Fixture::new("sync-announced-fair-subsets");
    let mut swarm = swarm(&fixture.node);
    let mut state = state(&fixture.node, &fixture.path, *swarm.local_peer_id());
    let (owner, first, second) = (PeerId::random(), PeerId::random(), PeerId::random());
    let mut owning = authenticated_session(&fixture, 7, 1).with_generation(1);
    let tickets = [1, 2].map(|id| queued(&owning, id));
    owning.in_flight.extend(tickets);
    state.sessions.insert(owner, owning);
    state
        .sessions
        .insert(first, authenticated_session(&fixture, 1, 2));
    state
        .sessions
        .insert(second, authenticated_session(&fixture, 1, 3));
    send_work_sync_request(
        &mut swarm,
        &mut state,
        owner,
        &WorkSyncRequest {
            tickets: tickets.to_vec(),
        },
    )
    .unwrap();
    let now = Instant::now();
    for (peer, ticket) in [(first, tickets[0]), (second, tickets[1])] {
        state
            .relay
            .observe_remote(peer, InventoryId::Work(ticket.expected_id), now);
    }
    for _ in 0..3 {
        hedge_slow_sync_bodies(
            &mut swarm,
            &mut state,
            owner,
            &[first, second, owner],
            now + Duration::from_secs(9),
        );
    }
    assert_eq!(state.requests.pending_work_sync(first), 1);
    assert_eq!(state.requests.pending_work_sync(second), 1);
    for (peer, ticket) in [(first, tickets[0]), (second, tickets[1])] {
        let sent = state.requests.remove_peer(peer);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].work_tickets, [ticket]);
    }
    fixture.close();
}
