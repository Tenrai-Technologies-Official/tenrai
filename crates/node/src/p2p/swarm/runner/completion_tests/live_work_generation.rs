//! Worker results belong to the authenticated session that started their admission.
use super::*;
use crate::p2p::{
    compact_work::{
        CompactWork, CompactWorkError, LiveWork,
        tests::{block, transaction},
    },
    host::{Acceptance, HostError, LiveWorkAdmission},
    swarm::{
        inventory::InventoryId,
        live_work::{Enqueued, LiveWorkTake},
        relay::FetchReadiness,
    },
};

fn outcome(kind: u8, raw: &crate::chain::follow::RawWorkPayload) -> LiveWorkAdmission {
    match kind {
        0 => LiveWorkAdmission::Accepted(Acceptance::Accepted),
        1 => LiveWorkAdmission::Busy(LiveWork::Full(raw.clone())),
        2 => LiveWorkAdmission::Early(LiveWork::Full(raw.clone())),
        3 => LiveWorkAdmission::Incomplete(Box::new(
            CompactWork::of(raw).with_candidates(vec![None]),
        )),
        4 => {
            LiveWorkAdmission::Rejected(HostError::CompactWork(CompactWorkError::UnexpectedAnswer))
        }
        _ => unreachable!(),
    }
}

fn take_work(runner: &mut RunnerState, peer: PeerId, raw: &crate::chain::follow::RawWorkPayload) {
    let id = raw.header.block_id();
    assert_eq!(
        runner.live_work.enqueue(peer, id, raw.clone(), |_| false),
        Enqueued::Queued
    );
    assert!(
        matches!(runner.live_work.take_ready(std::time::Instant::now(), |_| false),
        LiveWorkTake::Ready(taken) if taken.expected_id == id)
    );
    assert!(runner.live_work.has_taken(peer, id));
}

#[test]
fn a_disconnected_live_worker_cannot_restore_pending_work() {
    let _fixture_lock = ENGINE_FIXTURE_LOCK
        .lock()
        .expect("the engine fixture lock is healthy");
    let fixture = Fixture::new("runner-disconnected-live-completion");
    let mut swarm = swarm(&fixture.node);
    let work = queues();
    let raw = block(vec![transaction(1, 4)]);
    let id = raw.header.block_id();
    let head = fixture.node.head().unwrap();

    // These are completion-routing fixtures; admission cryptography is checked separately.
    // Accepted, deferred, incomplete and invalid results must all respect the same owner.
    for kind in 0..5 {
        let peer = PeerId::random();
        let mut runner = state(&fixture.node, &fixture.path, *swarm.local_peer_id());
        runner.live_work = LiveWorkQueue::new(LiveWorkLimits::for_test(400, 400, 100, 400, 400));
        runner.sessions.insert(
            peer,
            authenticated_session(&fixture, head.height(), 1).with_generation(17),
        );
        take_work(&mut runner, peer, &raw);
        end_session(&mut runner, peer);
        assert!(!runner.live_work.has_taken(peer, id));
        handle_completion(
            &fixture.node,
            &mut swarm,
            &mut runner,
            &work,
            WorkCompletion::LiveRawWork {
                peer,
                session_generation: 17,
                expected_id: id,
                result: outcome(kind, &raw),
            },
        );
        assert!(
            runner.sessions.is_empty(),
            "old completion {kind} restored a session"
        );
        assert_eq!(
            runner.live_work.len(),
            0,
            "old completion {kind} restored live payload"
        );
        assert_eq!(
            runner.partial_work.len(),
            0,
            "old completion {kind} restored partial payload"
        );
        assert!(!runner.live_work.has_taken(peer, id));
        assert_eq!(fixture.node.head().unwrap(), head);
    }
    fixture.close();
}

#[test]
fn a_live_worker_from_before_reconnect_cannot_change_the_new_admission() {
    let _fixture_lock = ENGINE_FIXTURE_LOCK
        .lock()
        .expect("the engine fixture lock is healthy");
    let fixture = Fixture::new("runner-reconnected-live-completion");
    let mut swarm = swarm(&fixture.node);
    let work = queues();
    let raw = block(vec![transaction(2, 4)]);
    let id = raw.header.block_id();
    let head = fixture.node.head().unwrap();

    for kind in 0..5 {
        let peer = PeerId::random();
        let mut runner = state(&fixture.node, &fixture.path, *swarm.local_peer_id());
        runner.live_work = LiveWorkQueue::new(LiveWorkLimits::for_test(400, 400, 100, 400, 400));
        runner.sessions.insert(
            peer,
            authenticated_session(&fixture, head.height(), 1).with_generation(17),
        );
        take_work(&mut runner, peer, &raw);
        end_session(&mut runner, peer);
        runner.sessions.insert(
            peer,
            authenticated_session(&fixture, head.height(), 1).with_generation(18),
        );
        let now = std::time::Instant::now();
        runner
            .relay
            .observe_remote(peer, InventoryId::Work(id), now);
        let fetch = runner
            .relay
            .next_fetch(now, |_, _| FetchReadiness::Ready)
            .unwrap();
        assert!(runner.relay.reserve_fetch(&fetch, now));
        take_work(&mut runner, peer, &raw);

        handle_completion(
            &fixture.node,
            &mut swarm,
            &mut runner,
            &work,
            WorkCompletion::LiveRawWork {
                peer,
                session_generation: 17,
                expected_id: id,
                result: outcome(kind, &raw),
            },
        );
        assert!(
            runner
                .sessions
                .get(&peer)
                .is_some_and(|session| session.matches_generation(18)),
            "old result {kind} penalized or replaced the new session"
        );
        assert!(
            runner.live_work.has_taken(peer, id),
            "old result {kind} settled the new work"
        );
        assert_eq!(
            runner.live_work.len(),
            0,
            "old result {kind} queued payload into the new session"
        );
        assert_eq!(runner.partial_work.len(), 0);
        assert!(
            runner
                .relay
                .next_fetch(now + Duration::from_millis(500), |_, _| {
                    FetchReadiness::Ready
                })
                .is_none(),
            "old result {kind} released the new relay reservation"
        );

        // The matching current result must still settle and retry the live request.
        handle_completion(
            &fixture.node,
            &mut swarm,
            &mut runner,
            &work,
            WorkCompletion::LiveRawWork {
                peer,
                session_generation: 18,
                expected_id: id,
                result: LiveWorkAdmission::Busy(LiveWork::Full(raw.clone())),
            },
        );
        assert!(!runner.live_work.has_taken(peer, id));
        assert_eq!(runner.live_work.len(), 1);
        assert!(
            matches!(runner.live_work.take_ready(std::time::Instant::now() + Duration::from_secs(1), |_| false),
            LiveWorkTake::Ready(taken) if taken.expected_id == id)
        );
        handle_completion(
            &fixture.node,
            &mut swarm,
            &mut runner,
            &work,
            WorkCompletion::LiveRawWork {
                peer,
                session_generation: 18,
                expected_id: id,
                result: LiveWorkAdmission::Accepted(Acceptance::Accepted),
            },
        );
        assert!(!runner.live_work.has_taken(peer, id));
        assert_eq!(runner.live_work.len(), 0);
        assert!(
            runner
                .sessions
                .get(&peer)
                .is_some_and(|session| session.matches_generation(18))
        );
        assert!(
            runner
                .relay
                .next_fetch(
                    std::time::Instant::now() + Duration::from_millis(500),
                    |_, _| FetchReadiness::Ready
                )
                .is_none()
        );
        assert_eq!(fixture.node.head().unwrap(), head);
    }
    fixture.close();
}
