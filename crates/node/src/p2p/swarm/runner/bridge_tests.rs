use super::super::completion_tests::{
    ENGINE_FIXTURE_LOCK, Fixture, authenticated_session, queues, state, swarm,
};
use super::*;
use crate::chain::snapshot_bridges::SnapshotBridgeGatherError;
use crate::p2p::host::HostError;
use crate::p2p::wire::snapshot_bridge_tests::votes;

fn signers(range: &Outgoing, peer: PeerId) -> Vec<u32> {
    range
        .known
        .get(&peer)
        .map(|known| known.iter().copied().collect())
        .unwrap_or_default()
}

#[test]
fn signatures_go_once_to_each_peer_and_never_back_to_their_sender() {
    let _lock = ENGINE_FIXTURE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let fixture = Fixture::new("bridge-lane-forward");
    let mut swarm = swarm(&fixture.node);
    let mut state = state(&fixture.node, &fixture.path, *swarm.local_peer_id());
    state.relay_fanout = 2;
    let height = fixture.node.head().unwrap().height();
    let (sender, other) = (PeerId::random(), PeerId::random());
    state
        .sessions
        .insert(sender, authenticated_session(&fixture, height, 1));
    state
        .sessions
        .insert(other, authenticated_session(&fixture, height, 2));

    forward(&mut state, Some(sender), vec![votes(2)]);
    flush(&mut swarm, &mut state);
    let range = state.bridges.outgoing.values().next().unwrap();
    assert_eq!(signers(range, other), [0, 1], "the other peer got both");
    assert_eq!(signers(range, sender), [0, 1], "the sender keeps its own");
    assert!(
        !range.chosen.contains(&sender),
        "a peer that lacks nothing takes no place"
    );

    // A signature that arrives later goes out alone, to both peers.
    forward(&mut state, None, vec![votes(3)]);
    let range = state.bridges.outgoing.values().next().unwrap();
    assert_eq!(signers(range, other), [0, 1]);
    flush(&mut swarm, &mut state);
    let range = state.bridges.outgoing.values().next().unwrap();
    assert_eq!(signers(range, other), [0, 1, 2]);
    assert_eq!(signers(range, sender), [0, 1, 2]);
    assert_eq!(range.signatures.len(), 3);

    // The fanout is spent, so a peer that turns up later hears of the range from others.
    let late = PeerId::random();
    state
        .sessions
        .insert(late, authenticated_session(&fixture, height, 3));
    flush(&mut swarm, &mut state);
    let range = state.bridges.outgoing.values().next().unwrap();
    assert!(signers(range, late).is_empty());
    drop(state);
    fixture.close();
}

#[test]
fn a_bad_bridge_quarantines_its_sender_and_a_local_fault_nobody() {
    let _lock = ENGINE_FIXTURE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let fixture = Fixture::new("bridge-lane-faults");
    let mut swarm = swarm(&fixture.node);
    let mut state = state(&fixture.node, &fixture.path, *swarm.local_peer_id());
    let work = queues();
    let _busy = work.bridges.clone().try_acquire_owned().unwrap();
    let height = fixture.node.head().unwrap().height();
    let (honest, cheat) = (PeerId::random(), PeerId::random());
    state
        .sessions
        .insert(honest, authenticated_session(&fixture, height, 1));
    state
        .sessions
        .insert(cheat, authenticated_session(&fixture, height, 2));

    let node = &fixture.node;
    let local = Err(SnapshotBridgeRelayError::Host(HostError::Busy));
    completed(node, &mut swarm, &mut state, &work, Some(honest), local);
    assert!(
        state.sessions.contains_key(&honest),
        "a local fault blames no peer"
    );
    assert_eq!(state.metrics.disconnects(), (0, 0));
    let bad = Err(SnapshotBridgeRelayError::NoQuorum);
    completed(node, &mut swarm, &mut state, &work, Some(cheat), bad);
    assert!(
        !state.sessions.contains_key(&cheat),
        "a bridge without a quorum is misconduct"
    );
    assert_eq!(state.metrics.disconnects(), (1, 1));
    let foreign = Err(SnapshotBridgeRelayError::Gather(
        SnapshotBridgeGatherError::ForeignRange,
    ));
    completed(node, &mut swarm, &mut state, &work, Some(honest), foreign);
    assert!(
        !state.sessions.contains_key(&honest),
        "so is a range nobody finalized"
    );
    assert_eq!(state.metrics.disconnects(), (2, 2));
    drop(state);
    fixture.close();
}

#[test]
fn waiting_signatures_stay_bounded() {
    let _lock = ENGINE_FIXTURE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let fixture = Fixture::new("bridge-lane-queue");
    let swarm = swarm(&fixture.node);
    let mut state = state(&fixture.node, &fixture.path, *swarm.local_peer_id());
    let work = queues();
    let _busy = work.bridges.clone().try_acquire_owned().unwrap();
    let peer = PeerId::random();
    for _ in 0..QUEUED_SIGNATURES {
        offered(&fixture.node, &mut state, &work, peer, Box::new(votes(3)));
    }
    let held = state
        .bridges
        .queued
        .iter()
        .map(|(_, votes)| votes.signatures().len())
        .sum::<usize>();
    assert_eq!(held, state.bridges.queued_signatures);
    assert!(held <= QUEUED_SIGNATURES && held > QUEUED_SIGNATURES - 3);
    drop(state);
    fixture.close();
}

#[test]
fn a_missing_bridge_is_asked_of_one_peer_at_a_time() {
    let _lock = ENGINE_FIXTURE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let fixture = Fixture::new("bridge-lane-pull");
    let mut swarm = swarm(&fixture.node);
    let mut state = state(&fixture.node, &fixture.path, *swarm.local_peer_id());
    let work = queues();
    let _busy = work.bridges.clone().try_acquire_owned().unwrap();
    let head = fixture.node.head().unwrap();
    for tag in [1, 2] {
        state.sessions.insert(
            PeerId::random(),
            authenticated_session(&fixture, head.height(), tag),
        );
    }
    let source = fixture
        .node
        .chain_store()
        .unwrap()
        .genesis()
        .finalized_head();
    let missing = MissingBridge {
        source,
        target: head.height(),
        latest: false,
        recovery_probe: false,
    };
    state.bridges.missing = Some((missing, Instant::now()));

    pull(&mut swarm, &mut state);
    let first = state.bridges.pulling.expect("one peer is asked");
    pull(&mut swarm, &mut state);
    assert_eq!(state.bridges.pulling, Some(first), "one question at a time");
    answered(&fixture.node, &mut state, &work, first, source, None);
    assert!(state.bridges.lacking.contains_key(&first));
    pull(&mut swarm, &mut state);
    let second = state.bridges.pulling.expect("the next peer is asked");
    assert_ne!(second, first);
    unanswered(&mut state, second);
    pull(&mut swarm, &mut state);
    assert_eq!(
        state.bridges.pulling, None,
        "both peers lacked it a moment ago"
    );
    drop(state);
    fixture.close();
}

#[test]
fn recovery_probes_keep_peer_progress_across_normal_checks_and_rotate_past_expired_misses() {
    let _lock = ENGINE_FIXTURE_LOCK.lock().unwrap();
    let fixture = Fixture::new("bridge-recovery-fairness");
    let mut swarm = swarm(&fixture.node);
    let mut state = state(&fixture.node, &fixture.path, *swarm.local_peer_id());
    let work = queues();
    let _busy = work.bridges.clone().try_acquire_owned().unwrap();
    let chain = fixture.node.chain_store().unwrap();
    let step = fixture
        .node
        .snapshot_bridges()
        .unwrap()
        .probe_ahead(&chain)
        .unwrap();
    let missing = step.missing.unwrap();
    assert!(missing.recovery_probe);
    state.bridges.missing = Some((missing, Instant::now()));
    for marker in 1..=48 {
        state.sessions.insert(
            PeerId::random(),
            authenticated_session(&fixture, u64::MAX, marker),
        );
    }
    let mut seen = std::collections::HashSet::new();
    for _ in 0..48 {
        pull(&mut swarm, &mut state);
        let peer = state.bridges.pulling.unwrap();
        assert!(
            seen.insert(peer),
            "a later honest peer gets a turn even if earlier cooldowns expired"
        );
        unanswered(&mut state, peer);
        state
            .bridges
            .lacking
            .insert(peer, Instant::now() - LACKING_RETRY);
        completed(
            &fixture.node,
            &mut swarm,
            &mut state,
            &work,
            None,
            Ok(BridgeStep::default()),
        );
        assert_eq!(state.bridges.missing.unwrap().0.source, missing.source);
        assert!(state.bridges.missing.unwrap().0.recovery_probe);
    }
    assert_eq!(seen.len(), 48);
    assert_eq!(fixture.node.verified_sync_height(), None);
    drop(state);
    fixture.close();
}
#[test]
fn recovery_probe_admission_coalesces_repeated_hints_without_adding_workers() {
    let _lock = ENGINE_FIXTURE_LOCK.lock().unwrap();
    let fixture = Fixture::new("bridge-recovery-budget");
    let swarm = swarm(&fixture.node);
    let mut state = state(&fixture.node, &fixture.path, *swarm.local_peer_id());
    for _ in 0..10_000 {
        request_recovery_probe(&mut state);
    }
    assert!(state.bridges.recovery_probe_due);
    assert!(state.bridges.pulled.is_none());
    assert!(state.bridges.queued.is_empty());
    assert!(state.bridges.pulling.is_none());
    state.bridges.recovery_probe_due = false;
    state.bridges.recovery_probe_after = Instant::now() + CHECK_INTERVAL;
    for _ in 0..10_000 {
        request_recovery_probe(&mut state);
    }
    assert!(!state.bridges.recovery_probe_due);
    assert_eq!(fixture.node.verified_sync_height(), None);
    drop(state);
    fixture.close();
}

#[test]
fn a_continuous_vote_queue_cannot_starve_due_periodic_checks() {
    let now = Instant::now();
    let mut lane = BridgeLane::new();
    lane.check_at = now;
    for _ in 0..8 {
        let certificate = votes(2);
        lane.queued_signatures += certificate.signatures().len();
        lane.queued
            .push_back((PeerId::random(), Box::new(certificate)));
    }
    assert!(matches!(
        next_job(&mut lane, now),
        Some(Work::SnapshotBridgeCheck)
    ));
    assert_eq!(
        lane.queued.len(),
        8,
        "the check does not discard offered votes"
    );
    assert_eq!(lane.check_at, now + CHECK_INTERVAL);
    for _ in 0..64 {
        assert!(matches!(
            next_job(&mut lane, now),
            Some(Work::SnapshotBridgeVotes { .. })
        ));
        let certificate = votes(2);
        lane.queued_signatures += certificate.signatures().len();
        lane.queued
            .push_back((PeerId::random(), Box::new(certificate)));
    }
    assert!(matches!(
        next_job(&mut lane, now + CHECK_INTERVAL),
        Some(Work::SnapshotBridgeCheck)
    ));
    assert_eq!(lane.queued.len(), 8);
    assert_eq!(lane.queued_signatures, 16);
    lane.recovery_probe_due = true;
    assert!(matches!(
        next_job(&mut lane, now + CHECK_INTERVAL),
        Some(Work::SnapshotBridgeProbe)
    ));
    assert_eq!(
        lane.queued.len(),
        8,
        "proof discovery still has its existing priority"
    );
}

#[test]
fn a_stalled_outgoing_range_forgets_departed_peer_knowledge_and_can_resend_on_reconnect() {
    let _lock = ENGINE_FIXTURE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let fixture = Fixture::new("bridge-known-peer-churn");
    let mut swarm = swarm(&fixture.node);
    let mut state = state(&fixture.node, &fixture.path, *swarm.local_peer_id());
    let height = fixture.node.head().unwrap().height();
    let stable = PeerId::random();
    state
        .sessions
        .insert(stable, authenticated_session(&fixture, height, 1));
    forward(&mut state, Some(stable), vec![votes(2)]);
    for _ in 0..512 {
        let departed = PeerId::random();
        state
            .sessions
            .insert(departed, authenticated_session(&fixture, height, 2));
        forward(&mut state, Some(departed), vec![votes(2)]);
        state.sessions.remove(&departed);
        flush(&mut swarm, &mut state);
        let range = state.bridges.outgoing.values().next().unwrap();
        assert_eq!(range.known.len(), 1);
        assert_eq!(signers(range, stable), [0, 1]);
        assert!(!range.known.contains_key(&departed));
    }
    state.sessions.remove(&stable);
    flush(&mut swarm, &mut state);
    assert!(
        state
            .bridges
            .outgoing
            .values()
            .next()
            .unwrap()
            .known
            .is_empty()
    );
    state
        .sessions
        .insert(stable, authenticated_session(&fixture, height, 3));
    flush(&mut swarm, &mut state);
    assert_eq!(
        signers(state.bridges.outgoing.values().next().unwrap(), stable),
        [0, 1]
    );
    drop(state);
    fixture.close();
}
