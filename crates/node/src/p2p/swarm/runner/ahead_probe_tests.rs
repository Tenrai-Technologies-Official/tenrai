use super::*;
use crate::chain::{
    bootstrap::ChainStore,
    engine::tests::{directory, manifest, seats},
    engine::{CutEngine, EngineLock},
    snapshot_bridge_tests::grow,
};
use crate::p2p::{
    codec::{TenraiCodec, protocol_for_chain},
    metrics::SwarmMetrics,
    wire::test_wire_limits,
};
use libp2p::request_response::{self, ProtocolSupport};

fn remote(byte: u8, height: u64) -> (PeerId, u64, Hash384) {
    (PeerId::random(), height, Hash384([byte; 48]))
}

fn request_ids(count: usize) -> Vec<OutboundRequestId> {
    let mut behaviour = request_response::Behaviour::with_codec(
        TenraiCodec::new(test_wire_limits(), SwarmMetrics::new()),
        [(protocol_for_chain(Hash384([1; 48])), ProtocolSupport::Full)],
        request_response::Config::default(),
    );
    let peer = PeerId::random();
    (0..count)
        .map(|nonce| {
            behaviour.send_request(&peer, WireRequest::from(PeerMessage::Ping(nonce as u64)))
        })
        .collect()
}

fn test_cuts(label: &str) -> Vec<CutAnnouncement> {
    let path = directory(label);
    let chain = ChainStore::open(&path, &manifest()).unwrap();
    let engine = Arc::new(EngineLock::new(CutEngine::new(chain, seats()).unwrap()));
    grow(&mut engine.write().unwrap(), 3);
    let cuts = NodeHost::new(Arc::clone(&engine)).cuts_from(1, 3).unwrap();
    drop(engine);
    let _ = std::fs::remove_dir_all(&path);
    assert_eq!(cuts.len(), 3);
    cuts
}

fn answered(cuts: Vec<CutAnnouncement>, height: u64, previous: Hash384) -> (AheadProbe, Answer) {
    let peer = PeerId::random();
    let request = request_ids(1)[0];
    let now = Instant::now();
    let mut probe = AheadProbe::default();
    probe.asked(peer, request, height, previous, now);
    let answer = probe.answer(peer, request, PeerMessage::Cuts { cuts }, now);
    (probe, answer)
}

#[test]
fn a_node_far_behind_asks_a_peer_whose_report_lies_beyond_the_grace() {
    let far = remote(1, 1_000 + SYNC_GRACE_CUTS + 1);
    let target = probe_target(1_000, 0, vec![far], 0).unwrap();
    assert_eq!(target, far);
}

#[test]
fn a_node_within_the_grace_or_already_verified_that_far_asks_nobody() {
    let near = remote(1, 1_000 + SYNC_GRACE_CUTS);
    assert_eq!(probe_target(1_000, 0, vec![near], 0), None);

    let far = remote(2, 5_000);
    assert_eq!(
        probe_target(1_000, 5_000 - SYNC_GRACE_CUTS, vec![far], 0),
        None,
        "a certified cut that close to the report already shows the distance"
    );
    assert_eq!(probe_target(1_000, 0, Vec::new(), 0), None);
}

#[test]
fn the_peers_far_ahead_are_asked_in_turn() {
    let mut remotes = vec![remote(1, 9_000), remote(2, 9_000), remote(3, 1_010)];
    let first = probe_target(1_000, 0, remotes.clone(), 0).unwrap();
    let second = probe_target(1_000, 0, remotes.clone(), 1).unwrap();
    let third = probe_target(1_000, 0, remotes.clone(), 2).unwrap();
    assert_ne!(first.0, second.0, "two peers far ahead take turns");
    assert_eq!(first, third);
    remotes.retain(|(_, height, _)| *height == 1_010);
    assert_eq!(
        probe_target(1_000, 0, remotes, 0),
        None,
        "a peer within the grace is never asked"
    );
}

#[test]
fn only_the_one_cut_at_the_height_asked_for_after_the_cut_named_is_checked() {
    let cuts = test_cuts("ahead-probe-binding");
    let (first, second, third) = (cuts[0].clone(), cuts[1].clone(), cuts[2].clone());
    let height = second.candidate.commitment().height();
    let previous = first.candidate.id();
    assert_eq!(second.candidate.commitment().previous_cut_id(), previous);

    let (probe, answer) = answered(vec![second.clone()], height, previous);
    assert!(
        matches!(&answer, Answer::Check { cut, .. } if cut.candidate.id() == second.candidate.id())
    );
    assert!(!probe.idle(), "the probe waits for the check of its cut");

    for (cuts, height, previous, why) in [
        (
            vec![third.clone()],
            height,
            previous,
            "a cut at another height",
        ),
        (
            vec![second.clone()],
            height,
            third.candidate.id(),
            "a cut after another cut",
        ),
        (
            vec![second.clone()],
            height + 1,
            previous,
            "the cut asked before, at the wrong height",
        ),
        (
            vec![second.clone(), third.clone()],
            height,
            previous,
            "more cuts than the one asked for",
        ),
    ] {
        let (probe, answer) = answered(cuts, height, previous);
        assert!(matches!(answer, Answer::Mismatch), "{why}");
        assert!(probe.idle(), "{why} frees the probe");
    }

    let (probe, answer) = answered(Vec::new(), height, previous);
    assert!(
        matches!(answer, Answer::Nothing),
        "a peer without the next cut yet answers none"
    );
    assert!(probe.idle());
}

#[test]
fn a_refusal_frees_the_probe_and_any_other_message_is_a_mismatch() {
    let peer = PeerId::random();
    let request = request_ids(1)[0];
    let now = Instant::now();
    let mut probe = AheadProbe::default();
    probe.asked(peer, request, 2, Hash384([1; 48]), now);
    assert!(matches!(
        probe.answer(peer, request, PeerMessage::Reject(REJECT_BUSY), now),
        Answer::Nothing
    ));
    assert!(probe.idle());

    probe.asked(peer, request, 2, Hash384([1; 48]), now);
    assert!(matches!(
        probe.answer(peer, request, PeerMessage::Ping(7), now),
        Answer::Mismatch
    ));
    assert!(probe.idle());
}

#[test]
fn an_answer_to_another_request_or_from_another_peer_is_not_taken() {
    let peer = PeerId::random();
    let ids = request_ids(2);
    let now = Instant::now();
    let empty = || PeerMessage::Cuts { cuts: Vec::new() };
    let mut probe = AheadProbe::default();
    assert!(matches!(
        probe.answer(peer, ids[0], empty(), now),
        Answer::Unasked
    ));

    probe.asked(peer, ids[0], 2, Hash384([1; 48]), now);
    assert!(matches!(
        probe.answer(peer, ids[1], empty(), now),
        Answer::Unasked
    ));
    assert!(matches!(
        probe.answer(PeerId::random(), ids[0], empty(), now),
        Answer::Unasked
    ));
    assert!(
        !probe.idle(),
        "the open probe still waits for its own answer"
    );
    assert!(matches!(
        probe.answer(peer, ids[0], empty(), now),
        Answer::Nothing
    ));
}

#[test]
fn a_probe_is_freed_when_its_request_fails() {
    let peer = PeerId::random();
    let ids = request_ids(2);
    let mut probe = AheadProbe::default();
    probe.asked(peer, ids[0], 2, Hash384([1; 48]), Instant::now());
    probe.failed(ids[1]);
    assert!(
        !probe.idle(),
        "the failure of another request leaves the probe open"
    );
    probe.failed(ids[0]);
    assert!(probe.idle(), "a timeout or a closed connection frees it");
}

#[test]
fn a_probe_whose_request_went_with_its_peer_is_freed_at_once() {
    let mut tracker = RequestTracker::new(LiveWorkLimits::for_test(
        64 * 1024,
        8 * 1024,
        1_024,
        1_024,
        1_024,
    ));
    let peer = PeerId::random();
    let request = request_ids(1)[0];
    let pending = PendingRequest::ahead_probe(peer);
    assert!(tracker.can_insert_request(ProtocolLane::Sync, &pending));
    assert!(tracker.insert(ProtocolLane::Sync, request, pending));
    assert!(tracker.tracks(ProtocolLane::Sync, request));
    assert!(!tracker.tracks(ProtocolLane::Relay, request));

    let now = Instant::now();
    let mut probe = AheadProbe::default();
    probe.asked(peer, request, 2, Hash384([1; 48]), now);
    assert_eq!(
        probe.release_stale(|request| tracker.tracks(ProtocolLane::Sync, request), now),
        None
    );
    assert!(
        !probe.idle(),
        "a tracked request within its time stays open"
    );

    assert_eq!(tracker.remove_peer(peer).len(), 1);
    assert!(!tracker.tracks(ProtocolLane::Sync, request));
    assert_eq!(
        probe.release_stale(|request| tracker.tracks(ProtocolLane::Sync, request), now),
        None,
        "nothing is left to drop in the tracker"
    );
    assert!(
        probe.idle(),
        "the session's end freed the probe although no failure reached it"
    );
}

#[test]
fn a_probe_that_outlives_its_timeout_is_freed_and_its_request_dropped() {
    let peer = PeerId::random();
    let request = request_ids(1)[0];
    let now = Instant::now();
    let mut probe = AheadProbe::default();
    probe.asked(peer, request, 2, Hash384([1; 48]), now);
    let before = now + AHEAD_PROBE_TIMEOUT - Duration::from_secs(1);
    assert_eq!(probe.release_stale(|_| true, before), None);
    assert!(!probe.idle());

    let late = now + AHEAD_PROBE_TIMEOUT;
    assert_eq!(
        probe.release_stale(|_| true, late),
        Some(request),
        "the tracker drops the request with its slot"
    );
    assert!(probe.idle());
    assert!(
        matches!(
            probe.answer(peer, request, PeerMessage::Cuts { cuts: Vec::new() }, late),
            Answer::Unasked
        ),
        "an answer after that is not taken"
    );
}

#[test]
fn a_check_frees_only_its_own_probe_and_a_check_that_never_ends_times_out() {
    let now = Instant::now();
    let mut probe = AheadProbe {
        stage: Stage::Checking {
            probe: 2,
            since: now,
        },
        ..AheadProbe::default()
    };
    assert!(!probe.checked(1));
    assert!(
        !probe.idle(),
        "an older check leaves the newer probe waiting"
    );
    assert!(probe.checked(2));
    assert!(probe.idle());

    probe.stage = Stage::Checking {
        probe: 3,
        since: now,
    };
    let before = now + AHEAD_PROBE_TIMEOUT - Duration::from_secs(1);
    assert_eq!(probe.release_stale(|_| true, before), None);
    assert!(!probe.idle());
    assert_eq!(
        probe.release_stale(|_| true, now + AHEAD_PROBE_TIMEOUT),
        None
    );
    assert!(
        probe.idle(),
        "a check that never reports back does not hold the probe"
    );
}

#[test]
fn a_check_given_up_after_its_timeout_still_holds_the_only_check_slot() {
    let now = Instant::now();
    let mut probe = AheadProbe::default();
    assert!(probe.ready(now));
    let running = probe.check_permit().expect("the first check gets the slot");
    probe.stage = Stage::Checking {
        probe: 1,
        since: now,
    };
    let late = now + AHEAD_PROBE_TIMEOUT;
    assert_eq!(probe.release_stale(|_| true, late), None);
    assert!(probe.idle(), "the probe gave the check up");
    assert!(
        !probe.ready(late),
        "no probe goes out while that worker still runs"
    );
    assert!(
        probe.check_permit().is_none(),
        "nor does a second check start beside it"
    );
    drop(running);
    assert!(probe.ready(late));
    assert!(probe.check_permit().is_some());
}
