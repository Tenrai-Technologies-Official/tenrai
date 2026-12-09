use super::*;

#[test]
fn the_next_cut_fetched_ahead_is_staged_without_asking_again() {
    let test = fixture("session-prefetch", 3, true);
    let mut session = test.awaiting(9);
    session.accept_cuts(&test.node, test.cuts.clone()).unwrap();
    let next = &test.cuts[1];
    let (cut_id, cut_height, ids) = session
        .prefetch_candidate()
        .expect("the leading cut asks for nothing more");
    assert_eq!(cut_id, next.candidate.id());
    assert_eq!(cut_height, next.candidate.commitment().height());
    assert_eq!(ids, next.registrations);
    session.start_prefetch(cut_id, cut_height, ids);
    let request = session
        .take_work_requests(3)
        .pop()
        .expect("the next cut's body is asked for");
    let raw = dummy_work(&test);
    assert_eq!(raw.header.block_id(), request.tickets[0].expected_id);
    assert!(matches!(
        session.accept_work_for(request.tickets[0], raw),
        Ok(WorkResponse::Accepted)
    ));

    test.node.submit_cut(test.cuts[0].clone()).unwrap();
    session.cut_applied(&test.node).unwrap();

    assert!(session.prefetch.is_empty());
    assert!(
        session.queued_requests.is_empty(),
        "the plan found the body it needs"
    );
    assert_eq!(session.buffered.len(), 1);
    test.close();
}

#[test]
fn a_body_still_on_its_way_when_its_cut_is_planned_is_not_asked_for_again() {
    let test = fixture("session-prefetch-in-flight", 3, true);
    let mut session = test.awaiting(9);
    session.accept_cuts(&test.node, test.cuts.clone()).unwrap();
    let (cut_id, cut_height, ids) = session.prefetch_candidate().unwrap();
    session.start_prefetch(cut_id, cut_height, ids);
    let request = session.take_work_requests(3).pop().unwrap();
    let asked = request.tickets[0];

    test.node.submit_cut(test.cuts[0].clone()).unwrap();
    session.cut_applied(&test.node).unwrap();

    assert!(session.prefetch.is_empty());
    assert!(
        session.queued_requests.is_empty(),
        "the plan waits for the answer already on its way"
    );
    assert!(session.awaits_body(asked));
    let raw = dummy_work(&test);
    assert!(matches!(
        session.accept_work_for(asked, raw.clone()),
        Ok(WorkResponse::Accepted)
    ));
    assert_eq!(session.buffered.len(), 1);
    assert_ne!(
        session.buffered[0].ticket.owner, 0,
        "the body joins the plan under its own ticket"
    );
    assert!(
        matches!(session.accept_work_for(asked, raw), Ok(WorkResponse::Stale)),
        "a second copy counts for nothing"
    );
    test.close();
}

#[test]
fn a_body_asked_for_ahead_goes_back_to_its_plan_when_unanswered() {
    let test = fixture("session-prefetch-requeue", 3, true);
    let mut session = test.awaiting(9);
    session.accept_cuts(&test.node, test.cuts.clone()).unwrap();
    let (cut_id, cut_height, ids) = session.prefetch_candidate().unwrap();
    session.start_prefetch(cut_id, cut_height, ids);
    let request = session.take_work_requests(3).pop().unwrap();
    test.node.submit_cut(test.cuts[0].clone()).unwrap();
    session.cut_applied(&test.node).unwrap();

    assert_eq!(session.requeue_work_requests(&request.tickets), 1);
    let again = session
        .take_work_requests(3)
        .pop()
        .expect("the plan asks for the body once more");
    assert_eq!(again.tickets[0].expected_id, request.tickets[0].expected_id);
    assert_ne!(again.tickets[0].owner, 0);
    test.close();
}

#[test]
fn a_busy_answer_queues_fetched_ahead_work_again_and_a_reset_drops_it() {
    let test = fixture("session-prefetch-reset", 3, true);
    let mut session = test.awaiting(9);
    session.accept_cuts(&test.node, test.cuts.clone()).unwrap();
    let (cut_id, cut_height, ids) = session.prefetch_candidate().unwrap();
    session.start_prefetch(cut_id, cut_height, ids);
    let request = session.take_work_requests(3).pop().unwrap();
    assert_eq!(
        session.prefetch_candidate().map(|(cut_id, _, _)| cut_id),
        Some(test.cuts[2].candidate.id()),
        "the cut after it is fetched ahead next"
    );

    assert_eq!(session.requeue_work_requests(&request.tickets), 1);
    assert_eq!(
        session.take_work_requests(3).pop(),
        Some(request),
        "the same body is asked for again"
    );

    session.reset_sync().unwrap();
    assert!(session.prefetch.is_empty());
    assert!(session.take_work_requests(3).is_empty());
    test.close();
}

#[test]
fn the_cuts_after_the_leading_one_are_fetched_ahead_in_order() {
    let test = fixture("session-prefetch-several", 4, true);
    let mut session = test.awaiting(9);
    session.accept_cuts(&test.node, test.cuts.clone()).unwrap();
    let (cut_id, cut_height, ids) = session.prefetch_candidate().unwrap();
    assert_eq!(cut_id, test.cuts[1].candidate.id());
    session.start_prefetch(cut_id, cut_height, ids);
    assert!(
        session.prefetch_candidate().is_none(),
        "the next cut waits until the one before asked for all of its bodies"
    );
    let request = session.take_work_requests(3).pop().unwrap();
    assert_eq!(request.tickets[0].cut_height, cut_height);
    for next in &test.cuts[2..] {
        let (cut_id, cut_height, ids) = session
            .prefetch_candidate()
            .expect("the cut after is fetched ahead");
        assert_eq!(
            (cut_id, cut_height),
            (next.candidate.id(), next.candidate.commitment().height())
        );
        session.start_prefetch(cut_id, cut_height, ids);
    }
    assert!(
        session.prefetch_candidate().is_none(),
        "no pending cut is left"
    );
    assert_eq!(session.prefetch.len(), test.cuts.len() - 1);

    test.node.submit_cut(test.cuts[0].clone()).unwrap();
    session.cut_applied(&test.node).unwrap();
    assert_eq!(
        session.prefetch.len(),
        test.cuts.len() - 2,
        "the plan of the next cut takes only its own bodies fetched ahead"
    );
    test.close();
}

#[test]
fn cuts_fetched_ahead_after_the_first_stay_within_their_byte_bound() {
    fn owed_ahead(bodies: u16) -> bool {
        let test = fixture(&format!("session-prefetch-bound-{bodies}"), 3, true);
        let mut session = test.awaiting(9);
        session.accept_cuts(&test.node, test.cuts.clone()).unwrap();
        let next = &test.cuts[1];
        let ids = (0..bodies)
            .map(|marker| {
                let mut id = [0; 48];
                id[..2].copy_from_slice(&marker.to_be_bytes());
                Hash384(id)
            })
            .collect();
        session.queue_prefetch(
            next.candidate.id(),
            next.candidate.commitment().height(),
            ids,
        );
        while !session.take_work_requests(3).is_empty() {}
        let offered = session.prefetch_candidate().is_some();
        test.close();
        offered
    }
    // 32 MiB hold about 509 bodies of the largest size.
    assert!(owed_ahead(400), "a cut within the bound is fetched ahead");
    assert!(
        !owed_ahead(600),
        "one past the bound waits until earlier bodies are used"
    );
}

#[test]
fn a_reset_invalidates_everything_the_peer_still_owes() {
    let test = fixture("session-reset", 3, true);
    let mut session = test.awaiting(9);
    session.accept_cuts(&test.node, test.cuts.clone()).unwrap();
    let epoch = session.sync_epoch;

    session.reset_sync().unwrap();
    assert!(session.pending.is_empty());
    assert!(session.in_flight.is_empty());
    assert!(session.queued_requests.is_empty());
    assert!(session.cut_request.is_none());
    assert_ne!(session.sync_epoch, epoch, "the epoch moves on a reset");
    test.close();
}

#[test]
fn a_stale_validation_completion_loses_its_owner_after_reset() {
    let test = fixture("session-stale-validation-owner", 3, true);
    let mut session = test.awaiting(9);
    session.accept_cuts(&test.node, test.cuts.clone()).unwrap();
    test.node.submit_cut(test.cuts[0].clone()).unwrap();
    session.cut_applied(&test.node).unwrap();
    let ticket = session
        .take_next_work_request()
        .expect("the staged cut requests its work")
        .tickets[0];
    session.validating_work = vec![ticket];
    assert!(session.owns_work_validation(ticket));

    session.reset_sync().unwrap();

    assert!(!session.owns_work_validation(ticket));
    assert_eq!(session.take_retired_stage(), Some(ticket.into()));
    test.close();
}

#[test]
fn a_local_work_failure_restarts_without_holding_the_validation_slot() {
    let test = fixture("session-work-retry", 3, true);
    let mut session = test.awaiting(9);
    session.accept_cuts(&test.node, test.cuts.clone()).unwrap();
    test.node.submit_cut(test.cuts[0].clone()).unwrap();
    session.cut_applied(&test.node).unwrap();
    let ticket = session
        .take_next_work_request()
        .expect("the staged cut requests its work")
        .tickets[0];
    session.validating_work = vec![ticket];

    let next = session.retry_after_work_failure(&test.node).unwrap();
    assert!(session.validating_work.is_empty());
    assert!(session.pending_validation.is_none());
    assert!(next.is_none());
    assert!(
        session.request_sync(&test.node).unwrap().is_none(),
        "the failed source waits while another source is selected"
    );
    test.close();
}

#[test]
fn a_requeued_request_goes_back_to_the_front() {
    let test = fixture("session-requeue", 4, true);
    let mut session = test.awaiting(9);
    session.accept_cuts(&test.node, test.cuts.clone()).unwrap();
    let Some(ticket) = session.in_flight.front().copied() else {
        test.close();
        return;
    };
    assert!(session.requeue_work_request(ticket));
    assert_eq!(session.queued_requests.front().copied(), Some(ticket));
    assert!(!session.requeue_work_request(ticket), "only once");
    test.close();
}

#[test]
fn a_refused_range_is_asked_for_again() {
    let test = fixture("session-refused-range", 3, false);
    let mut session = test.awaiting(9);
    let epoch = session.sync_epoch;

    session.release_cut_request();
    session.defer(Deferred::Range);
    assert!(
        session.deferred(Deferred::Range),
        "a refused peer waits for the next dispatch tick"
    );
    assert!(
        !session.deferred(Deferred::Bodies),
        "a refused range does not hold back body requests"
    );

    session.resume();
    let Some(PeerMessage::GetCuts { from_height, .. }) = session.request_sync(&test.node).unwrap()
    else {
        panic!("a refused range left the session with nothing to ask");
    };
    assert_eq!(from_height, test.node.head().unwrap().height() + 1);
    assert_eq!(session.sync_epoch, epoch, "a refusal is not a reset");
    test.close();
}

#[test]
fn a_refused_body_keeps_the_range_it_belongs_to() {
    let test = fixture("session-refused-body", 4, true);
    let mut session = test.awaiting(9);
    session.accept_cuts(&test.node, test.cuts.clone()).unwrap();
    let Some(ticket) = session.in_flight.front().copied() else {
        test.close();
        return;
    };
    let pending = session.pending.len();
    let epoch = session.sync_epoch;

    assert!(session.requeue_work_request(ticket));
    assert_eq!(session.queued_requests.front().copied(), Some(ticket));
    assert!(!session.in_flight.contains(&ticket));
    assert_eq!(session.pending.len(), pending, "the range survives");
    assert_eq!(session.sync_epoch, epoch, "a refusal is not a reset");
    test.close();
}

#[test]
fn only_incompatibility_ends_a_session() {
    use crate::p2p::swarm::runner::{
        REJECT_BUSY, REJECT_INCOMPATIBLE, REJECT_PROTOCOL, REJECT_UNAVAILABLE,
    };
    use crate::p2p::swarm::runner::{Refused, refusal_of};

    assert_eq!(refusal_of(REJECT_BUSY), Refused::Transient);
    assert_eq!(refusal_of(REJECT_UNAVAILABLE), Refused::Transient);
    assert_eq!(refusal_of(REJECT_PROTOCOL), Refused::Request);
    assert_eq!(refusal_of(REJECT_INCOMPATIBLE), Refused::Incompatible);
}

#[test]
fn a_busy_peer_gets_no_more_body_requests_than_it_answers() {
    let mut session = PeerSession::new(test_relay_limits());
    let now = Instant::now();
    assert_eq!(session.body_request_room_at(0, now), WORK_REQUEST_WINDOW);

    session.back_off_body_requests_at(1, now);
    assert_eq!(
        session.body_request_room_at(1, now),
        0,
        "the next request waits for the running answer"
    );
    assert_eq!(session.body_request_room_at(0, now), 1);

    for _ in 0..BODY_WINDOW_PROBE_ANSWERS {
        session.body_request_answered();
    }
    assert_eq!(
        session.body_request_room_at(0, now),
        2,
        "a run of answers offers one more request"
    );
}

#[test]
fn a_busy_peer_with_nothing_running_is_asked_again_later() {
    let mut session = PeerSession::new(test_relay_limits());
    let now = Instant::now();

    session.back_off_body_requests_at(0, now);
    assert_eq!(session.body_request_room_at(0, now), 0);
    assert_eq!(
        session.body_request_room_at(0, now + BODY_RETRY_INITIAL),
        WORK_REQUEST_WINDOW
    );

    session.back_off_body_requests_at(0, now);
    assert_eq!(
        session.body_request_room_at(0, now + BODY_RETRY_INITIAL),
        0,
        "the wait doubles"
    );
    session.body_request_answered();
    assert_eq!(
        session.body_request_room_at(0, now),
        WORK_REQUEST_WINDOW,
        "an answer ends the wait"
    );
}
