use super::*;

fn expected_error<T>(result: io::Result<T>) -> io::Error {
    match result {
        Ok(_) => panic!("protocol violation was accepted"),
        Err(error) => error,
    }
}

#[test]
fn an_invalid_certified_cut_remains_a_peer_fault() {
    let test = fixture("session-invalid-certificate", 2, false);
    let mut session = test.awaiting(9);
    let mut forged = test.cuts[0].clone();
    forged.certificate = test.cuts[1].certificate.clone();

    let error = expected_sync_peer_error(session.accept_cuts(&test.node, vec![forged]));
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    test.close();
}

#[test]
fn a_receipt_for_another_candidate_is_rejected_before_work_fetch() {
    let test = fixture("session-receipt-binding", 2, false);
    let mut session = test.awaiting(9);
    let mut forged = test.cuts[0].clone();
    let commitment = forged.candidate.commitment();
    let outcome_id = if commitment.availability_outcome_id() == Hash384([0xfe; 48]) {
        Hash384([0xfd; 48])
    } else {
        Hash384([0xfe; 48])
    };
    forged.candidate = tenrai_traidag::CutCandidate::new(
        tenrai_traidag::CutCommitment::new(
            commitment.chain_id(),
            commitment.protocol_version(),
            commitment.height(),
            commitment.pacing_slot(),
            commitment.previous_cut_id(),
            commitment.execution_id(),
            commitment.registration_root(),
            commitment.post_state_root(),
            commitment.validator_set_id(),
            commitment.params_hash(),
            commitment.transition_id(),
            outcome_id,
            commitment.availability_certificate_id(),
            commitment.parent_precommit_receipt_id(),
        ),
        forged.candidate.state(),
    )
    .unwrap();

    let error = expected_sync_peer_error(session.accept_cuts(&test.node, vec![forged]));
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(session.take_next_work_request().is_none());
    test.close();
}

#[test]
fn an_empty_body_cut_needs_no_work_and_is_ready_at_once() {
    let test = fixture("session-ready", 2, false);
    let mut session = test.awaiting(9);
    assert_eq!(
        session.accept_cuts(&test.node, test.cuts.clone()).unwrap(),
        CutRangeAcceptance::Accepted,
        "no work is missing, so the range is accepted"
    );
    let ReadyCut::Ready(ready) = session.ready_cut(&test.node).unwrap() else {
        panic!("the cut is ready");
    };
    assert_eq!(ready.candidate.id(), test.cuts[0].candidate.id());
    test.close();
}

#[test]
fn a_cut_that_names_missing_work_asks_for_it_first() {
    let test = fixture("session-missing", 4, true);
    let mut session = test.awaiting(9);
    assert_eq!(
        session.accept_cuts(&test.node, test.cuts.clone()).unwrap(),
        CutRangeAcceptance::Accepted
    );

    let registering = test
        .cuts
        .iter()
        .position(|cut| !cut.registrations.is_empty())
        .expect("one cut registers work");
    if registering == 0 {
        let request = session
            .take_next_work_request()
            .expect("missing work is requested before the cut is applied");
        let PeerMessage::GetWork { ids } = request.message() else {
            panic!("work requests use the sync message");
        };
        assert_eq!(ids.len(), 1);
        assert_eq!(ids[0], test.cuts[0].registrations[0]);
        assert!(
            matches!(session.ready_cut(&test.node).unwrap(), ReadyCut::Waiting),
            "the cut is not ready while its body is missing"
        );
    } else {
        assert!(
            matches!(session.ready_cut(&test.node).unwrap(), ReadyCut::Ready(_)),
            "the leading cut registers nothing and is ready"
        );
    }
    test.close();
}

#[test]
fn delayed_history_is_checked_before_the_session_requests_a_fresh_range() {
    let test = fixture("session-rebase", 2, false);
    let mut session = test.awaiting(9);

    test.node.submit_cut(test.cuts[0].clone()).unwrap();
    test.node.submit_cut(test.cuts[1].clone()).unwrap();
    session.accept_cuts(&test.node, test.cuts.clone()).unwrap();
    let ReadyCut::Stale(stale) = session.ready_cut(&test.node).unwrap() else {
        panic!("the delayed cut is checked against finalized history first");
    };
    assert_eq!(stale.candidate.id(), test.cuts[0].candidate.id());
    assert_eq!(test.node.submit_cut(stale).unwrap(), Acceptance::Known);
    assert!(session.cut_applied(&test.node).unwrap().is_none());

    let ReadyCut::Stale(stale) = session.ready_cut(&test.node).unwrap() else {
        panic!("every historical cut in the range is checked");
    };
    assert_eq!(test.node.submit_cut(stale).unwrap(), Acceptance::Known);
    assert!(session.cut_applied(&test.node).unwrap().is_none());
    test.close();
}

#[test]
fn a_work_body_for_the_wrong_block_is_rejected() {
    let test = fixture("session-wrong-body", 3, true);
    let mut session = test.awaiting(9);
    session.accept_cuts(&test.node, test.cuts.clone()).unwrap();

    let source_path = directory("session-wrong-body-src");
    let mut source = engine(&source_path);
    advance_with_receipt(&mut source);
    mine_to(&mut source, 2, [8; 40], 0);
    let produced = advance_with_receipt(&mut source);
    let foreign = produced.payload.registrations[0].clone();
    drop(source);
    let _ = std::fs::remove_dir_all(&source_path);

    let ticket = WorkTicket {
        owner: u64::MAX,
        session_generation: session.generation(),
        sync_epoch: session.sync_epoch,
        cut_id: test.cuts[0].candidate.id(),
        cut_height: 1,
        expected_id: Hash384([5; 48]),
    };
    session.in_flight.push_back(ticket);
    let error = expected_error(session.accept_work_for(ticket, foreign));
    assert_eq!(
        error.to_string(),
        "work body does not match the requested block"
    );
    test.close();
}

#[test]
fn a_work_body_from_an_old_sync_epoch_is_dropped() {
    let test = fixture("session-stale", 3, true);
    let mut session = test.awaiting(9);
    session.accept_cuts(&test.node, test.cuts.clone()).unwrap();
    let stale = WorkTicket {
        owner: u64::MAX,
        session_generation: session.generation(),
        sync_epoch: session.sync_epoch.wrapping_sub(1),
        cut_id: test.cuts[0].candidate.id(),
        cut_height: 1,
        expected_id: Hash384([5; 48]),
    };
    let payload = fixture("session-stale-body", 3, true);
    let Some(_) = payload
        .cuts
        .iter()
        .find(|cut| !cut.registrations.is_empty())
    else {
        payload.close();
        test.close();
        return;
    };
    assert!(matches!(
        session.accept_work_for(stale, dummy_work(&payload)),
        Ok(WorkResponse::Stale)
    ));
    payload.close();
    test.close();
}

#[test]
fn a_work_body_bound_to_another_cut_height_is_dropped() {
    let test = fixture("session-wrong-height", 3, true);
    let mut session = test.awaiting(9);
    session.accept_cuts(&test.node, test.cuts.clone()).unwrap();
    let raw = dummy_work(&test);
    let ticket = WorkTicket {
        owner: u64::MAX,
        session_generation: session.generation(),
        sync_epoch: session.sync_epoch,
        cut_id: test.cuts[0].candidate.id(),
        cut_height: 2,
        expected_id: raw.header.block_id(),
    };
    session.in_flight.push_back(ticket);

    assert!(matches!(
        session.accept_work_for(ticket, raw),
        Ok(WorkResponse::Stale)
    ));
    assert!(session.buffered.is_empty());
    test.close();
}

/// The first work body any fixture cut registered.
pub(super) fn dummy_work(test: &Fixture) -> crate::chain::follow::RawWorkPayload {
    let path = directory("session-dummy");
    let mut node = engine(&path);
    advance_with_receipt(&mut node);
    mine_to(&mut node, 2, [7; 40], 0);
    let produced = advance_with_receipt(&mut node);
    let work = produced.payload.registrations[0].clone();
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
    let _ = test;
    work
}

#[test]
fn the_next_range_is_asked_for_from_the_last_received_cut() {
    let test = fixture("session-range-ahead", 3, true);
    let mut session = test.awaiting(9);
    session
        .accept_cuts(&test.node, test.cuts[..2].to_vec())
        .unwrap();
    let last = &test.cuts[1];
    let now = Instant::now();
    assert!(matches!(
        session.request_range_ahead_at(now),
        Some(PeerMessage::GetCuts { from_height, from_cut_id, .. })
            if from_height == last.candidate.commitment().height() + 1
                && from_cut_id == last.candidate.id()
    ));
    assert!(
        session.request_range_ahead_at(now).is_none(),
        "one range request at a time"
    );
    session.accept_cut_range(test.cuts[2..].to_vec()).unwrap();
    assert_eq!(session.pending.len(), 3);
    test.close();
}

#[test]
fn the_bodies_of_one_cut_split_into_requests_of_the_size_asked_for() {
    let mut session = PeerSession::new(test_relay_limits());
    for marker in 0..10_u8 {
        session.queued_requests.push_back(WorkTicket {
            owner: 1,
            session_generation: session.generation,
            sync_epoch: session.sync_epoch,
            cut_id: Hash384([1; 48]),
            cut_height: 7,
            expected_id: Hash384([marker; 48]),
        });
    }
    assert_eq!(session.queued_work(), 10);
    assert_eq!(session.queued_heights(), Some((7, 7)));

    let requests = session.take_work_requests_sized(3, 4, |_| true);
    assert_eq!(
        requests
            .iter()
            .map(|request| request.tickets.len())
            .collect::<Vec<_>>(),
        vec![4, 4, 2]
    );
    assert_eq!(session.queued_work(), 0);
    assert_eq!(session.queued_heights(), None);
    assert_eq!(
        session.requeue_work_requests(&requests[1].tickets),
        4,
        "a share nobody served goes back for the next peer"
    );
    assert_eq!(session.queued_heights(), Some((7, 7)));
    assert_eq!(
        session.take_work_requests_sized(3, 0, |_| true)[0]
            .tickets
            .len(),
        1,
        "a request always carries a body"
    );
}

/// A leading cut at height 7 with five bodies queued, and three of the cut after it fetched ahead.
fn leading_and_next() -> PeerSession {
    let mut session = PeerSession::new(test_relay_limits());
    for marker in 1..=5_u8 {
        session.queued_requests.push_back(WorkTicket {
            owner: 1,
            session_generation: session.generation,
            sync_epoch: session.sync_epoch,
            cut_id: Hash384([7; 48]),
            cut_height: 7,
            expected_id: Hash384([marker; 48]),
        });
    }
    session.queue_prefetch(
        Hash384([8; 48]),
        8,
        (11..=13_u8).map(|marker| Hash384([marker; 48])).collect(),
    );
    session
}

fn taken_heights(requests: &[WorkSyncRequest]) -> Vec<u64> {
    requests
        .iter()
        .flat_map(|request| request.tickets.iter().map(|ticket| ticket.cut_height))
        .collect()
}

#[test]
fn a_peer_without_the_cut_fetched_ahead_still_takes_the_bodies_of_the_leading_one() {
    let mut session = leading_and_next();
    assert_eq!(session.queued_heights(), Some((7, 8)));
    let lagging = ServedCuts {
        history_floor: 0,
        height: 7,
    };
    assert!(lagging.holds_any(7, 8) && !lagging.holds(8));

    let requests = session.take_work_requests_sized(4, 2, |height| lagging.holds(height));
    assert_eq!(taken_heights(&requests), vec![7; 5]);
    assert_eq!(
        session.queued_heights(),
        Some((8, 8)),
        "the cut fetched ahead waits for a peer that holds it"
    );
    assert!(
        session
            .take_work_requests_sized(4, 2, |height| lagging.holds(height))
            .is_empty()
    );

    let current = ServedCuts {
        history_floor: 0,
        height: 8,
    };
    let requests = session.take_work_requests_sized(4, 8, |height| current.holds(height));
    assert_eq!(taken_heights(&requests), vec![8; 3]);
    assert_eq!(session.queued_heights(), None);
}

#[test]
fn a_pruned_peer_is_asked_only_for_cuts_above_its_floor_and_the_rest_keeps_its_order() {
    let mut session = leading_and_next();
    let pruned = ServedCuts {
        history_floor: 7,
        height: 9,
    };
    assert!(!pruned.holds(7) && pruned.holds(8));

    let requests = session.take_work_requests_sized(4, 8, |height| pruned.holds(height));
    assert_eq!(taken_heights(&requests), vec![8; 3]);
    assert_eq!(
        session
            .queued_requests
            .iter()
            .map(|ticket| ticket.expected_id)
            .collect::<Vec<_>>(),
        (1..=5_u8)
            .map(|marker| Hash384([marker; 48]))
            .collect::<Vec<_>>(),
        "the leading cut's bodies stay queued in their order"
    );
}

#[test]
fn a_peer_behind_the_leading_cut_or_holding_nothing_is_asked_for_nothing() {
    let mut session = leading_and_next();
    let behind = ServedCuts {
        history_floor: 0,
        height: 6,
    };
    assert!(!behind.holds_any(7, 8));
    assert!(
        session
            .take_work_requests_sized(4, 8, |height| behind.holds(height))
            .is_empty()
    );
    assert_eq!(session.queued_work(), 8);
    let empty = ServedCuts {
        history_floor: 9,
        height: 9,
    };
    assert!(!empty.holds_any(7, 12) && !empty.holds(9));
}

#[test]
fn bodies_shared_out_in_rounds_go_once_each_to_a_peer_that_holds_their_cut() {
    let mut session = leading_and_next();
    let peers = [
        ServedCuts {
            history_floor: 0,
            height: 7,
        },
        ServedCuts {
            history_floor: 7,
            height: 8,
        },
        ServedCuts {
            history_floor: 0,
            height: 8,
        },
    ];
    let mut taken = Vec::new();
    let mut rooms = [2_usize; 3];
    // One request per peer and round, as the bodies of an active sync are shared out.
    while rooms.iter().any(|room| *room > 0) {
        for (index, served) in peers.iter().enumerate() {
            if rooms[index] == 0 {
                continue;
            }
            rooms[index] -= 1;
            match session
                .take_work_requests_sized(1, 2, |height| served.holds(height))
                .pop()
            {
                Some(request) => {
                    taken.extend(request.tickets.iter().map(|ticket| (index, *ticket)))
                }
                None => rooms[index] = 0,
            }
        }
    }

    assert_eq!(session.queued_work(), 0, "every queued body was asked for");
    let ids = taken
        .iter()
        .map(|(_, ticket)| ticket.expected_id)
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(ids.len(), taken.len(), "no body is in two requests");
    assert_eq!(ids.len(), 8);
    assert!(
        taken
            .iter()
            .all(|(index, ticket)| peers[*index].holds(ticket.cut_height))
    );
    assert!(
        taken.iter().any(|(index, _)| *index == 0),
        "the peer that lacks the cut fetched ahead serves the leading one"
    );
}

#[test]
fn requests_within_a_body_allowance_ask_for_no_more_bodies_than_it_allows() {
    let mut session = leading_and_next();

    let requests = session.take_work_requests_within(3, 6);

    assert_eq!(taken_heights(&requests), vec![7, 7, 7, 7, 7, 8]);
    assert_eq!(session.queued_work(), 2);
    assert!(session.take_work_requests_within(3, 0).is_empty());
    assert!(session.take_work_requests_within(0, 10).is_empty());
    let rest = session.take_work_requests_within(1, 100);
    assert_eq!(taken_heights(&rest), vec![8, 8]);
    assert_eq!(session.queued_work(), 0);
}

#[path = "session_announced_bodies.rs"]
mod announced_sync;
