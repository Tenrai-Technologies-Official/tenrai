use super::*;

#[test]
fn exact_body_selection_preserves_leading_and_prefetch_ticket_bindings() {
    let mut session = leading_and_next();
    let selected = [Hash384([2; 48]), Hash384([4; 48]), Hash384([12; 48])];
    assert!(session.has_queued_work_matching(|ticket| selected.contains(&ticket.expected_id)));
    let requests =
        session.take_work_requests_matching(3, 1, |ticket| selected.contains(&ticket.expected_id));
    let tickets = requests
        .iter()
        .flat_map(|request| &request.tickets)
        .copied()
        .collect::<Vec<_>>();
    assert_eq!(
        tickets
            .iter()
            .map(|ticket| ticket.expected_id)
            .collect::<Vec<_>>(),
        selected
    );
    assert!(
        tickets
            .iter()
            .all(|ticket| ticket.session_generation == session.generation()
                && ticket.sync_epoch == session.sync_epoch)
    );
    assert_eq!(
        (tickets[0].owner, tickets[0].cut_height, tickets[0].cut_id),
        (1, 7, Hash384([7; 48]))
    );
    assert_eq!(
        (tickets[2].owner, tickets[2].cut_height, tickets[2].cut_id),
        (0, 8, Hash384([8; 48]))
    );
    assert!(!session.has_queued_work_matching(|ticket| selected.contains(&ticket.expected_id)));
    assert_eq!(session.queued_work(), 5);
    assert_eq!(session.requeue_work_requests(&tickets), 3);
    let retry =
        session.take_work_requests_matching(3, 1, |ticket| selected.contains(&ticket.expected_id));
    assert_eq!(
        retry
            .iter()
            .flat_map(|request| &request.tickets)
            .copied()
            .collect::<Vec<_>>(),
        tickets
    );
    let rest = session.take_work_requests(3);
    assert_eq!(
        rest.iter()
            .flat_map(|request| &request.tickets)
            .map(|ticket| ticket.expected_id)
            .collect::<Vec<_>>(),
        [1, 3, 5, 11, 13].map(|marker| Hash384([marker; 48]))
    );
}

#[test]
fn unrelated_hints_do_not_create_or_consume_tickets() {
    let mut session = leading_and_next();
    assert!(!session.has_queued_work_matching(|ticket| ticket.expected_id == Hash384([99; 48])));
    assert!(
        session
            .take_work_requests_matching(usize::MAX, usize::MAX, |ticket| ticket.expected_id
                == Hash384([99; 48]))
            .is_empty()
    );
    assert_eq!(session.queued_work(), 8);
    assert!(session.in_flight.is_empty());
    let requests = session.take_work_requests_matching(0, usize::MAX, |_| true);
    assert!(requests.is_empty());
    assert_eq!(session.queued_work(), 8);
}
