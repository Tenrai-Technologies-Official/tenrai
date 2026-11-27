use super::*;
use tenrai_primitives::Hash384;

fn ticket(marker: u8) -> WorkTicket {
    WorkTicket {
        owner: 1,
        session_generation: 1,
        sync_epoch: 1,
        cut_id: Hash384([0x11; 48]),
        cut_height: 7,
        expected_id: Hash384([marker; 48]),
    }
}

#[test]
fn a_body_is_asked_of_a_second_peer_once_and_within_the_budget() {
    let mut hedges = SyncHedges::default();
    let tickets = (1..=40).map(ticket).collect::<Vec<_>>();

    let first = hedges.take(&tickets[..10], 31);
    assert_eq!(first, tickets[..10]);
    assert!(
        hedges.take(&tickets[..10], 31).is_empty(),
        "no body is asked of a third peer"
    );

    let second = hedges.take(&tickets, 31);
    assert_eq!(second, tickets[10..40]);
    assert_eq!(
        hedges
            .take(&(41..=80).map(ticket).collect::<Vec<_>>(), 31)
            .len(),
        22
    );
    assert!(
        hedges.take(&[ticket(90)], 31).is_empty(),
        "two full requests at most"
    );
}

#[test]
fn bodies_that_arrived_or_were_not_sent_can_be_asked_again() {
    let mut hedges = SyncHedges::default();
    let tickets = (1..=4).map(ticket).collect::<Vec<_>>();
    assert_eq!(hedges.take(&tickets, 31).len(), 4);

    hedges.release(&tickets[..1]);
    hedges.retain(|ticket| ticket != tickets[1]);
    assert_eq!(hedges.take(&tickets, 31), tickets[..2]);
}
