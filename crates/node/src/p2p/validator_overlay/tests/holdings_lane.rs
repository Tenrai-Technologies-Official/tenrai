use super::*;

fn block(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

#[test]
fn every_member_session_hears_of_each_new_block_and_a_slow_one_loses_the_oldest() {
    let (first, second) = (PeerId::random(), PeerId::random());
    let mut lane = HoldingsLane::default();
    lane.members.insert(first, MemberLane::default());
    lane.held(block(1));
    lane.members.insert(second, MemberLane::default());
    lane.held(block(2));
    assert_eq!(lane.members[&first].waiting, [block(1), block(2)]);
    assert_eq!(lane.members[&second].waiting, [block(2)]);

    for marker in 0..MAX_WAITING_PER_MEMBER {
        lane.held(Hash384([u8::try_from(marker % 251).unwrap(); 48]));
    }
    assert_eq!(lane.members[&first].waiting.len(), MAX_WAITING_PER_MEMBER);
    assert_ne!(lane.members[&first].waiting.front(), Some(&block(1)));

    lane.resend_pool();
    assert_eq!(lane.snapshot_due, HashSet::from([first, second]));
}

#[test]
fn members_hear_of_a_private_item_once_and_again_while_it_stays_in_the_pool() {
    let member = PeerId::random();
    let mut lane = HoldingsLane::default();
    lane.members.insert(member, MemberLane::default());
    let now = Instant::now();
    lane.private_items([block(1)], now);
    lane.private_items([block(1)], now + HOLDINGS_INTERVAL);
    assert_eq!(
        lane.members[&member].waiting,
        [block(1)],
        "one report while it is new"
    );

    lane.private_items([block(1)], now + PRIVATE_REPORT_AGAIN);
    assert_eq!(
        lane.members[&member].waiting,
        [block(1), block(1)],
        "a book forgets, so it hears again"
    );

    lane.private_items([], now + PRIVATE_REPORT_AGAIN);
    assert!(
        lane.private_reported.is_empty(),
        "what left the pool is forgotten"
    );
    lane.private_items([block(1)], now + PRIVATE_REPORT_AGAIN);
    assert_eq!(
        lane.members[&member].waiting.len(),
        3,
        "what came back is new"
    );
}

#[test]
fn a_report_goes_out_for_new_blocks_a_new_height_or_a_heartbeat_one_at_a_time() {
    let now = Instant::now();
    let mut member = MemberLane::default();
    assert!(member.due(5, now), "a new session hears the height at once");

    member.sent = Some((now, 5));
    assert!(!member.due(5, now));
    assert!(
        member.due(6, now),
        "a new finalized height goes out at once"
    );
    assert!(member.due(5, now + HEARTBEAT));
    member.waiting.push_back(block(1));
    assert!(member.due(5, now));

    member.sending = true;
    assert!(!member.due(6, now + HEARTBEAT), "one report at a time");
}

#[test]
fn a_member_whose_report_was_on_its_way_hears_the_new_height_once_it_is_answered() {
    let peer = PeerId::random();
    let mut lane = HoldingsLane::default();
    lane.members.insert(peer, MemberLane::default());
    lane.finalized_height = 5;
    assert!(
        !lane.height_due(),
        "a new session hears everything at the next flush"
    );

    lane.members.get_mut(&peer).unwrap().sent = Some((Instant::now(), 5));
    assert!(!lane.height_due());
    lane.finalized_height = 6;
    lane.members.get_mut(&peer).unwrap().sending = true;
    assert!(!lane.height_due(), "one report at a time");
    lane.members.get_mut(&peer).unwrap().sending = false;
    assert!(lane.height_due());
}

#[test]
fn a_member_reports_at_a_bounded_rate() {
    let peer = PeerId::random();
    let now = Instant::now();
    let mut lane = HoldingsLane::default();
    for _ in 0..MAX_REPORTS_PER_SECOND {
        assert!(lane.admit_report(peer, now));
    }
    assert!(!lane.admit_report(peer, now));
    assert!(
        lane.admit_report(PeerId::random(), now),
        "each member has its own budget"
    );
    assert!(lane.admit_report(peer, now + Duration::from_secs(1)));
}
