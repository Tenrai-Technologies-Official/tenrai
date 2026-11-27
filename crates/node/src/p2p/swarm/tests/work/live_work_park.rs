use super::flood_tests::work;
use super::*;

fn queue() -> LiveWorkQueue {
    LiveWorkQueue::new(LiveWorkLimits::for_test(400, 200, 100, 400, 400))
}

fn ready(queue: &mut LiveWorkQueue) -> Option<Hash384> {
    match queue.take_ready(Instant::now() + Duration::from_secs(1), |_| false) {
        LiveWorkTake::Ready(taken) => Some(taken.expected_id),
        _ => None,
    }
}

#[test]
fn work_ahead_of_the_local_head_waits_for_the_next_cut() {
    let mut queue = queue();
    let peer = PeerId::random();
    let (id, raw) = work(1, 16);
    assert_eq!(
        queue.enqueue(peer, id, raw.clone(), |_| false),
        Enqueued::Queued
    );
    assert_eq!(ready(&mut queue), Some(id));
    queue.settle(peer, id, LiveWorkOutcome::Neutral, Instant::now());

    assert!(queue.park(peer, id, raw));
    assert_eq!(ready(&mut queue), None, "nothing is tried before the cut");

    queue.cut_installed();
    assert_eq!(ready(&mut queue), Some(id));
}

#[test]
fn parked_work_counts_against_the_share_of_its_peer() {
    let mut queue = queue();
    let peer = PeerId::random();
    let parked: Vec<_> = (1..=2).map(|serial| work(serial, 16)).collect();
    for (id, raw) in &parked {
        assert!(queue.park(peer, *id, raw.clone()));
    }
    let (id, raw) = work(3, 16);

    assert!(
        !queue.park(peer, id, raw.clone()),
        "the share of the peer is used up"
    );
    assert_eq!(queue.enqueue(peer, id, raw, |_| false), Enqueued::Refused);
    assert!(!queue.early.contains_key(&(peer, id)));
}

#[test]
fn work_that_waited_too_long_is_given_up() {
    let mut queue = queue();
    let peer = PeerId::random();
    let (id, raw) = work(1, 16);
    let Some(long_ago) = Instant::now().checked_sub(ANCHOR_WAIT + Duration::from_secs(1)) else {
        return;
    };
    queue.early.insert((peer, id), long_ago);

    assert!(!queue.park(peer, id, raw));
    assert!(queue.early.is_empty());
    assert_eq!(queue.len(), 0);
}

#[test]
fn a_peer_that_leaves_takes_its_parked_work_along() {
    let mut queue = queue();
    let peer = PeerId::random();
    let (id, raw) = work(1, 16);
    assert!(queue.park(peer, id, raw));

    queue.remove_peer(peer);

    assert_eq!(queue.len(), 0);
    assert!(queue.early.is_empty());
    queue.cut_installed();
    assert_eq!(ready(&mut queue), None);
}
