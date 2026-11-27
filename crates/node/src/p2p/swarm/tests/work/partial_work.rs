use super::*;
use crate::p2p::compact_work::{
    CompactWork,
    tests::{block, transaction},
};
use crate::p2p::swarm::live_work::LiveWorkLimits;

const PER_PEER: usize = 16;
const CUT: Duration = Duration::from_millis(2_500);

/// Blocks of one byte, so the limits count blocks: sixteen per peer, 256 in all.
fn queue() -> PartialWorkQueue {
    let per_peer = u64::try_from(PER_PEER).unwrap();
    PartialWorkQueue::new(LiveWorkLimits::for_test(256, per_peer, 1, 1, 1), CUT)
}

fn partial(marker: u8) -> PartialWork {
    CompactWork::of(&block(vec![transaction(marker, 4)])).with_candidates(vec![None])
}

fn waiting(queue: &mut PartialWorkQueue, peer: PeerId, markers: std::ops::Range<u8>, now: Instant) {
    for marker in markers {
        assert!(queue.push(peer, Box::new(partial(marker)), now).is_ok());
    }
}

#[test]
fn the_blocks_of_one_sender_leave_in_requests_of_eight() {
    let (peer, now) = (PeerId::random(), Instant::now());
    let mut queue = queue();
    waiting(&mut queue, peer, 1..11, now);

    assert_eq!(queue.ready(now), vec![peer]);
    assert_eq!(queue.batch_for(peer, now), MAX_LIVE_WORK_IDS);
    let first = queue.take(peer, MAX_LIVE_WORK_IDS, |_| false);
    assert_eq!(first.len(), MAX_LIVE_WORK_IDS);
    assert_eq!(first[0].block_id(), partial(1).block_id());
    assert_eq!(queue.batch_for(peer, now), 2);
    assert_eq!(queue.take(peer, 2, |_| false).len(), 2);
    assert_eq!(queue.len(), 0);
    assert!(queue.ready(now).is_empty());
}

#[test]
fn the_blocks_the_finality_waits_for_ask_for_their_transactions_first() {
    let (peer, now) = (PeerId::random(), Instant::now());
    let mut queue = queue();
    waiting(&mut queue, peer, 1..11, now);
    let wanted = [partial(9).block_id(), partial(10).block_id()];
    let ids = |taken: Vec<PartialWork>| taken.iter().map(PartialWork::block_id).collect::<Vec<_>>();

    assert_eq!(
        ids(queue.take(peer, 3, |id| wanted.contains(id))),
        [9, 10, 1].map(|marker| partial(marker).block_id())
    );
    assert_eq!(
        ids(queue.take(peer, MAX_LIVE_WORK_IDS, |_| false)),
        (2..9)
            .map(|marker| partial(marker).block_id())
            .collect::<Vec<_>>(),
        "the others keep their order"
    );
}

#[test]
fn a_sender_holds_at_most_its_share_of_waiting_blocks() {
    let (peer, now) = (PeerId::random(), Instant::now());
    let mut queue = queue();
    let room = u8::try_from(PER_PEER).unwrap();
    waiting(&mut queue, peer, 1..room + 1, now);

    let refused = queue.push(peer, Box::new(partial(room + 1)), now);
    assert_eq!(
        refused.map_err(|back| back.block_id()),
        Err(partial(room + 1).block_id())
    );
    assert!(
        queue
            .push(PeerId::random(), Box::new(partial(room + 1)), now)
            .is_ok()
    );
}

#[test]
fn a_busy_sender_is_asked_later_each_time_and_then_given_up() {
    let (peer, now) = (PeerId::random(), Instant::now());
    let mut queue = queue();
    waiting(&mut queue, peer, 1..2, now);

    let mut wait = BUSY_RETRY;
    for _ in 0..MAX_BUSY_ANSWERS {
        let taken = queue.take(peer, 1, |_| false);
        assert!(queue.busy(peer, taken, now).is_empty());
        assert!(
            queue
                .ready(now + wait - Duration::from_millis(1))
                .is_empty()
        );
        assert_eq!(queue.ready(now + wait), vec![peer]);
        wait *= 2;
    }
    let taken = queue.take(peer, 1, |_| false);
    let given_up = queue.busy(peer, taken, now);
    assert_eq!(given_up.len(), 1);
    assert_eq!(queue.len(), 0);
}

#[test]
fn an_answer_lets_the_next_request_go_at_once() {
    let (peer, now) = (PeerId::random(), Instant::now());
    let mut queue = queue();
    waiting(&mut queue, peer, 1..3, now);

    let taken = queue.take(peer, 1, |_| false);
    assert!(queue.busy(peer, taken, now).is_empty());
    assert!(queue.ready(now).is_empty());
    queue.answered(peer);
    assert_eq!(queue.ready(now), vec![peer]);
    assert_eq!(queue.batch_for(peer, now), 2);
}

#[test]
fn a_block_that_waited_too_long_is_fetched_anew() {
    let (peer, now) = (PeerId::random(), Instant::now());
    let mut queue = queue();
    waiting(&mut queue, peer, 1..2, now);
    waiting(&mut queue, peer, 2..3, now + Duration::from_secs(2));

    assert!(queue.expire(now + CUT * 2).is_empty());
    let expired = queue.expire(now + CUT * 2 + Duration::from_millis(1));
    assert_eq!(expired, vec![(peer, partial(1).block_id())]);
    assert_eq!(queue.len(), 1);
}

#[test]
fn a_sender_that_left_takes_its_waiting_blocks_along() {
    let (peer, other, now) = (PeerId::random(), PeerId::random(), Instant::now());
    let mut queue = queue();
    waiting(&mut queue, peer, 1..4, now);
    waiting(&mut queue, other, 4..5, now);

    queue.remove_peer(peer);
    assert_eq!(queue.len(), 1);
    assert_eq!(queue.ready(now), vec![other]);
}

#[test]
fn busy_reply_cannot_exceed_global_budget_after_another_peer_fills_freed_places() {
    let now = Instant::now();
    let peer = PeerId::random();
    let other = PeerId::random();
    let mut queue = PartialWorkQueue::new(LiveWorkLimits::for_test(16, 16, 1, 1, 1), CUT);
    waiting(&mut queue, peer, 1..9, now);
    waiting(&mut queue, other, 9..17, now);
    let in_flight = queue.take(peer, 4, |_| false);
    assert_eq!(queue.len(), 12);
    waiting(&mut queue, other, 17..21, now);
    assert_eq!(queue.len(), 16);
    let returned = queue.busy(peer, in_flight, now);
    assert_eq!(
        returned
            .iter()
            .map(PartialWork::block_id)
            .collect::<Vec<_>>(),
        (1..5).map(|n| partial(n).block_id()).collect::<Vec<_>>()
    );
    assert_eq!(queue.len(), 16);
    assert_eq!(queue.peers[&peer].partials.len(), 4);
}

#[test]
fn busy_reply_cannot_exceed_its_peer_share_after_refill() {
    let now = Instant::now();
    let peer = PeerId::random();
    let mut queue = queue();
    waiting(&mut queue, peer, 1..17, now);
    let in_flight = queue.take(peer, 8, |_| false);
    waiting(&mut queue, peer, 17..25, now);
    let returned = queue.busy(peer, in_flight, now);
    assert_eq!(returned.len(), 8);
    assert_eq!(queue.len(), PER_PEER);
    assert_eq!(queue.peers[&peer].partials.len(), PER_PEER);
    assert!(
        queue
            .push(PeerId::random(), Box::new(partial(25)), now)
            .is_ok()
    );
}

#[test]
fn busy_retry_keeps_only_available_prefix_and_returns_every_overflow_id_in_order() {
    let now = Instant::now();
    let peer = PeerId::random();
    let mut queue = queue();
    waiting(&mut queue, peer, 1..17, now);
    let in_flight = queue.take(peer, 8, |_| false);
    waiting(&mut queue, peer, 17..22, now);
    assert_eq!(queue.peers[&peer].partials.len(), 13);
    let returned = queue.busy(peer, in_flight, now);
    assert_eq!(
        returned
            .iter()
            .map(PartialWork::block_id)
            .collect::<Vec<_>>(),
        (4..9).map(|n| partial(n).block_id()).collect::<Vec<_>>()
    );
    assert_eq!(queue.len(), PER_PEER);
    let kept = queue.take(peer, 3, |_| false);
    assert_eq!(
        kept.iter().map(PartialWork::block_id).collect::<Vec<_>>(),
        (1..4).map(|n| partial(n).block_id()).collect::<Vec<_>>()
    );
    assert_eq!(queue.len(), 13);
}
