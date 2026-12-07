use super::flood_tests::work;
use super::*;

/// Two blocks for one peer, four in all; a block costs 100 of a rate that holds four.
fn queue() -> LiveWorkQueue {
    LiveWorkQueue::new(LiveWorkLimits::for_test(400, 200, 100, 400, 400))
}

fn take(queue: &mut LiveWorkQueue, at: Instant, installing: bool) -> Option<Hash384> {
    match queue.take_ready_while(at, |_| false, installing) {
        LiveWorkTake::Ready(taken) => Some(taken.expected_id),
        _ => None,
    }
}

fn later() -> Instant {
    Instant::now() + Duration::from_secs(1)
}

#[test]
fn a_taken_block_keeps_its_place_until_it_is_settled() {
    let (mut queue, at) = (queue(), later());
    let peer = PeerId::random();
    let (first, first_raw) = work(1, 16);
    let (second, second_raw) = work(2, 16);
    let (third, third_raw) = work(3, 16);
    assert_eq!(
        queue.enqueue(peer, first, first_raw.clone(), |_| false),
        Enqueued::Queued
    );
    assert_eq!(
        queue.enqueue(peer, second, second_raw, |_| false),
        Enqueued::Queued
    );
    assert_eq!(take(&mut queue, at, false), Some(first));

    assert_eq!(
        queue.enqueue(peer, third, third_raw.clone(), |_| false),
        Enqueued::Refused,
        "the taken block still holds its place"
    );
    queue.settle(peer, first, LiveWorkOutcome::Busy, at);
    assert!(
        queue.requeue(peer, first, first_raw),
        "a block that found the engine busy gets its place back"
    );

    assert_eq!(take(&mut queue, at, false), Some(second));
    queue.settle(peer, second, LiveWorkOutcome::Accepted, at);
    assert_eq!(
        queue.enqueue(peer, third, third_raw, |_| false),
        Enqueued::Queued
    );
}

#[test]
fn a_block_that_keeps_finding_the_engine_busy_does_not_use_up_the_rate() {
    let (mut queue, at) = (queue(), later());
    let peer = PeerId::random();
    let (id, raw) = work(1, 16);
    assert_eq!(
        queue.enqueue(peer, id, raw.clone(), |_| false),
        Enqueued::Queued
    );
    for _ in 0..10 {
        assert_eq!(take(&mut queue, at, false), Some(id));
        queue.settle(peer, id, LiveWorkOutcome::Busy, at);
        assert!(queue.requeue(peer, id, raw.clone()));
    }
}

#[test]
fn while_a_cut_installs_new_work_goes_ahead_of_work_that_found_the_engine_busy() {
    let (mut queue, at) = (queue(), later());
    let peer = PeerId::random();
    let (busy, busy_raw) = work(1, 16);
    let (fresh, fresh_raw) = work(2, 16);
    assert_eq!(
        queue.enqueue(peer, busy, busy_raw.clone(), |_| false),
        Enqueued::Queued
    );
    assert_eq!(
        take(&mut queue, at, true),
        Some(busy),
        "new work is checked during an install"
    );
    queue.settle(peer, busy, LiveWorkOutcome::Busy, at);
    assert!(queue.requeue(peer, busy, busy_raw));
    assert_eq!(
        take(&mut queue, at, true),
        None,
        "it would only find the engine busy again"
    );

    assert_eq!(
        queue.enqueue(peer, fresh, fresh_raw, |_| false),
        Enqueued::Queued
    );
    assert_eq!(take(&mut queue, at, true), Some(fresh));
    assert_eq!(
        take(&mut queue, at, false),
        Some(busy),
        "taken again once the install is over"
    );
}

#[test]
fn the_room_for_more_blocks_counts_taken_blocks_and_those_on_their_way() {
    let (mut queue, at) = (queue(), later());
    let (peer, other) = (PeerId::random(), PeerId::random());
    assert_eq!(queue.room_for(peer, (0, 0)), 2);
    let (id, raw) = work(1, 16);
    assert_eq!(queue.enqueue(peer, id, raw, |_| false), Enqueued::Queued);
    assert_eq!(take(&mut queue, at, false), Some(id));

    assert_eq!(
        queue.room_for(peer, (0, 0)),
        1,
        "the taken block keeps its place"
    );
    assert_eq!(
        queue.room_for(peer, (100, 100)),
        0,
        "one more is on its way"
    );
    assert_eq!(
        queue.room_for(other, (0, 300)),
        0,
        "the whole queue is spoken for"
    );
    queue.settle(peer, id, LiveWorkOutcome::Accepted, at);
    assert_eq!(queue.room_for(peer, (0, 0)), 2);
}

#[test]
fn a_peer_that_leaves_frees_the_places_of_its_taken_blocks_once() {
    let (mut queue, at) = (queue(), later());
    let peer = PeerId::random();
    let (id, raw) = work(1, 16);
    assert_eq!(queue.enqueue(peer, id, raw, |_| false), Enqueued::Queued);
    assert_eq!(take(&mut queue, at, false), Some(id));

    queue.remove_peer(peer);
    assert_eq!(queue.room_for(peer, (0, 0)), 2);
    queue.settle(peer, id, LiveWorkOutcome::Accepted, at);
    assert_eq!(
        queue.room_for(peer, (0, 0)),
        2,
        "a late answer frees nothing again"
    );
}
