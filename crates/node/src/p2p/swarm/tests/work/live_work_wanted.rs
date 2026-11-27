use super::flood_tests::work;
use super::*;
use std::collections::HashSet;

fn offer(
    queue: &mut LiveWorkQueue,
    peer: PeerId,
    serial: u64,
    wanted: &HashSet<Hash384>,
) -> (Hash384, Enqueued) {
    let (id, raw) = work(serial, 16);
    (id, queue.enqueue(peer, id, raw, |id| wanted.contains(id)))
}

fn take(queue: &mut LiveWorkQueue, now: Instant, wanted: &HashSet<Hash384>) -> Option<Hash384> {
    match queue.take_ready(now, |id| wanted.contains(id)) {
        LiveWorkTake::Ready(taken) => Some(taken.expected_id),
        _ => None,
    }
}

/// The finality starts to wait for the block `work(serial)` makes.
fn want(wanted: &mut HashSet<Hash384>, serial: u64) {
    wanted.insert(work(serial, 16).0);
}

#[test]
fn blocks_the_finality_waits_for_go_first_but_at_most_four_in_a_row() {
    let mut queue = LiveWorkQueue::new(LiveWorkLimits::for_test(
        4_096, 4_096, 100, 100_000, 100_000,
    ));
    let peer = PeerId::random();
    let mut wanted = HashSet::new();
    let others: Vec<Hash384> = (0..2)
        .map(|serial| offer(&mut queue, peer, serial, &wanted).0)
        .collect();
    let needed: Vec<Hash384> = (10..16)
        .map(|serial| {
            want(&mut wanted, serial);
            offer(&mut queue, peer, serial, &wanted).0
        })
        .collect();

    let now = Instant::now() + Duration::from_secs(1);
    let order: Vec<Hash384> = std::iter::from_fn(|| take(&mut queue, now, &wanted)).collect();
    assert_eq!(
        order,
        vec![
            needed[0], needed[1], needed[2], needed[3], others[0], needed[4], needed[5], others[1],
        ],
        "four wanted blocks go ahead of the older ones, then one of those moves"
    );
}

#[test]
fn a_block_wanted_after_it_was_queued_moves_ahead_and_one_nobody_waits_for_keeps_its_order() {
    let mut queue = LiveWorkQueue::new(LiveWorkLimits::for_test(
        4_096, 4_096, 100, 100_000, 100_000,
    ));
    let peer = PeerId::random();
    let mut wanted = HashSet::new();
    let queued: Vec<Hash384> = (0..3)
        .map(|serial| offer(&mut queue, peer, serial, &wanted).0)
        .collect();
    let now = Instant::now() + Duration::from_secs(1);

    wanted.insert(queued[2]);
    assert_eq!(take(&mut queue, now, &wanted), Some(queued[2]));
    assert_eq!(take(&mut queue, now, &wanted), Some(queued[0]));
    assert_eq!(take(&mut queue, now, &wanted), Some(queued[1]));
}

#[test]
fn other_work_leaves_the_reserve_of_the_rate_to_wanted_blocks() {
    // A burst of sixteen blocks with nearly no refill, of which other work leaves two.
    let limits = LiveWorkLimits::for_test(100_000, 100_000, 100, 1_600, 1);
    let mut queue = LiveWorkQueue::new(limits);
    let peer = PeerId::random();
    let mut wanted = HashSet::new();
    for serial in 0..20 {
        offer(&mut queue, peer, serial, &wanted);
    }
    let now = Instant::now() + Duration::from_secs(1);
    let taken = std::iter::from_fn(|| take(&mut queue, now, &wanted)).count();
    assert_eq!(taken, 14, "other work stops two blocks short of the burst");

    for serial in 100..103 {
        want(&mut wanted, serial);
        offer(&mut queue, peer, serial, &wanted);
    }
    let needed = std::iter::from_fn(|| take(&mut queue, now, &wanted)).count();
    assert_eq!(needed, 2, "wanted blocks take the reserve and no more");
}

#[test]
fn a_wanted_block_takes_the_place_of_the_newest_block_of_its_peer_nobody_waits_for() {
    let mut queue = LiveWorkQueue::new(LiveWorkLimits::for_test(1_000, 300, 100, 1_000, 1_000));
    let peer = PeerId::random();
    let mut wanted = HashSet::new();
    let others: Vec<Hash384> = (0..3)
        .map(|serial| offer(&mut queue, peer, serial, &wanted).0)
        .collect();
    assert_eq!(
        offer(&mut queue, peer, 3, &wanted).1,
        Enqueued::Refused,
        "the share of the peer is full"
    );

    for (serial, displaced) in (10..13).zip(others.iter().rev()) {
        want(&mut wanted, serial);
        assert_eq!(
            offer(&mut queue, peer, serial, &wanted).1,
            Enqueued::Displaced {
                peer,
                expected_id: *displaced,
            }
        );
    }
    want(&mut wanted, 13);
    assert_eq!(
        offer(&mut queue, peer, 13, &wanted).1,
        Enqueued::Refused,
        "a share full of wanted blocks stays within its bounds"
    );
    assert_eq!(queue.len(), 3);
}

#[test]
fn a_full_queue_gives_wanted_blocks_the_place_of_others_and_never_the_reverse() {
    let mut queue = LiveWorkQueue::new(LiveWorkLimits::for_test(300, 300, 100, 1_000, 1_000));
    let [first, second, third] = [(); 3].map(|()| PeerId::random());
    let mut wanted = HashSet::new();
    let held: Vec<Hash384> = (0..2)
        .map(|serial| offer(&mut queue, first, serial, &wanted).0)
        .collect();
    want(&mut wanted, 10);
    assert_eq!(offer(&mut queue, second, 10, &wanted).1, Enqueued::Queued);

    want(&mut wanted, 11);
    assert_eq!(
        offer(&mut queue, second, 11, &wanted).1,
        Enqueued::Displaced {
            peer: first,
            expected_id: held[1],
        }
    );
    assert_eq!(
        offer(&mut queue, third, 20, &wanted).1,
        Enqueued::Refused,
        "a block nobody waits for never pushes out a wanted one"
    );
    want(&mut wanted, 12);
    assert_eq!(
        offer(&mut queue, third, 12, &wanted).1,
        Enqueued::Displaced {
            peer: first,
            expected_id: held[0],
        }
    );
    want(&mut wanted, 13);
    assert_eq!(
        offer(&mut queue, third, 13, &wanted).1,
        Enqueued::Refused,
        "a queue of wanted blocks only stays within its bounds"
    );
    assert_eq!(queue.len(), 3);
}
