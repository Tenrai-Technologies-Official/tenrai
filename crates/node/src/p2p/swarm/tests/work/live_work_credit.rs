use super::flood_tests::{profile_limits, work};
use super::*;

/// One block a minute for the rate and for the budget of peers without credit.
fn slow_queue() -> LiveWorkQueue {
    LiveWorkQueue::new(LiveWorkLimits::for_test(800, 400, 100, 100, 100))
}

fn offer(queue: &mut LiveWorkQueue, peer: PeerId, serial: u64) -> Enqueued {
    let (id, raw) = work(serial, 16);
    queue.enqueue(peer, id, raw, |_| false)
}

fn take(queue: &mut LiveWorkQueue, now: Instant) -> Option<(PeerId, Hash384)> {
    match queue.take_ready(now, |_| false) {
        LiveWorkTake::Ready(taken) => Some((taken.peer, taken.expected_id)),
        _ => None,
    }
}

/// Takes the next block, which must be `peer`'s, and settles it.
fn check(queue: &mut LiveWorkQueue, peer: PeerId, outcome: LiveWorkOutcome, now: Instant) {
    let (owner, id) = take(queue, now).expect("a block is ready");
    assert_eq!(owner, peer);
    queue.settle(owner, id, outcome, now);
}

fn later() -> Instant {
    Instant::now() + Duration::from_secs(3_600)
}

#[test]
fn small_blocks_buy_no_extra_places() {
    let limits = profile_limits();
    let peer = PeerId::random();
    let mut queue = LiveWorkQueue::new(limits);
    let places = (0..10_000)
        .take_while(|serial| offer(&mut queue, peer, *serial) == Enqueued::Queued)
        .count() as u64;
    assert_eq!(places, limits.peer_bytes / limits.work_bytes);
}

#[test]
fn a_full_queue_makes_room_from_the_peer_holding_the_most() {
    let mut queue = LiveWorkQueue::new(LiveWorkLimits::for_test(400, 300, 100, 400, 400));
    let [greedy, second, third, fourth] = [(); 4].map(|()| PeerId::random());
    let mut serial = 0;
    let mut send = |queue: &mut LiveWorkQueue, peer| {
        serial += 1;
        let (id, raw) = work(serial, 16);
        (id, queue.enqueue(peer, id, raw, |_| false))
    };

    let held: Vec<Hash384> = (0..3).map(|_| send(&mut queue, greedy).0).collect();
    assert_eq!(
        send(&mut queue, greedy).1,
        Enqueued::Refused,
        "its own share is spent"
    );
    assert_eq!(send(&mut queue, second).1, Enqueued::Queued);
    assert_eq!(
        send(&mut queue, third).1,
        Enqueued::Displaced {
            peer: greedy,
            expected_id: held[2]
        },
        "the newest block of the largest holder gives way"
    );
    assert_eq!(
        send(&mut queue, fourth).1,
        Enqueued::Displaced {
            peer: greedy,
            expected_id: held[1]
        }
    );
    assert_eq!(
        send(&mut queue, second).1,
        Enqueued::Refused,
        "nobody holds more than it would"
    );
    assert_eq!(queue.len(), 4);

    check(&mut queue, greedy, LiveWorkOutcome::Accepted, later());
    assert_eq!(send(&mut queue, third).1, Enqueued::Queued);
    assert!(matches!(
        send(&mut queue, greedy).1,
        Enqueued::Displaced { peer, .. } if peer != greedy
    ));
    assert!(matches!(
        send(&mut queue, greedy).1,
        Enqueued::Displaced { peer, .. } if peer != greedy
    ));
    assert_eq!(
        send(&mut queue, fourth).1,
        Enqueued::Refused,
        "work without credit never pushes out work with it, however much of it waits"
    );
}

#[test]
fn work_without_credit_never_pushes_out_work_with_credit() {
    let limits = profile_limits();
    let share = limits.peer_bytes / limits.work_bytes;
    let mut queue = LiveWorkQueue::new(limits);
    let credited: Vec<PeerId> = (0..4).map(|_| PeerId::random()).collect();
    let mut serial = 0;
    for peer in &credited {
        serial += 1;
        assert_eq!(offer(&mut queue, *peer, serial), Enqueued::Queued);
        check(&mut queue, *peer, LiveWorkOutcome::Accepted, later());
    }
    for peer in &credited {
        for _ in 0..share {
            serial += 1;
            assert_eq!(offer(&mut queue, *peer, serial), Enqueued::Queued);
        }
    }
    for _ in 0..24 {
        let junk = PeerId::random();
        for _ in 0..share {
            serial += 1;
            if let Enqueued::Displaced { peer, .. } = offer(&mut queue, junk, serial) {
                assert!(
                    !credited.contains(&peer),
                    "junk pushed out work with credit"
                );
            }
        }
    }
    for peer in &credited {
        let held = queue.pending.iter().filter(|work| work.peer == *peer);
        assert_eq!(held.count() as u64, share);
    }
}

#[test]
fn rejected_work_spends_the_unproven_budget_and_leaves_the_rate() {
    let mut queue = slow_queue();
    let [stranger, known] = [(); 2].map(|()| PeerId::random());
    let minute = Duration::from_secs(60);
    let start = later();

    assert_eq!(offer(&mut queue, known, 1), Enqueued::Queued);
    check(&mut queue, known, LiveWorkOutcome::Accepted, start);

    let now = start + minute;
    for (peer, serial) in [(stranger, 2), (stranger, 3), (known, 4)] {
        assert_eq!(offer(&mut queue, peer, serial), Enqueued::Queued);
    }
    check(&mut queue, stranger, LiveWorkOutcome::Rejected, now);
    let (peer, id) = take(&mut queue, now).expect("work is ready");
    assert_eq!(
        peer, known,
        "the rejection left the rate, and work with credit needs nothing else"
    );
    queue.settle(peer, id, LiveWorkOutcome::Accepted, now);
    assert_eq!(
        take(&mut queue, now),
        None,
        "an accepted block used the rate"
    );
    assert_eq!(
        take(&mut queue, now + minute).map(|(peer, _)| peer),
        Some(stranger)
    );
}

#[test]
fn accepted_work_covers_as_many_rejections() {
    let mut queue = slow_queue();
    let [stranger, known] = [(); 2].map(|()| PeerId::random());
    let minute = Duration::from_secs(60);
    let start = later();

    for (serial, at) in [(1, start), (2, start + minute)] {
        assert_eq!(offer(&mut queue, known, serial), Enqueued::Queued);
        check(&mut queue, known, LiveWorkOutcome::Accepted, at);
    }
    let now = start + minute * 2;
    assert_eq!(offer(&mut queue, stranger, 3), Enqueued::Queued);
    check(&mut queue, stranger, LiveWorkOutcome::Rejected, now);
    for serial in 4..6 {
        assert_eq!(offer(&mut queue, known, serial), Enqueued::Queued);
        let (peer, id) =
            take(&mut queue, now).expect("two accepted blocks cover two rejected ones");
        queue.settle(peer, id, LiveWorkOutcome::Rejected, now);
    }
    assert_eq!(offer(&mut queue, known, 6), Enqueued::Queued);
    assert_eq!(take(&mut queue, now), None, "its credit is used up");
    assert_eq!(
        take(&mut queue, now + minute).map(|(peer, _)| peer),
        Some(known)
    );
}

#[test]
fn a_busy_engine_costs_the_rate_as_before_and_nothing_else() {
    let mut queue = slow_queue();
    let peer = PeerId::random();
    let now = later();

    assert_eq!(offer(&mut queue, peer, 1), Enqueued::Queued);
    check(&mut queue, peer, LiveWorkOutcome::Neutral, now);
    assert!(!queue.rate.can_take_at(now, 100), "the try used the rate");
    assert!(queue.unproven.can_take_at(now, 100));
    assert!(queue.credit.is_empty() && queue.taken.is_empty());
}

#[test]
fn credit_belongs_to_one_identity_and_has_a_cap() {
    let mut queue = LiveWorkQueue::new(LiveWorkLimits::for_test(4_000, 400, 100, 100_000, 100_000));
    let [earner, newcomer] = [(); 2].map(|()| PeerId::random());
    let now = later();

    for serial in 0..10 {
        assert_eq!(offer(&mut queue, earner, serial), Enqueued::Queued);
        check(&mut queue, earner, LiveWorkOutcome::Accepted, now);
    }
    assert_eq!(
        queue.credit.get(&earner),
        Some(&400),
        "no more than its queue share"
    );
    assert_eq!(offer(&mut queue, newcomer, 10), Enqueued::Queued);
    check(&mut queue, newcomer, LiveWorkOutcome::Neutral, now);
    assert!(
        !queue.credit.contains_key(&newcomer),
        "a block the node knew earns nothing"
    );
    for serial in 11..15 {
        assert_eq!(offer(&mut queue, earner, serial), Enqueued::Queued);
        check(&mut queue, earner, LiveWorkOutcome::Rejected, now);
    }
    assert!(
        queue.credit.is_empty(),
        "four rejections use up the four blocks it may bank"
    );
}

#[test]
fn a_disconnect_clears_credit_even_for_a_block_still_in_check() {
    let mut queue = slow_queue();
    let peer = PeerId::random();
    let minute = Duration::from_secs(60);
    let start = later();

    assert_eq!(offer(&mut queue, peer, 1), Enqueued::Queued);
    check(&mut queue, peer, LiveWorkOutcome::Accepted, start);
    assert_eq!(offer(&mut queue, peer, 2), Enqueued::Queued);
    let now = start + minute;
    let (_, in_check) = take(&mut queue, now).expect("work with credit is ready");
    queue.remove_peer(peer);
    queue.settle(peer, in_check, LiveWorkOutcome::Accepted, now);
    assert!(
        queue.credit.is_empty(),
        "the late result of the old connection earns nothing"
    );

    for serial in [3, 4] {
        assert_eq!(offer(&mut queue, peer, serial), Enqueued::Queued);
    }
    let next = now + minute;
    check(&mut queue, peer, LiveWorkOutcome::Rejected, next);
    assert_eq!(
        take(&mut queue, next),
        None,
        "back on the unproven budget like any stranger"
    );
}

#[test]
fn relay_may_reach_what_a_cut_registers_while_unproven_work_stays_at_the_target() {
    let limits = profile_limits();
    let per_second = |window_bytes: u64| window_bytes / limits.work_bytes / 60;

    assert_eq!(per_second(limits.unproven_window_bytes), 50);
    assert_eq!(per_second(limits.rate_window_bytes), 100);
}
