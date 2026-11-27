use super::*;

fn millis(start: Instant, millis: u64) -> Instant {
    start + Duration::from_millis(millis)
}

/// One request open the whole time, answered with `bytes` bytes of `bodies` bodies every
/// `every` milliseconds, `answers` times.
fn steady(
    rates: &mut SyncRates,
    peer: PeerId,
    start: Instant,
    every: u64,
    bytes: u64,
    bodies: usize,
    answers: u64,
) {
    rates.sent(peer, start);
    for answer in 1..=answers {
        rates.ended(peer, bodies, bytes, true, millis(start, answer * every));
    }
}

fn close(rate: Option<f64>, expected: f64) -> bool {
    rate.is_some_and(|rate| (rate - expected).abs() < expected * 1e-9)
}

fn about(waited: Duration, expected: Duration) -> bool {
    waited.abs_diff(expected) < Duration::from_millis(1)
}

#[test]
fn a_peer_with_requests_open_is_measured_by_what_it_delivered_over_that_time() {
    let (mut rates, peer, start) = (SyncRates::default(), PeerId::random(), Instant::now());
    assert_eq!(rates.rate(&peer), None);

    steady(&mut rates, peer, start, 100, 100_000, 2, 10);

    assert!(close(rates.rate(&peer), 1_000_000.0));
    assert!(close(Some(rates.body_bytes()), 50_000.0));
}

#[test]
fn answers_that_arrive_together_do_not_raise_the_rate() {
    let (mut rates, peer, start) = (SyncRates::default(), PeerId::random(), Instant::now());
    rates.sent(peer, start);
    rates.sent(peer, start);

    rates.ended(peer, 1, 100_000, true, millis(start, 1_000));
    rates.ended(peer, 1, 100_000, false, millis(start, 1_001));

    let rate = rates.rate(&peer).unwrap();
    assert!(
        (150_000.0..300_000.0).contains(&rate),
        "two answers of 100 kB in a second, not {rate}"
    );
}

#[test]
fn time_without_an_open_request_does_not_lower_the_rate() {
    let (mut rates, peer, start) = (SyncRates::default(), PeerId::random(), Instant::now());
    rates.sent(peer, start);
    rates.ended(peer, 10, 500_000, false, millis(start, 500));
    rates.sent(peer, millis(start, 10_000));
    rates.ended(peer, 10, 500_000, false, millis(start, 10_500));

    assert!(close(rates.rate(&peer), 1_000_000.0));
}

#[test]
fn a_request_that_ends_without_bodies_still_counts_its_time() {
    let (mut rates, peer, start) = (SyncRates::default(), PeerId::random(), Instant::now());
    steady(&mut rates, peer, start, 100, 100_000, 2, 10);

    rates.ended(peer, 0, 0, false, millis(start, 5_000));

    assert!(rates.rate(&peer).unwrap() < 300_000.0);
    assert!(
        close(Some(rates.body_bytes()), 50_000.0),
        "a failed request names no body size"
    );
}

#[test]
fn a_long_stall_lowers_the_rate_and_the_next_answers_bring_it_back() {
    let (mut rates, peer, start) = (SyncRates::default(), PeerId::random(), Instant::now());
    rates.sent(peer, start);
    rates.ended(peer, 0, 0, false, millis(start, 30_000));
    rates.sent(peer, millis(start, 30_000));
    rates.ended(peer, 0, 0, false, millis(start, 60_000));
    assert_eq!(rates.owed_limit(&peer), MIN_OWED_BODIES);

    steady(&mut rates, peer, millis(start, 60_000), 100, 100_000, 2, 8);
    assert!(
        rates.rate(&peer).unwrap() > 500_000.0,
        "eight answers at 1 MB/s outweigh a minute without one"
    );
    assert!(rates.owed_limit(&peer) > 2 * MIN_OWED_BODIES);
}

#[test]
fn a_slow_answer_keeps_its_rate_with_the_weight_of_two_seconds() {
    let (mut rates, peer, start) = (SyncRates::default(), PeerId::random(), Instant::now());
    rates.sent(peer, start);
    rates.ended(peer, 20, 1_000_000, false, millis(start, 20_000));
    assert!(close(rates.rate(&peer), 50_000.0));

    rates.sent(peer, millis(start, 20_000));
    rates.ended(peer, 10, 2_000_000, false, millis(start, 22_000));
    let rate = rates.rate(&peer).unwrap();
    assert!(
        (500_000.0..1_000_000.0).contains(&rate),
        "the two seconds at 1 MB/s outweigh the slow answer, not {rate}"
    );
}

#[test]
fn a_peer_owes_at_most_what_it_delivers_in_two_seconds_and_a_slow_one_proportionally_less() {
    let mut rates = SyncRates::default();
    let (fast, slow, crawling, unmeasured) = (
        PeerId::random(),
        PeerId::random(),
        PeerId::random(),
        PeerId::random(),
    );
    let start = Instant::now();
    steady(&mut rates, fast, start, 100, 100_000, 2, 10);
    steady(&mut rates, slow, start, 400, 100_000, 2, 10);
    steady(&mut rates, crawling, start, 10_000, 100_000, 2, 3);

    assert_eq!(
        rates.owed_limit(&fast),
        40,
        "1 MB/s for 2 s in bodies of 50 kB"
    );
    assert_eq!(
        rates.owed_limit(&slow),
        10,
        "a quarter of the rate, a quarter of the bodies"
    );
    assert_eq!(rates.owed_limit(&crawling), MIN_OWED_BODIES);
    assert_eq!(
        rates.owed_limit(&unmeasured),
        PeerSession::bodies_per_request()
    );

    let lan = PeerId::random();
    steady(&mut rates, lan, start, 10, 1_000_000, 20, 10);
    assert_eq!(rates.owed_limit(&lan), MAX_OWED_BODIES);
}

#[test]
fn a_peer_close_to_its_limit_gets_no_tiny_request_but_one_that_owes_nothing_always_gets_some() {
    let (mut rates, peer, start) = (SyncRates::default(), PeerId::random(), Instant::now());
    steady(&mut rates, peer, start, 100, 100_000, 2, 10);
    assert_eq!(rates.owed_limit(&peer), 40);

    assert_eq!(rates.allowance(&peer, 0), 40);
    assert_eq!(rates.allowance(&peer, 30), 10);
    assert_eq!(rates.allowance(&peer, 37), 0);
    assert_eq!(rates.allowance(&peer, 50), 0);

    let crawling = PeerId::random();
    steady(&mut rates, crawling, start, 10_000, 100_000, 2, 3);
    assert_eq!(rates.allowance(&crawling, 0), MIN_OWED_BODIES);
    assert_eq!(rates.allowance(&crawling, 1), 0);
}

#[test]
fn a_request_is_late_after_a_multiple_of_its_expected_delivery_within_fixed_bounds() {
    let mut rates = SyncRates::default();
    let (fast, steady_peer, slow, silent, unmeasured) = (
        PeerId::random(),
        PeerId::random(),
        PeerId::random(),
        PeerId::random(),
        PeerId::random(),
    );
    let start = Instant::now();
    steady(&mut rates, fast, start, 10, 1_000_000, 20, 10);
    steady(&mut rates, steady_peer, start, 100, 100_000, 2, 10);
    steady(&mut rates, slow, start, 1_000, 100_000, 2, 10);
    rates.sent(silent, start);
    rates.ended(silent, 0, 0, false, millis(start, 30_000));
    let ping = Some(Duration::from_millis(300));
    let sent = millis(start, 60_000);
    let after = |due: Instant| due.duration_since(sent);

    let due = rates.due(&fast, 0, 31, ping, sent);
    assert_eq!(
        (after(due.hedge), after(due.stuck)),
        (HEDGE_AFTER.0, STUCK_AFTER.0)
    );

    // 40 bodies of 50 kB at 1 MB/s take 2 s, plus the ping.
    let due = rates.due(&steady_peer, 20, 20, ping, sent);
    assert!(about(after(due.hedge), Duration::from_millis(4_600)));
    assert!(about(after(due.stuck), Duration::from_millis(9_200)));

    let due = rates.due(&slow, 20, 20, ping, sent);
    assert_eq!(
        (after(due.hedge), after(due.stuck)),
        (HEDGE_AFTER.1, STUCK_AFTER.1)
    );
    let due = rates.due(&silent, 0, 4, ping, sent);
    assert_eq!(
        (after(due.hedge), after(due.stuck)),
        (HEDGE_AFTER.1, STUCK_AFTER.1)
    );

    // An unmeasured peer is expected at the assumed rate, with the measured body size.
    let due = rates.due(&unmeasured, 0, 4, None, sent);
    let expected =
        ASSUMED_ROUND_TRIP + Duration::from_secs_f64(4.0 * rates.body_bytes() / ASSUMED_RATE);
    assert!(about(
        after(due.hedge),
        (expected * 2).clamp(HEDGE_AFTER.0, HEDGE_AFTER.1)
    ));
    assert!(about(
        after(due.stuck),
        (expected * 4).clamp(STUCK_AFTER.0, STUCK_AFTER.1)
    ));

    assert_eq!(
        SyncBodyDue::earliest(sent),
        SyncBodyDue {
            hedge: sent + HEDGE_AFTER.0,
            stuck: sent + STUCK_AFTER.0,
        }
    );
}

#[test]
fn the_queue_is_shared_in_proportion_to_what_each_peer_may_owe() {
    assert_eq!(shares(100, &[60, 20, 20]), vec![60, 20, 20]);
    assert_eq!(
        shares(500, &[60, 20, 20]),
        vec![60, 20, 20],
        "never more than allowed"
    );
    assert_eq!(shares(50, &[60, 20, 20]), vec![30, 10, 10]);
    assert_eq!(
        shares(10, &[60, 20, 20]),
        vec![6, 4, 4],
        "at least a small request each"
    );
    assert_eq!(shares(10, &[60, 2, 0]), vec![10, 2, 0]);
    assert_eq!(shares(10, &[0, 0]), vec![0, 0]);
}

#[test]
fn a_forgotten_peer_starts_unmeasured_again() {
    let (mut rates, peer, start) = (SyncRates::default(), PeerId::random(), Instant::now());
    steady(&mut rates, peer, start, 100, 100_000, 2, 10);

    rates.forget(&peer);

    assert_eq!(rates.rate(&peer), None);
    rates.ended(peer, 2, 100_000, false, millis(start, 5_000));
    assert_eq!(
        rates.rate(&peer),
        None,
        "an answer to a request it did not see counts nothing"
    );
}
