use super::*;

#[test]
fn without_a_rate_nothing_waits() {
    let pace = Pace::new(0);
    let stop = AtomicBool::new(false);
    assert!(pace.take(10_000_000, &stop) < Duration::from_millis(5));
}

#[test]
fn a_full_bucket_lets_one_interval_through_and_then_holds_to_the_rate() {
    // Full at 25,000: one cut interval at 10,000 a second.
    let pace = Pace::new(10_000);
    let stop = AtomicBool::new(false);
    assert!(pace.take(25_000, &stop) < Duration::from_millis(20));
    // Empty now, so 2,000 more wait about 0.2 s.
    let waited = pace.take(2_000, &stop);
    assert!(
        waited >= Duration::from_millis(150) && waited < Duration::from_secs(1),
        "waited {waited:?}"
    );
}

#[test]
fn a_part_larger_than_the_bucket_waits_for_a_full_one_only() {
    let pace = Pace::new(1_000);
    let stop = AtomicBool::new(false);
    assert!(pace.take(100_000, &stop) < Duration::from_millis(20));
}

#[test]
fn a_stop_ends_the_wait() {
    let pace = Pace::new(1);
    let stop = AtomicBool::new(false);
    pace.take(2, &stop);
    stop.store(true, Ordering::Release);
    assert!(pace.take(1_000, &stop) < Duration::from_millis(200));
}
