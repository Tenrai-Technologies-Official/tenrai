use super::*;

#[test]
fn waits_grow_past_the_old_fixed_ceiling() {
    let started = Instant::now();
    let base = Duration::from_millis(2_500);
    for view in 0..=8 {
        let wait = GrowingWait::for_view(started, base, view);
        assert_eq!(wait.duration(), base * (view as u32 + 1));
    }
    assert!(GrowingWait::for_view(started, base, 4).duration() > base * 4);
}

#[test]
fn maximum_views_saturate_without_wrapping_or_building_huge_native_deadlines() {
    let started = Instant::now();
    let maximum = GrowingWait::for_view(started, Duration::from_secs(1), u64::MAX);
    assert_eq!(maximum.duration(), Duration::MAX);
    assert_eq!(maximum.next_wake(started), started + TIMER_SLICE);
    assert!(!maximum.is_due(started + TIMER_SLICE));
    assert_eq!(
        GrowingWait::for_view(started, Duration::from_millis(500), u64::MAX).duration(),
        Duration::from_secs(1_u64 << 63)
    );
    assert_eq!(
        GrowingWait::for_view(started, Duration::MAX, u64::MAX).duration(),
        Duration::MAX
    );
    assert!(GrowingWait::for_view(started, Duration::ZERO, u64::MAX).is_due(started));
}

#[test]
fn timer_slices_do_not_end_the_logical_wait() {
    let started = Instant::now();
    let wait = GrowingWait::new(started, Duration::from_secs(125));
    assert_eq!(wait.next_wake(started), started + Duration::from_secs(60));
    let first = started + Duration::from_secs(60);
    assert!(!wait.is_due(first));
    assert_eq!(wait.next_wake(first), started + Duration::from_secs(120));
    let second = started + Duration::from_secs(120);
    assert_eq!(wait.next_wake(second), started + Duration::from_secs(125));
    assert!(!wait.is_due(started + Duration::from_secs(124)));
    let due = started + Duration::from_secs(125);
    assert!(wait.is_due(due));
    assert_eq!(wait.next_wake(due), due);
}

#[test]
fn elapsed_time_and_early_completion_saturate_safely() {
    let started = Instant::now();
    let mut wait = GrowingWait::new(started, Duration::MAX);
    let now = started + Duration::from_secs(30);
    assert_eq!(wait.remaining(now), Duration::MAX - Duration::from_secs(30));
    wait.end_early(now);
    assert!(wait.is_due(now));
    assert_eq!(wait.next_wake(now), now);

    let future_start = now + Duration::from_secs(1);
    let later = GrowingWait::new(future_start, Duration::from_secs(2));
    assert_eq!(later.remaining(now), Duration::from_secs(2));
}

#[test]
fn native_instant_boundary_does_not_overflow() {
    let started = Instant::now();
    let mut low = 0_u64;
    let mut high = u64::MAX;
    while low < high {
        let middle = low + (high - low) / 2 + 1;
        if started.checked_add(Duration::from_secs(middle)).is_some() {
            low = middle;
        } else {
            high = middle - 1;
        }
    }
    let near_end = started.checked_add(Duration::from_secs(low)).unwrap();
    let wait = GrowingWait::new(near_end, Duration::MAX);
    let wake = wait.next_wake(near_end);
    assert!(wake >= near_end);
    assert!(wake.saturating_duration_since(near_end) <= TIMER_SLICE);
    assert!(!wait.is_due(near_end));
}
