use super::*;

#[test]
fn status_reports_rss_and_anonymous_memory_in_bytes() {
    let memory = parse_status(
        "Name:\ttenraid\nVmRSS:\t 5713500 kB\nRssAnon:\t 5669080 kB\nRssFile:\t   44420 kB\n",
    );
    assert_eq!(memory.rss_bytes, Some(5_713_500 * 1024));
    assert_eq!(memory.anonymous_rss_bytes, Some(5_669_080 * 1024));
}

#[test]
fn absent_or_invalid_proc_fields_are_omitted() {
    let memory = parse_status("VmRSS: 18446744073709551615 kB\nRssAnon: 2048 MB\n");
    assert_eq!(memory.rss_bytes, None);
    assert_eq!(memory.anonymous_rss_bytes, None);
    assert_eq!(kib_field("Rss: 8 kB\n", "AnonHugePages:"), None);
}

#[test]
fn huge_pages_come_from_the_rollup_in_bytes() {
    let rollup = "55aee0b78000-7ffd2058f000 ---p 00000000 00:00 0 [rollup]\n\
                  Rss:              8192 kB\n\
                  AnonHugePages:    2048 kB\n";
    assert_eq!(kib_field(rollup, "AnonHugePages:"), Some(2048 * 1024));
}

#[test]
fn only_more_kept_free_heap_than_the_setting_is_trimmed() {
    let above = 1 << 30;
    assert!(!needs_trim(0, above));
    assert!(!needs_trim(above, above));
    assert!(needs_trim(above + 1, above));
}

#[test]
fn a_missing_sample_preserves_the_next_heap_check() {
    let mut schedule = TrimSchedule::new(1024);
    schedule.looked(4096, None);
    assert_eq!(
        schedule.due_sample(ProcessMemory::default(), LOOK_AT_LEAST_EVERY),
        None
    );
    assert_eq!(schedule.peak, Some(4096));
    let memory = parse_status("RssAnon: 6 kB\n");
    assert_eq!(
        schedule.due_sample(memory, Duration::from_secs(60)),
        Some(6144)
    );
}

#[test]
fn the_allocator_is_read_after_growth_past_the_peak_or_after_a_long_while() {
    let gib = 1 << 30;
    let minute = Duration::from_secs(60);
    let mut schedule = TrimSchedule::new(gib);
    assert!(!schedule.due(5 * gib, minute));
    assert!(!schedule.due(6 * gib, minute));
    assert!(schedule.due(6 * gib + 1, minute));
    schedule.looked(6 * gib + 1, None);
    // A shrinking RSS never counts as growth.
    assert!(!schedule.due(4 * gib, minute));
    assert!(schedule.due(4 * gib, LOOK_AT_LEAST_EVERY));
}

#[test]
fn memory_a_trim_returned_counts_as_growth_only_past_the_peak_before_it() {
    let gib = 1 << 30;
    let minute = Duration::from_secs(60);
    let mut schedule = TrimSchedule::new(gib);
    assert!(!schedule.due(10 * gib, minute));
    schedule.looked(10 * gib, Some(9 * gib));
    assert!(!schedule.due(10 * gib, minute));
    assert!(!schedule.due(11 * gib, minute));
    assert!(schedule.due(11 * gib + 1, minute));
}

#[test]
fn the_periodic_look_waits_longer_while_trimmed_memory_is_allocated_again() {
    let gib = 1 << 30;
    let minute = Duration::from_secs(60);
    let mut schedule = TrimSchedule::new(gib);
    let mut every = LOOK_AT_LEAST_EVERY;
    assert!(!schedule.due(10 * gib, minute));
    for _ in 0..6 {
        assert!(schedule.due(10 * gib, every));
        schedule.looked(10 * gib, Some(9 * gib));
        // Less than three quarters of the returned memory is in use again.
        assert!(!schedule.due(9 * gib + gib / 2, minute));
        assert_eq!(schedule.look_every, every);
        assert!(!schedule.due(10 * gib - gib / 4, minute));
        every = (every * 2).min(LOOK_AT_MOST_EVERY);
        assert_eq!(schedule.look_every, every);
        assert!(!schedule.due(10 * gib, every - minute));
    }
    assert_eq!(schedule.look_every, LOOK_AT_MOST_EVERY);
    // Growth past the peak brings the periodic look back to its shortest wait.
    assert!(schedule.due(11 * gib + 1, minute));
    assert_eq!(schedule.look_every, LOOK_AT_LEAST_EVERY);
}

#[test]
fn a_trim_whose_memory_stays_returned_keeps_the_shortest_wait() {
    let gib = 1 << 30;
    let minute = Duration::from_secs(60);
    let mut schedule = TrimSchedule::new(gib);
    assert!(!schedule.due(12 * gib, minute));
    schedule.looked(12 * gib, Some(8 * gib));
    assert!(!schedule.due(8 * gib, minute));
    assert!(schedule.due(8 * gib, LOOK_AT_LEAST_EVERY));
    assert_eq!(schedule.look_every, LOOK_AT_LEAST_EVERY);
}

#[test]
fn kept_heap_is_what_stays_resident_beyond_the_allocations() {
    let gib = 1 << 30;
    assert_eq!(resident_free(5 * gib, 3 * gib), 2 * gib);
    // Right after a trim the resident size can fall below glibc's own count.
    assert_eq!(resident_free(3 * gib, 4 * gib), 0);
}

#[test]
fn the_heap_keeps_two_arenas_per_core_within_bounds() {
    assert_eq!(arena_max(1), 8);
    assert_eq!(arena_max(8), 16);
    assert_eq!(arena_max(64), 64);
}
