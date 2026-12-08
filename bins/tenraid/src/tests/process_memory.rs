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
fn the_allocator_is_read_after_growth_or_after_a_long_while() {
    let gib = 1 << 30;
    let minute = Duration::from_secs(60);
    assert!(!time_to_look(5 * gib, 5 * gib, gib, minute));
    assert!(!time_to_look(6 * gib, 5 * gib, gib, minute));
    assert!(time_to_look(6 * gib + 1, 5 * gib, gib, minute));
    // A shrinking RSS never counts as growth.
    assert!(!time_to_look(4 * gib, 5 * gib, gib, minute));
    assert!(time_to_look(5 * gib, 5 * gib, gib, LOOK_AT_LEAST_EVERY));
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
