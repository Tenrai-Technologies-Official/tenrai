use super::*;

#[test]
fn proc_rollup_reports_rss_anonymous_memory_and_huge_pages_in_bytes() {
    let memory = parse_rollup(
        "55aee0b78000-7ffd2058f000 ---p 00000000 00:00 0 [rollup]\n\
         Rss:              8192 kB\n\
         Pss_Anon:          128 kB\n\
         Anonymous:        4096 kB\n\
         AnonHugePages:       0 kB\n",
    );
    assert_eq!(memory.rss_bytes, Some(8192 * 1024));
    assert_eq!(memory.anonymous_rss_bytes, Some(4096 * 1024));
    assert_eq!(memory.anonymous_huge_pages_bytes, Some(0));
}

#[test]
fn absent_or_invalid_proc_fields_are_omitted() {
    let memory = parse_rollup("Rss: 18446744073709551615 kB\nAnonymous: 2048 MB\n");
    assert_eq!(memory.rss_bytes, None);
    assert_eq!(memory.anonymous_rss_bytes, None);
    assert_eq!(memory.anonymous_huge_pages_bytes, None);
}

#[test]
fn only_more_kept_free_heap_than_the_setting_is_trimmed() {
    let above = 1 << 30;
    assert!(!needs_trim(0, above));
    assert!(!needs_trim(above, above));
    assert!(needs_trim(above + 1, above));
}

#[test]
fn kept_heap_is_what_stays_resident_beyond_the_allocations() {
    let gib = 1 << 30;
    assert_eq!(resident_free(5 * gib, 3 * gib), 2 * gib);
    // Right after a trim the resident size can fall below glibc's own count.
    assert_eq!(resident_free(3 * gib, 4 * gib), 0);
}

#[test]
fn anonymous_rss_comes_from_the_status_file_in_bytes() {
    let status =
        "Name:\ttenraid\nVmRSS:\t 5713500 kB\nRssAnon:\t 5669080 kB\nRssFile:\t   44420 kB\n";
    assert_eq!(parse_anonymous_rss(status), Some(5_669_080 * 1024));
    assert_eq!(parse_anonymous_rss("VmRSS:\t 1 kB\n"), None);
    assert_eq!(
        parse_anonymous_rss("RssAnon:\t 18446744073709551615 kB\n"),
        None
    );
}

#[test]
fn the_heap_keeps_two_arenas_per_core_within_bounds() {
    assert_eq!(arena_max(1), 8);
    assert_eq!(arena_max(8), 16);
    assert_eq!(arena_max(64), 64);
}
