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
