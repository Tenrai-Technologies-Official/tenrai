use super::*;

#[test]
fn a_sample_reports_this_process() {
    let Some(stats) = sample() else {
        return;
    };
    assert!(stats.rss_bytes > 0, "a live process holds memory");
    assert!(stats.handles > 0, "a live process holds handles");
    assert!(stats.cpu_millis > 0, "this test process has run");
}

#[test]
fn written_bytes_show_up_in_the_next_sample() {
    let Some(before) = sample() else {
        return;
    };
    let path = std::env::temp_dir().join(format!("tenrai-process-stats-{}", std::process::id()));
    std::fs::write(&path, vec![7_u8; 4 << 20]).unwrap();
    let after = sample().expect("a second sample");
    let _ = std::fs::remove_file(&path);
    assert!(
        after.since(before).write_bytes >= 4 << 20,
        "the samples count this process's own writes"
    );
}

#[test]
fn a_delta_never_goes_below_zero() {
    let later = ProcessStats {
        peak_rss_bytes: 0,
        peak_commit_bytes: 0,
        rss_bytes: 10,
        cpu_millis: 10,
        handles: 10,
        read_bytes: 10,
        read_operations: 10,
        write_bytes: 10,
        write_operations: 10,
    };
    let earlier = ProcessStats {
        peak_rss_bytes: 0,
        peak_commit_bytes: 0,
        rss_bytes: 20,
        cpu_millis: 20,
        handles: 20,
        read_bytes: 20,
        read_operations: 20,
        write_bytes: 20,
        write_operations: 20,
    };
    assert_eq!(later.since(earlier), ProcessStats::default());
}
