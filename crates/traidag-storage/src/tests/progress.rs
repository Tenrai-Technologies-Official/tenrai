use super::*;

#[test]
fn sizes_rates_and_times_read_like_the_status_line() {
    assert_eq!(gigabytes(30_068_647_143), "30.1");
    assert_eq!(gigabytes(0), "0.0");
    assert_eq!(rate_text(4_700_000), "4.7 MB/s");
    assert_eq!(rate_text(820_000), "820 kB/s");
    assert_eq!(rate_text(1), "1 kB/s");
    assert_eq!(duration(45), "45 s");
    assert_eq!(duration(61), "2 min");
    assert_eq!(duration(3_600), "1 h 0 min");
    assert_eq!(duration(4_260), "1 h 11 min");
}

#[test]
fn the_share_counts_whole_percent_and_an_empty_job_is_done() {
    assert_eq!(percent(10_000_000_000, 30_068_647_143), 33);
    assert_eq!(percent(30_068_647_143, 30_068_647_143), 100);
    assert_eq!(percent(0, 0), 100);
    assert_eq!(percent(u64::MAX, u64::MAX), 100);
}

#[test]
fn a_new_job_names_what_was_there_and_waits_for_its_first_interval() {
    let mut progress = JobProgress::new(30_068_647_143, 8_043_955_784, PROGRESS_EVERY);
    assert!(!progress.due());
    assert_eq!(progress.size(), "30.1 GB");
    assert_eq!(progress.there_before(), "8.0 of 30.1 GB");
    assert_eq!(progress.line(), "8.0 of 30.1 GB (26%)");
    progress.add(2_000_000_000);
    assert_eq!(progress.done(), 10_043_955_784);
    assert_eq!(progress.line(), "10.0 of 30.1 GB (33%)");
    progress.add(u64::MAX);
    assert_eq!(progress.done(), progress.total());
    assert!(progress.finished().starts_with("22.0 GB in "));
}

#[test]
fn a_line_is_due_once_per_interval() {
    let mut progress = JobProgress::new(100, 0, Duration::ZERO);
    assert!(progress.due());
    let mut progress = JobProgress::new(100, 0, Duration::from_secs(3_600));
    assert!(!progress.due());
    assert!(!progress.due());
}

#[test]
fn an_amount_reads_with_its_time_and_rate() {
    assert_eq!(size_text(26_400_000_000), "26.4 GB");
    assert_eq!(amount_in(0, Duration::from_secs(10)), "0.0 GB in 10 s");
    assert_eq!(amount_in(5_000_000_000, Duration::ZERO), "5.0 GB in 0 s");
    assert_eq!(
        amount_in(12_000_000_000, Duration::from_secs(2_700)),
        "12.0 GB in 45 min at 4.4 MB/s"
    );
}
