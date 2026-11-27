use super::*;

#[tokio::test]
async fn a_refresh_wakes_the_feed_and_marks_no_job() {
    let job = Hash384([1; 48]);
    let carried = Carried::default();
    carried.refresh();
    tokio::time::timeout(Duration::from_secs(1), carried.found.notified())
        .await
        .expect("the feed is woken for new work");
    assert!(!carried.contains(job), "no job is spent by a refresh");
    carried.mark(job);
    assert!(carried.contains(job));
}
