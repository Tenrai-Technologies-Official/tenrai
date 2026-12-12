use super::unless_stopped;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

/// Marks when the work it lives in is dropped.
struct Dropped(Arc<AtomicBool>);

impl Drop for Dropped {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn a_stop_while_the_wallet_opens_drops_the_open_at_its_next_await() {
    let dropped = Arc::new(AtomicBool::new(false));
    let marker = Dropped(Arc::clone(&dropped));
    let open = async move {
        let _marker = marker;
        std::future::pending::<()>().await;
    };
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let waiting = tokio::spawn(unless_stopped(open, stopped));
    tokio::task::yield_now().await;
    assert!(
        !dropped.load(Ordering::SeqCst),
        "the open runs until a stop"
    );
    stop.send(()).unwrap();
    assert_eq!(waiting.await.unwrap(), None);
    assert!(
        dropped.load(Ordering::SeqCst),
        "the stopped open is dropped"
    );
}

#[tokio::test]
async fn an_open_that_finishes_first_is_kept() {
    let (_stop, stopped) = tokio::sync::oneshot::channel::<()>();
    assert_eq!(unless_stopped(async { 7 }, stopped).await, Some(7));
}

#[test]
fn a_busy_session_answers_with_a_recent_status_and_its_live_flag_as_it_is_now() {
    let cache = super::StatusCache::default();
    assert!(
        cache
            .recent(std::time::Duration::from_secs(15), true)
            .is_none()
    );
    cache.keep(&crate::output::Doc::new().put("outputs", 7));
    let status = cache
        .recent(std::time::Duration::from_secs(15), true)
        .unwrap();
    assert_eq!(status.text("outputs").as_deref(), Some("7"));
    assert_eq!(status.text("live").as_deref(), Some("yes"));
    std::thread::sleep(std::time::Duration::from_millis(20));
    assert!(
        cache
            .recent(std::time::Duration::from_millis(10), false)
            .is_none(),
        "an older status makes the poller wait for the session"
    );
}
