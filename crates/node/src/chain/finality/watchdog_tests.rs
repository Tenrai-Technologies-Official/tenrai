use super::*;
use crate::chain::bootstrap::ChainStore;
use crate::chain::engine::tests::manifest;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Mutex;
use tenrai_primitives::Hash384;
use tenrai_traidag::{VoteBody, VotePhase};
use tenrai_traidag_storage::{SignerSafetyStoreError, VoteIntentSlot};

const CHILD_DIR: &str = "TENRAI_WATCHDOG_CHILD_DIR";
const CHILD_TEST: &str = "chain::finality::watchdog::tests::child_signs_hangs_and_is_stopped";
const SIGNER: u32 = 2;

type Reasons = Arc<Mutex<Vec<&'static str>>>;

/// Short limits, so the tests see the watchdog act within a second.
const FAST: Limits = Limits {
    stall: Duration::from_millis(300),
    loop_stuck: Duration::from_millis(300),
};

/// Records the reason a watchdog stopped for, in place of the exit.
fn recorder() -> (Reasons, impl FnOnce(&'static str) + Send + 'static) {
    let reasons = Reasons::default();
    let noted = Arc::clone(&reasons);
    (reasons, move |reason| noted.lock().unwrap().push(reason))
}

fn waited_for(reasons: &Mutex<Vec<&'static str>>, longest: Duration) -> Vec<&'static str> {
    let until = Instant::now() + longest;
    while Instant::now() < until && reasons.lock().unwrap().is_empty() {
        std::thread::sleep(Duration::from_millis(10));
    }
    reasons.lock().unwrap().clone()
}

fn beating() -> Arc<Heartbeat> {
    let heartbeat = Arc::new(Heartbeat::default());
    heartbeat.beat();
    heartbeat
}

#[test]
fn checks_that_hang_on_two_threads_stop_the_process_even_while_the_service_hangs() {
    let (reasons, stop) = recorder();
    let limits = Limits {
        loop_stuck: Duration::from_secs(2),
        ..FAST
    };
    let watchdog = Watchdog::start_with(
        ChecksHealth::hung_for_test(2),
        beating(),
        limits,
        || false,
        stop,
    );
    assert_eq!(
        waited_for(&reasons, Duration::from_secs(10)),
        vec!["proposal checks hang on two threads that wait for the store"]
    );
    drop(watchdog);
}

#[test]
fn one_hung_thread_is_left_to_the_service_to_replace() {
    let (reasons, stop) = recorder();
    let heartbeat = beating();
    let watchdog = Watchdog::start_with(
        ChecksHealth::hung_for_test(1),
        Arc::clone(&heartbeat),
        FAST,
        || false,
        stop,
    );
    for _ in 0..20 {
        heartbeat.beat();
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(reasons.lock().unwrap().is_empty());
    drop(watchdog);
}

#[test]
fn a_loop_that_stops_turning_stops_the_process_unless_it_waits_on_purpose() {
    let (reasons, stop) = recorder();
    let watchdog = Watchdog::start_with(Arc::default(), beating(), FAST, || false, stop);
    assert_eq!(
        waited_for(&reasons, Duration::from_secs(10)),
        vec!["the finality service's loop stopped turning"]
    );
    drop(watchdog);

    let (reasons, stop) = recorder();
    let paused = beating();
    paused.pause();
    let watchdog =
        Watchdog::start_with(ChecksHealth::hung_for_test(2), paused, FAST, || false, stop);
    std::thread::sleep(FAST.loop_stuck * 3);
    assert!(reasons.lock().unwrap().is_empty());
    drop(watchdog);
}

#[test]
fn a_stopping_node_or_an_ended_service_is_not_stopped_again() {
    let (reasons, stop) = recorder();
    let watchdog = Watchdog::start_with(
        ChecksHealth::hung_for_test(2),
        beating(),
        FAST,
        || true,
        stop,
    );
    std::thread::sleep(FAST.loop_stuck * 3);
    drop(watchdog);
    assert!(reasons.lock().unwrap().is_empty(), "the node stops anyway");

    let (reasons, stop) = recorder();
    let watchdog = Watchdog::start_with(
        ChecksHealth::hung_for_test(2),
        beating(),
        FAST,
        || false,
        stop,
    );
    drop(watchdog);
    std::thread::sleep(FAST.loop_stuck * 3);
    assert!(reasons.lock().unwrap().is_empty(), "the service ended");
}

fn vote(chain: &ChainStore, view: u64, value: u8) -> VoteBody {
    VoteBody::new(
        chain.finalized_head().unwrap().chain_id(),
        1,
        Hash384([4; 48]),
        5,
        view,
        VotePhase::Prevote,
        Hash384([value; 48]),
    )
}

fn slot(view: u64) -> VoteIntentSlot {
    VoteIntentSlot::new(1, Hash384([4; 48]), 5, view, VotePhase::Prevote)
}

/// A log writer that never returns, as a pipe or journal that hangs.
struct HungWriter;

impl std::io::Write for HungWriter {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        loop {
            std::thread::park();
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        loop {
            std::thread::park();
        }
    }
}

/// The child process of the test below: it signs two votes and syncs them as before they are
/// sent, then hangs with its checks stalled, its service thread stuck and every log write stuck.
#[test]
#[ignore = "runs as the child process of a_stuck_node_restarts_and_finds_every_vote_it_signed"]
fn child_signs_hangs_and_is_stopped() {
    let Some(dir) = std::env::var_os(CHILD_DIR) else {
        return;
    };
    let chain = ChainStore::open(PathBuf::from(dir), &manifest()).unwrap();
    let store = chain.store();
    store.reserve_vote_body(SIGNER, vote(&chain, 0, 6)).unwrap();
    store.reserve_vote_body(SIGNER, vote(&chain, 1, 7)).unwrap();
    store.sync_logged().unwrap();
    let _ = tracing::subscriber::set_global_default(
        tracing_subscriber::fmt()
            .with_writer(|| HungWriter)
            .finish(),
    );
    let _watchdog = Watchdog::start_with(
        ChecksHealth::hung_for_test(2),
        beating(),
        FAST,
        || false,
        stop_for_restart,
    );
    // The service thread: it never returns, so nothing it holds is ever dropped.
    loop {
        std::thread::park();
    }
}

#[test]
fn a_stuck_node_restarts_and_finds_every_vote_it_signed() {
    let path = std::env::temp_dir().join(format!(
        "tenrai-watchdog-restart-{}-{}",
        std::process::id(),
        millis_now()
    ));
    let started = Instant::now();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([CHILD_TEST, "--exact", "--ignored", "--test-threads=1"])
        .env(CHILD_DIR, &path)
        .spawn()
        .unwrap();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if started.elapsed() > Duration::from_secs(120) {
            let _ = child.kill();
            panic!("the stuck child was not stopped");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status.code(), Some(RESTART_EXIT_CODE), "{status:?}");

    // A process of its own opens the store again, as the restarted node does.
    let chain = ChainStore::open(&path, &manifest()).unwrap();
    let store = chain.store();
    assert_eq!(
        store.vote_intent(SIGNER, slot(0)).unwrap(),
        Some(vote(&chain, 0, 6))
    );
    assert_eq!(
        store.vote_intent(SIGNER, slot(1)).unwrap(),
        Some(vote(&chain, 1, 7))
    );
    assert!(matches!(
        store.reserve_vote_body(SIGNER, vote(&chain, 0, 9)),
        Err(SignerSafetyStoreError::Equivocation)
    ));
    store.reserve_vote_body(SIGNER, vote(&chain, 0, 6)).unwrap();
    drop(chain);
    let _ = std::fs::remove_dir_all(path);
}
