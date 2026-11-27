//! Auxiliary-index throughput qualification; it does not validate blocks, signatures or proofs.
//! Run alone on the intended storage hardware. Each producer cut creates the conservative
//! current Mainnet peak: 2,560 TX locations and 24,096 address events, with distinct locks.

use super::*;
use std::path::PathBuf;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::{Duration, Instant};

#[path = "capacity_fixture.rs"]
mod fixture;

const BATCH: usize = super::super::MAX_FINALIZED_TRANSACTION_PRUNE_RECORDS;
const POLL: Duration = Duration::from_millis(250);
const PRELOAD_CUTS: u64 = 4;
const DEFAULT_CUTS: u64 = 24;

#[test]
fn the_capacity_fixture_tracks_the_current_mainnet_auxiliary_peak() {
    assert_eq!(fixture::TRANSACTIONS, 2_560);
    assert_eq!(fixture::EVENTS, 24_096);
    assert_eq!(fixture::UNITS, 26_656);
    assert_eq!(
        tenrai_primitives::params::consensus::MAINNET.cut_interval_millis,
        2_500
    );
}

#[derive(Default)]
struct Measurements {
    retired: usize,
    passes: usize,
    active: Duration,
    longest: Duration,
    largest_backlog: usize,
    backlog_after_ingress: Option<usize>,
}

impl Measurements {
    fn pass(&mut self, store: &TraiDagStore, published: u64) -> usize {
        let start = Instant::now();
        let locations = store
            .prune_finalized_transaction_locations_before(published, BATCH)
            .unwrap()
            .pruned_records();
        // Match production phase ordering: a full TX batch returns before address work.
        let events = if locations == BATCH {
            0
        } else {
            store.retire_lock_history_below(published, BATCH).unwrap()
        };
        let elapsed = start.elapsed();
        self.retired += locations + events;
        self.passes += 1;
        self.active += elapsed;
        self.longest = self.longest.max(elapsed);
        locations + events
    }

    fn backlog(&mut self, published: u64) -> usize {
        let eligible = usize::try_from(published.saturating_sub(1)).unwrap() * fixture::UNITS;
        let backlog = eligible
            .checked_sub(self.retired)
            .expect("never retire unpublished or retained cuts");
        self.largest_backlog = self.largest_backlog.max(backlog);
        backlog
    }
}

/// The producer commits real RocksDB auxiliary rows while the consumer invokes the same
/// bounded deletion helpers and pending-pass delay as production. Consensus/certificates,
/// work bodies, private-funding receipts and provider gating are deliberately outside this
/// microbenchmark; passing it supplies no claim about complete node TPS or crash durability.
#[test]
#[ignore = "sustained storage qualification; run serially on release target hardware"]
fn sustained_peak_tx_and_address_pruning_catches_up_without_starving_addresses() {
    let cuts = std::env::var("TENRAI_RETENTION_BENCH_CUTS").map_or(DEFAULT_CUTS, |value| {
        value.parse().expect("integer cut count")
    });
    assert!((12..=240).contains(&cuts), "use 12..=240 cuts");
    let path = directory();
    eprintln!(
        "retention-capacity directory={} cuts={cuts} units_per_cut={} canonical_signatures=false",
        path.display(),
        fixture::UNITS
    );
    let identity = identity();
    let store = Arc::new(TraiDagStore::open(&path, identity).unwrap());
    fixture::seed(&store, identity, cuts);
    for height in 1..=PRELOAD_CUTS {
        fixture::install(&store, identity, height);
    }

    let published = Arc::new(AtomicU64::new(PRELOAD_CUTS));
    let finished = Arc::new(AtomicBool::new(false));
    let cadence = Duration::from_millis(u64::from(
        tenrai_primitives::params::consensus::MAINNET.cut_interval_millis,
    ));
    let start = Instant::now();
    let deadline =
        start + cadence * u32::try_from(cuts - PRELOAD_CUTS).unwrap() + Duration::from_secs(20);
    let mut measurement = Measurements::default();
    let producer_lateness = std::thread::scope(|scope| {
        let published = Arc::clone(&published);
        let finished = Arc::clone(&finished);
        let producer_store = Arc::clone(&store);
        let producer_published = Arc::clone(&published);
        let producer_finished = Arc::clone(&finished);
        let producer = scope.spawn(move || {
            let mut lateness = Duration::ZERO;
            for height in PRELOAD_CUTS + 1..=cuts {
                let scheduled = start + cadence * u32::try_from(height - PRELOAD_CUTS).unwrap();
                std::thread::sleep(scheduled.saturating_duration_since(Instant::now()));
                fixture::install(&producer_store, identity, height);
                lateness = lateness.max(Instant::now().saturating_duration_since(scheduled));
                producer_published.store(height, Ordering::Release);
            }
            producer_finished.store(true, Ordering::Release);
            lateness
        });
        let mut last_logged = 0;
        loop {
            let head = published.load(Ordering::Acquire);
            let retired = measurement.pass(&store, head);
            let backlog = measurement.backlog(head);
            if head != last_logged {
                eprintln!(
                    "retention-capacity head={head} retired={} backlog={backlog} elapsed_ms={}",
                    measurement.retired,
                    start.elapsed().as_millis()
                );
                last_logged = head;
            }
            if finished.load(Ordering::Acquire) && head == cuts {
                measurement.backlog_after_ingress.get_or_insert(backlog);
                if backlog == 0 && retired == 0 {
                    break;
                }
            }
            assert!(
                Instant::now() < deadline,
                "retention failed to catch up: head={head}, backlog={backlog}"
            );
            // Pending service ticks include real pass I/O time, rather than subtracting it.
            std::thread::sleep(POLL);
        }
        producer.join().expect("auxiliary-ingress producer")
    });
    let wall = start.elapsed();
    eprintln!(
        "retention-capacity result cuts={cuts} retired={} passes={} elapsed_ms={} active_ms={} max_pass_ms={} max_backlog={} final_ingress_backlog={} max_ingress_lateness_ms={}",
        measurement.retired,
        measurement.passes,
        wall.as_millis(),
        measurement.active.as_millis(),
        measurement.longest.as_millis(),
        measurement.largest_backlog,
        measurement.backlog_after_ingress.unwrap(),
        producer_lateness.as_millis()
    );
    assert!(
        producer_lateness < cadence / 2,
        "ingress missed the target cadence; no capacity qualification"
    );
    assert!(
        measurement.backlog_after_ingress.unwrap() <= fixture::UNITS * 2,
        "backlog grew beyond two producer bursts under sustained ingress"
    );
    assert!(
        measurement.largest_backlog <= fixture::UNITS * 6,
        "address retirement fell behind during sustained TX arrivals"
    );
    assert_eq!(
        measurement.retired,
        usize::try_from(cuts - 1).unwrap() * fixture::UNITS
    );
    fixture::verify_retained(&store, identity, cuts);
    drop(store);
    let store = TraiDagStore::open(&path, identity).unwrap();
    fixture::verify_retained(&store, identity, cuts);
    drop(store);
    if std::env::var_os("TENRAI_RETENTION_BENCH_KEEP").is_none() {
        test_support::remove_test_directory(path);
    }
}

fn directory() -> PathBuf {
    let generated = test_support::test_directory("retention-capacity");
    let path = match std::env::var_os("TENRAI_RETENTION_BENCH_ROOT") {
        Some(root) => PathBuf::from(root).join(generated.file_name().unwrap()),
        None => generated,
    };
    assert!(
        !path.exists(),
        "the benchmark owns only a new unique child directory"
    );
    path
}
