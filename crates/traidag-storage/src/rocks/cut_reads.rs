//! The reads a cut waits for, and how a long walk of a view reads beside them.

use super::TraiDagStore;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

/// Reads a walk of a view makes at once while a cut reads: a read of the cut waits behind at most
/// this many of the walk's, and the walk keeps half the pace of its four readers. Between cuts all
/// its readers read at once.
const WALK_READS_BESIDE_CUTS: usize = 2;

/// How long a walk's read waits while the node's durable writes are slow or the disk stalls.
const WALK_PAUSE_UNDER_PRESSURE: Duration = Duration::from_millis(5);

/// How long walks keep that pace after a durable write of the store was slow.
const SLOW_SYNC_BACKOFF: Duration = Duration::from_secs(2);

/// Use Linux PSI `full avg10` (%). The walk itself can keep `some` high.
const STALLED_PERCENT: f64 = 50.0;

const PRESSURE_SAMPLE: Duration = Duration::from_millis(250);

/// Work on a cut whose reads the node waits for: running it ahead, loading its paths, checking a
/// proposal, the precheck and the install. Long walks of a view read fewer nodes at once while one
/// runs.
#[must_use = "the reads count as a cut's only while this lives"]
pub struct CutReading(Arc<AtomicUsize>);

impl Drop for CutReading {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// The store and its export checkpoints share this timestamp.
#[derive(Default)]
pub(super) struct SlowSyncs {
    /// Milliseconds since the first use in this process, plus one; zero while none was slow.
    last: AtomicU64,
}

impl SlowSyncs {
    pub(super) fn note(&self) {
        self.last
            .store(elapsed_millis().saturating_add(1), Ordering::Release);
    }

    /// Whether a durable write was slow within `window`.
    pub(super) fn within(&self, window: Duration) -> bool {
        match self.last.load(Ordering::Acquire) {
            0 => false,
            noted => {
                let window = u64::try_from(window.as_millis()).unwrap_or(u64::MAX);
                elapsed_millis().saturating_add(1).saturating_sub(noted) < window
            }
        }
    }
}

fn elapsed_millis() -> u64 {
    static SINCE: OnceLock<Instant> = OnceLock::new();
    u64::try_from(SINCE.get_or_init(Instant::now).elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// The turns long walks of a view take to read while a cut reads.
#[derive(Default)]
pub(super) struct WalkTurns {
    reading: Mutex<usize>,
    freed: Condvar,
}

/// One read of a walk while a cut reads, holding one of the walk's turns until it ends.
pub(crate) struct WalkTurn<'a> {
    turns: Option<&'a WalkTurns>,
}

impl Drop for WalkTurn<'_> {
    fn drop(&mut self) {
        if let Some(turns) = self.turns {
            let mut reading = turns.reading.lock().unwrap_or_else(PoisonError::into_inner);
            *reading = reading.saturating_sub(1);
            drop(reading);
            turns.freed.notify_one();
        }
    }
}

impl TraiDagStore {
    /// Counts the caller's reads as a cut's until the guard drops.
    pub fn reading_for_a_cut(&self) -> CutReading {
        self.cut_reads.fetch_add(1, Ordering::AcqRel);
        CutReading(Arc::clone(&self.cut_reads))
    }

    /// Hold the guard for one read. Cut processing limits concurrent walk reads.
    /// Slow writes and disk stalls delay each read even between cuts.
    pub(crate) fn walk_turn(&self) -> WalkTurn<'_> {
        if self.walk_steps_back() {
            std::thread::sleep(WALK_PAUSE_UNDER_PRESSURE);
        }
        self.step_aside_for_cuts();
        if !self.walks_take_turns() {
            return WalkTurn { turns: None };
        }
        let turns = &*self.walk_turns;
        let mut reading = turns.reading.lock().unwrap_or_else(PoisonError::into_inner);
        while *reading >= WALK_READS_BESIDE_CUTS {
            reading = turns
                .freed
                .wait(reading)
                .unwrap_or_else(PoisonError::into_inner);
        }
        *reading += 1;
        WalkTurn { turns: Some(turns) }
    }

    /// Whether a walk's reads wait a moment now: for a while after a slow durable write of the
    /// store, and while the whole disk stalls.
    pub(crate) fn walk_steps_back(&self) -> bool {
        self.slow_syncs.within(SLOW_SYNC_BACKOFF) || disk_stalled()
    }

    /// Whether a walk's reads take turns now: while a cut is read, checked or installed.
    pub(crate) fn walks_take_turns(&self) -> bool {
        self.cut_reads.load(Ordering::Acquire) > 0 || self.cut_store_busy()
    }

    /// Whether a cut's reads are counted now.
    #[cfg(test)]
    pub(crate) fn cut_reads_running(&self) -> bool {
        self.cut_reads.load(Ordering::Acquire) > 0
    }
}

impl WalkTurn<'_> {
    /// Whether this read holds one of the walk's turns.
    pub(crate) const fn takes_turns(&self) -> bool {
        self.turns.is_some()
    }
}

/// Reuses a recent I/O pressure sample across walk readers.
fn disk_stalled() -> bool {
    static LAST: Mutex<Option<(Instant, bool)>> = Mutex::new(None);
    let now = Instant::now();
    if let Some((at, stalled)) = *LAST.lock().unwrap_or_else(PoisonError::into_inner)
        && now.duration_since(at) < PRESSURE_SAMPLE
    {
        return stalled;
    }
    let stalled = pressure_report()
        .and_then(|report| stalled_share(&report))
        .is_some_and(|share| share >= STALLED_PERCENT);
    *LAST.lock().unwrap_or_else(PoisonError::into_inner) = Some((now, stalled));
    stalled
}

#[cfg(not(any(test, feature = "test-support")))]
fn pressure_report() -> Option<String> {
    std::fs::read_to_string("/proc/pressure/io").ok()
}

/// Tests keep their pace whatever the disk of the machine they run on does.
#[cfg(any(test, feature = "test-support"))]
const fn pressure_report() -> Option<String> {
    None
}

/// The `full avg10` share of a pressure report.
fn stalled_share(report: &str) -> Option<f64> {
    report
        .lines()
        .find_map(|line| line.strip_prefix("full "))?
        .split_whitespace()
        .find_map(|field| field.strip_prefix("avg10="))?
        .parse()
        .ok()
}

#[cfg(test)]
#[path = "tests/cut_reads.rs"]
mod tests;
