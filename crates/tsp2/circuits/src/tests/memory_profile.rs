//! Allocation accounting of the tests: Rust allocator requests, not process memory.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

static SESSION_ACTIVE: AtomicBool = AtomicBool::new(false);
static ALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);
static REALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);
static DEALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);
static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static GLOBAL_PEAK_LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static SESSION_PEAK_LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static SESSION_LARGEST_REQUEST_BYTES: AtomicUsize = AtomicUsize::new(0);
// Saturation would otherwise turn a broken requested-byte accounting stream
// into a plausible-looking number. Retain the samples, but mark them invalid.
static ACCOUNTING_ANOMALY: AtomicBool = AtomicBool::new(false);

/// The test binary's global allocator. It delegates to [`System`].
pub(crate) struct TrackingAllocator;

impl TrackingAllocator {
    pub(crate) const fn new() -> Self {
        Self
    }
}

unsafe impl GlobalAlloc for TrackingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record_allocation_request(layout.size());
        // SAFETY: forwards the caller-provided layout unchanged.
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            add_live_bytes(layout.size());
        }
        pointer
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record_allocation_request(layout.size());
        // SAFETY: forwards the caller-provided layout unchanged.
        let pointer = unsafe { System.alloc_zeroed(layout) };
        if !pointer.is_null() {
            add_live_bytes(layout.size());
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        record_deallocation(layout.size());
        // SAFETY: forwards the caller-provided pointer and layout unchanged.
        unsafe { System.dealloc(pointer, layout) };
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record_reallocation_request(new_size);
        // SAFETY: forwards the caller-provided pointer, layout, and size unchanged.
        let new_pointer = unsafe { System.realloc(pointer, layout, new_size) };
        if !new_pointer.is_null() {
            replace_live_bytes(layout.size(), new_size);
        }
        new_pointer
    }
}

/// A point-in-time allocator snapshot. Call counters include attempted
/// allocations and reallocations; live bytes change only after a successful
/// allocation. `session_largest_request_bytes` also retains failed requests.
/// Counters are process-wide; use [`AllocationSnapshot::delta_from`] to obtain
/// the active session's phase delta.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct AllocationSnapshot {
    pub(crate) alloc_calls: usize,
    pub(crate) realloc_calls: usize,
    pub(crate) dealloc_calls: usize,
    pub(crate) tracked_live_bytes: usize,
    pub(crate) global_peak_live_bytes: usize,
    pub(crate) session_peak_live_bytes: usize,
    pub(crate) session_largest_request_bytes: usize,
    pub(crate) accounting_anomaly: bool,
}

impl AllocationSnapshot {
    fn capture() -> Self {
        Self {
            alloc_calls: ALLOC_CALLS.load(Ordering::Relaxed),
            realloc_calls: REALLOC_CALLS.load(Ordering::Relaxed),
            dealloc_calls: DEALLOC_CALLS.load(Ordering::Relaxed),
            tracked_live_bytes: LIVE_BYTES.load(Ordering::Relaxed),
            global_peak_live_bytes: GLOBAL_PEAK_LIVE_BYTES.load(Ordering::Relaxed),
            session_peak_live_bytes: SESSION_PEAK_LIVE_BYTES.load(Ordering::Relaxed),
            session_largest_request_bytes: SESSION_LARGEST_REQUEST_BYTES.load(Ordering::Relaxed),
            accounting_anomaly: ACCOUNTING_ANOMALY.load(Ordering::Relaxed),
        }
    }

    fn delta_from(self, previous: Self) -> AllocationDelta {
        AllocationDelta {
            alloc_calls: self.alloc_calls.saturating_sub(previous.alloc_calls),
            realloc_calls: self.realloc_calls.saturating_sub(previous.realloc_calls),
            dealloc_calls: self.dealloc_calls.saturating_sub(previous.dealloc_calls),
            live_bytes_change: self.tracked_live_bytes as i128
                - previous.tracked_live_bytes as i128,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct AllocationDelta {
    alloc_calls: usize,
    realloc_calls: usize,
    dealloc_calls: usize,
    live_bytes_change: i128,
}

#[derive(Clone, Copy)]
struct Checkpoint {
    phase: &'static str,
    snapshot: AllocationSnapshot,
}

impl Checkpoint {
    const EMPTY: Self = Self {
        phase: "",
        snapshot: AllocationSnapshot {
            alloc_calls: 0,
            realloc_calls: 0,
            dealloc_calls: 0,
            tracked_live_bytes: 0,
            global_peak_live_bytes: 0,
            session_peak_live_bytes: 0,
            session_largest_request_bytes: 0,
            accounting_anomaly: false,
        },
    };
}

const MAX_CHECKPOINTS: usize = 12;

/// A reusable, stack-only test measurement session. It stores phase snapshots
/// without allocating or logging while the profiled proof is running.
pub(crate) struct TestMemoryProfile {
    baseline: AllocationSnapshot,
    checkpoints: [Checkpoint; MAX_CHECKPOINTS],
    checkpoint_count: usize,
    active: bool,
}

impl TestMemoryProfile {
    /// Starts an isolated process-wide profile. Run the target test with
    /// `--test-threads=1`; allocations from other threads are otherwise part
    /// of the same process-wide accounting.
    pub(crate) fn start() -> Self {
        assert!(
            SESSION_ACTIVE
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok(),
            "only one test allocation profile may run at a time"
        );
        let baseline = AllocationSnapshot::capture();
        SESSION_PEAK_LIVE_BYTES.store(baseline.tracked_live_bytes, Ordering::Relaxed);
        SESSION_LARGEST_REQUEST_BYTES.store(0, Ordering::Relaxed);
        Self {
            baseline,
            checkpoints: [Checkpoint::EMPTY; MAX_CHECKPOINTS],
            checkpoint_count: 0,
            active: true,
        }
    }

    /// Captures a named natural proof phase. The stored snapshot itself has no
    /// heap allocation or I/O. A caller can opt into a post-snapshot stderr
    /// marker for capped-process diagnosis with `TSP2_MEMORY_PHASE_MARKERS`.
    pub(crate) fn checkpoint(&mut self, phase: &'static str) -> AllocationSnapshot {
        assert!(self.active, "profile session must still be active");
        assert!(
            self.checkpoint_count < self.checkpoints.len(),
            "test allocation profile has too many checkpoints"
        );
        let snapshot = AllocationSnapshot::capture();
        self.checkpoints[self.checkpoint_count] = Checkpoint { phase, snapshot };
        self.checkpoint_count += 1;
        // Emit only after retaining the snapshot. A hard Job-Object stop can
        // then identify the last completed phase without changing that saved
        // checkpoint. Completed-run deltas remain the authoritative numbers.
        if std::env::var_os("TSP2_MEMORY_PHASE_MARKERS").is_some() {
            eprintln!("TSP2_ALLOC_MARKER phase={phase}");
        }
        snapshot
    }

    /// Stops the session, then prints its fixed stack of checkpoints. Printing
    /// happens after accounting ends so reporting cannot pollute the result.
    pub(crate) fn finish(mut self) -> AllocationSnapshot {
        assert!(self.active, "profile session must still be active");
        let final_snapshot = AllocationSnapshot::capture();
        self.stop();

        let mut previous = self.baseline;
        for checkpoint in &self.checkpoints[..self.checkpoint_count] {
            emit_checkpoint(checkpoint.phase, checkpoint.snapshot, previous);
            previous = checkpoint.snapshot;
        }
        emit_checkpoint("complete", final_snapshot, previous);
        final_snapshot
    }

    fn stop(&mut self) {
        if self.active {
            SESSION_ACTIVE.store(false, Ordering::Release);
            self.active = false;
        }
    }
}

impl Drop for TestMemoryProfile {
    fn drop(&mut self) {
        self.stop();
    }
}

fn emit_checkpoint(
    phase: &'static str,
    snapshot: AllocationSnapshot,
    previous: AllocationSnapshot,
) {
    let delta = snapshot.delta_from(previous);
    eprintln!(
        "TSP2_ALLOC phase={phase} alloc_calls={} realloc_calls={} dealloc_calls={} \
         delta_alloc_calls={} delta_realloc_calls={} delta_dealloc_calls={} \
         tracked_live_bytes={} delta_tracked_live_bytes={} session_peak_live_bytes={} \
         global_peak_live_bytes={} session_largest_request_bytes={} accounting_anomaly={}",
        snapshot.alloc_calls,
        snapshot.realloc_calls,
        snapshot.dealloc_calls,
        delta.alloc_calls,
        delta.realloc_calls,
        delta.dealloc_calls,
        snapshot.tracked_live_bytes,
        delta.live_bytes_change,
        snapshot.session_peak_live_bytes,
        snapshot.global_peak_live_bytes,
        snapshot.session_largest_request_bytes,
        snapshot.accounting_anomaly,
    );
}

#[inline]
fn record_allocation_request(size: usize) {
    ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
    record_session_request(size);
}

#[inline]
fn record_deallocation(size: usize) {
    DEALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
    remove_live_bytes(size);
}

#[inline]
fn record_reallocation_request(new_size: usize) {
    REALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
    record_session_request(new_size);
}

#[inline]
fn record_session_request(size: usize) {
    if SESSION_ACTIVE.load(Ordering::Relaxed) {
        update_max(&SESSION_LARGEST_REQUEST_BYTES, size);
    }
}

#[inline]
fn add_live_bytes(size: usize) {
    update_live_bytes(|current| match current.checked_add(size) {
        Some(next) => (next, false),
        None => (usize::MAX, true),
    });
}

#[inline]
fn replace_live_bytes(old_size: usize, new_size: usize) {
    update_live_bytes(|current| match current.checked_sub(old_size) {
        Some(without_old) => match without_old.checked_add(new_size) {
            Some(next) => (next, false),
            None => (usize::MAX, true),
        },
        None => (new_size, true),
    });
}

#[inline]
fn remove_live_bytes(size: usize) {
    update_live_bytes(|current| match current.checked_sub(size) {
        Some(next) => (next, false),
        None => (0, true),
    });
}

fn update_live_bytes(update: impl Fn(usize) -> (usize, bool)) {
    let mut current = LIVE_BYTES.load(Ordering::Relaxed);
    loop {
        let (next, anomaly) = update(current);
        match LIVE_BYTES.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed)
        {
            Ok(_) => {
                if anomaly {
                    ACCOUNTING_ANOMALY.store(true, Ordering::Relaxed);
                }
                update_max(&GLOBAL_PEAK_LIVE_BYTES, next);
                if SESSION_ACTIVE.load(Ordering::Relaxed) {
                    update_max(&SESSION_PEAK_LIVE_BYTES, next);
                }
                return;
            }
            Err(observed) => current = observed,
        }
    }
}

fn update_max(slot: &AtomicUsize, value: usize) {
    let mut current = slot.load(Ordering::Relaxed);
    while value > current {
        match slot.compare_exchange_weak(current, value, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return,
            Err(observed) => current = observed,
        }
    }
}
