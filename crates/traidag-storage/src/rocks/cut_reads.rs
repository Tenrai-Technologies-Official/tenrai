//! The reads a cut waits for, and how a long walk of a view reads beside them.

use super::TraiDagStore;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};

/// Reads a walk of a view makes at once while a cut reads: a read of the cut waits behind at most
/// this many of the walk's, and the walk keeps half the pace of its four readers. Between cuts all
/// its readers read at once.
const WALK_READS_BESIDE_CUTS: usize = 2;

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

    /// Lets a long walk of a view read beside the cuts. While a cut is read, checked or installed,
    /// the walk's readers take `WALK_READS_BESIDE_CUTS` turns; between cuts all of them read at
    /// once. A cut in the store's install lock is first waited out as before, for at most two
    /// seconds. Hold the turn for the read.
    pub(crate) fn walk_turn(&self) -> WalkTurn<'_> {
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

#[cfg(test)]
#[path = "tests/cut_reads.rs"]
mod tests;
