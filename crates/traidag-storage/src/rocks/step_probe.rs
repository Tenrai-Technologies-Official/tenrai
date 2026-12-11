//! Per-thread store timings, journal waits and RocksDB counters for measurement builds.

use super::clash_probe::counter_in;
use std::cell::Cell;
use std::fmt;
use std::time::{Duration, Instant};

thread_local! {
    static JOURNAL_LOCK_WAIT: Cell<Duration> = const { Cell::new(Duration::ZERO) };
}

pub(super) fn journal_lock_waited(waited: Duration) {
    JOURNAL_LOCK_WAIT.with(|total| total.set(total.get().saturating_add(waited)));
}

/// The perf context counters a step reports, by their name in RocksDB's report.
const COUNTERS: [&str; 13] = [
    "write_thread_wait_nanos",
    "write_wal_time",
    "write_memtable_time",
    "write_delay_time",
    "write_pre_and_post_process_time",
    "db_mutex_lock_nanos",
    "db_condition_wait_nanos",
    "block_read_count",
    "block_read_time",
    "internal_key_skipped_count",
    "internal_delete_skipped_count",
    "seek_internal_seek_time",
    "find_next_user_entry_time",
];

/// Counts one store call; started and finished on the thread that makes it.
pub struct StepProbe {
    context: rocksdb::perf::PerfContext,
    started: Instant,
    cpu: Option<Duration>,
    lock_wait: Duration,
}

/// Timing and counter deltas for one store call.
pub struct StepCost {
    wall: Duration,
    cpu: Option<Duration>,
    lock_wait: Duration,
    counters: [Option<u64>; COUNTERS.len()],
}

impl StepProbe {
    pub fn start() -> Self {
        rocksdb::perf::set_perf_stats(rocksdb::perf::PerfStatsLevel::EnableTime);
        let mut context = rocksdb::perf::PerfContext::default();
        context.reset();
        Self {
            context,
            started: Instant::now(),
            cpu: tenrai_platform::thread_cpu_time(),
            lock_wait: JOURNAL_LOCK_WAIT.with(Cell::get),
        }
    }

    pub fn finish(self) -> StepCost {
        let wall = self.started.elapsed();
        let cpu = self
            .cpu
            .zip(tenrai_platform::thread_cpu_time())
            .map(|(before, after)| after.saturating_sub(before));
        let report = self.context.report(false);
        rocksdb::perf::set_perf_stats(rocksdb::perf::PerfStatsLevel::Disable);
        StepCost {
            wall,
            cpu,
            lock_wait: JOURNAL_LOCK_WAIT
                .with(Cell::get)
                .saturating_sub(self.lock_wait),
            counters: COUNTERS.map(|name| counter_in(&report, name)),
        }
    }
}

impl StepCost {
    pub const fn wall(&self) -> Duration {
        self.wall
    }

    pub const fn journal_lock_wait(&self) -> Duration {
        self.lock_wait
    }
}

impl fmt::Display for StepCost {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let millis = |duration: Duration| duration.as_secs_f64() * 1000.0;
        write!(formatter, "wall={:.1}ms", millis(self.wall))?;
        match self.cpu {
            Some(cpu) => write!(formatter, " cpu={:.1}ms", millis(cpu))?,
            None => formatter.write_str(" cpu=unknown")?,
        }
        write!(formatter, " journal_lock={:.1}ms", millis(self.lock_wait))?;
        for (name, value) in COUNTERS.iter().zip(self.counters) {
            match value {
                Some(nanos) if name.ends_with("_time") || name.ends_with("_nanos") => {
                    write!(formatter, " {name}={:.1}ms", nanos as f64 / 1e6)?;
                }
                Some(count) => write!(formatter, " {name}={count}")?,
                None => write!(formatter, " {name}=unknown")?,
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/step_probe.rs"]
mod tests;
