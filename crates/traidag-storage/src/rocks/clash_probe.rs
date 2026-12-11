//! What the conflict check of a cut's records found and what its lookups cost, per call: from
//! RocksDB's per-thread perf counters, the node cache and each lookup thread's own storage reads.
//! Measurement builds only; the check itself runs the same either way. A value the platform or
//! the store does not give is logged as unknown, never as zero.

use std::cell::Cell;
use std::fmt;
use std::time::{Duration, Instant};

thread_local! {
    /// The height and stage of the check this thread runs next.
    static LABEL: Cell<Option<(u64, &'static str)>> = const { Cell::new(None) };
}

/// Names the height and stage of the next check on this thread.
pub(crate) fn label(height: u64, stage: &'static str) {
    LABEL.with(|label| label.set(Some((height, stage))));
}

fn take_label() -> Option<(u64, &'static str)> {
    LABEL.with(Cell::take)
}

/// A count that may not be known; summing an unknown one gives an unknown total.
#[derive(Clone, Copy, Default)]
pub(crate) struct Count(Option<u64>);

impl Count {
    const ZERO: Self = Self(Some(0));

    fn plus(self, other: Self) -> Self {
        Self(self.0.zip(other.0).map(|(a, b)| a.saturating_add(b)))
    }

    fn divided(self, by: u64) -> Self {
        Self(self.0.map(|value| value / by))
    }
}

impl fmt::Display for Count {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(value) => write!(formatter, "{value}"),
            None => formatter.write_str("unknown"),
        }
    }
}

/// What one part of the lookups found and cost.
#[derive(Clone, Copy, Default)]
pub(crate) struct Part {
    keys: u64,
    found: u64,
    same: u64,
    found_cached: Count,
    block_cache_hits: Count,
    block_reads: Count,
    block_read_bytes: Count,
    block_read_nanos: Count,
    blob_cache_hits: Count,
    blob_reads: Count,
    blob_read_bytes: Count,
    blob_read_nanos: Count,
    bloom_may_hold: Count,
    bloom_absent: Count,
    memtable_hits: Count,
    storage_bytes: Count,
    wall: Duration,
}

/// Counts the lookups of one part on the thread that runs them.
pub(crate) struct Probe {
    context: rocksdb::perf::PerfContext,
    storage_bytes: Option<u64>,
    started: Instant,
}

impl Probe {
    pub(crate) fn start() -> Self {
        rocksdb::perf::set_perf_stats(rocksdb::perf::PerfStatsLevel::EnableTimeExceptForMutex);
        let mut context = rocksdb::perf::PerfContext::default();
        context.reset();
        Self {
            context,
            storage_bytes: thread_storage_read_bytes(),
            started: Instant::now(),
        }
    }

    /// Ends the count. Called by the lookup thread itself, before it reports the part anywhere.
    pub(crate) fn finish(
        self,
        keys: usize,
        stored: &[super::reads::Stored],
        found_cached: Option<u64>,
    ) -> Part {
        let wall = self.started.elapsed();
        let report = self.context.report(false);
        rocksdb::perf::set_perf_stats(rocksdb::perf::PerfStatsLevel::Disable);
        let counter = |name: &str| Count(counter_in(&report, name));
        let storage_bytes = self
            .storage_bytes
            .zip(thread_storage_read_bytes())
            .map(|(before, after)| after.saturating_sub(before));
        Part {
            keys: keys as u64,
            found: stored
                .iter()
                .filter(|stored| **stored != super::reads::Stored::Absent)
                .count() as u64,
            same: stored
                .iter()
                .filter(|stored| **stored == super::reads::Stored::Same)
                .count() as u64,
            found_cached: Count(found_cached),
            block_cache_hits: counter("block_cache_hit_count"),
            block_reads: counter("block_read_count"),
            block_read_bytes: counter("block_read_byte"),
            block_read_nanos: counter("block_read_time"),
            blob_cache_hits: counter("blob_cache_hit_count"),
            blob_reads: counter("blob_read_count"),
            blob_read_bytes: counter("blob_read_byte"),
            blob_read_nanos: counter("blob_read_time"),
            bloom_may_hold: counter("bloom_sst_hit_count"),
            bloom_absent: counter("bloom_sst_miss_count"),
            memtable_hits: counter("get_from_memtable_count"),
            storage_bytes: Count(storage_bytes),
            wall,
        }
    }
}

/// The value of `name` in a perf context report, whose fields read `name = value`; none where
/// the report does not carry the counter.
pub(super) fn counter_in(report: &str, name: &str) -> Option<u64> {
    report.split(',').find_map(|field| {
        let (key, value) = field.split_once('=')?;
        if key.trim() != name {
            return None;
        }
        value.trim().split('@').next()?.trim().parse().ok()
    })
}

/// The bytes this thread had fetched from the storage device so far; page cache hits do not
/// count. None where the system does not tell.
fn thread_storage_read_bytes() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/thread-self/io")
            .ok()?
            .lines()
            .find_map(|line| line.strip_prefix("read_bytes:"))?
            .trim()
            .parse()
            .ok()
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// The parts of one check, and the node cache's view of its keys taken before the lookups.
#[derive(Default)]
pub(crate) struct Check {
    parts: Vec<Part>,
    /// Keys the node cache holds, counted exactly; unknown for columns it does not cache.
    cached_now: Count,
    /// Keys the node cache may have taken in at some time. The tracking is a bit set with false
    /// positives, so this is an upper bound and a hint, never a fact about a key.
    seen_hint: Count,
}

impl Check {
    pub(crate) fn new(cached_now: Option<u64>, seen_hint: Option<u64>) -> Self {
        Self {
            parts: Vec::new(),
            cached_now: Count(cached_now),
            seen_hint: Count(seen_hint),
        }
    }

    pub(crate) fn add(&mut self, part: Part) {
        self.parts.push(part);
    }

    pub(crate) fn log(&self, column: &'static str, wall: Duration) {
        let Some((height, stage)) = take_label() else {
            return;
        };
        let sum =
            |field: fn(&Part) -> Count| self.parts.iter().map(field).fold(Count::ZERO, Count::plus);
        let keys: u64 = self.parts.iter().map(|part| part.keys).sum();
        let found: u64 = self.parts.iter().map(|part| part.found).sum();
        let same: u64 = self.parts.iter().map(|part| part.same).sum();
        let slowest = self
            .parts
            .iter()
            .map(|part| part.wall)
            .max()
            .unwrap_or_default();
        tracing::debug!(
            height,
            stage,
            column,
            keys,
            found,
            same,
            found_cached = %sum(|part| part.found_cached),
            cached_now = %self.cached_now,
            seen_hint = %self.seen_hint,
            memtable = %sum(|part| part.memtable_hits),
            bloom_absent = %sum(|part| part.bloom_absent),
            bloom_may_hold = %sum(|part| part.bloom_may_hold),
            block_cache_hits = %sum(|part| part.block_cache_hits),
            block_reads = %sum(|part| part.block_reads),
            block_read_kib = %sum(|part| part.block_read_bytes).divided(1024),
            block_read_ms = %sum(|part| part.block_read_nanos).divided(1_000_000),
            blob_cache_hits = %sum(|part| part.blob_cache_hits),
            blob_reads = %sum(|part| part.blob_reads),
            blob_read_kib = %sum(|part| part.blob_read_bytes).divided(1024),
            blob_read_ms = %sum(|part| part.blob_read_nanos).divided(1_000_000),
            storage_read_kib = %sum(|part| part.storage_bytes).divided(1024),
            parts = self.parts.len(),
            slowest_part_ms = slowest.as_millis(),
            wall_ms = wall.as_millis(),
            "store clash check measured"
        );
    }
}
