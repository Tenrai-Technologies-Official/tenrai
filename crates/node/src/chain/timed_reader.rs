use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    ordered_index::{OrderedIndexError, OrderedIndexNodeReader},
    patricia::{MapError, NodeReader},
};

/// Node cache hits take a few microseconds.
const STORAGE_READ: Duration = Duration::from_micros(20);
const SLOW_READ: Duration = Duration::from_millis(1);

pub(crate) struct TimedReader<'a, R> {
    inner: &'a R,
    reads: AtomicU64,
    nanos: AtomicU64,
    storage_reads: AtomicU64,
    storage_nanos: AtomicU64,
    slow_reads: AtomicU64,
}

impl<'a, R> TimedReader<'a, R> {
    pub(crate) const fn new(inner: &'a R) -> Self {
        Self {
            inner,
            reads: AtomicU64::new(0),
            nanos: AtomicU64::new(0),
            storage_reads: AtomicU64::new(0),
            storage_nanos: AtomicU64::new(0),
            slow_reads: AtomicU64::new(0),
        }
    }

    pub(crate) fn reads(&self) -> u64 {
        self.reads.load(Ordering::Relaxed)
    }

    pub(crate) fn waited(&self) -> Duration {
        Duration::from_nanos(self.nanos.load(Ordering::Relaxed))
    }

    pub(crate) fn storage_reads(&self) -> u64 {
        self.storage_reads.load(Ordering::Relaxed)
    }

    pub(crate) fn storage_waited(&self) -> Duration {
        Duration::from_nanos(self.storage_nanos.load(Ordering::Relaxed))
    }

    pub(crate) fn slow_reads(&self) -> u64 {
        self.slow_reads.load(Ordering::Relaxed)
    }

    fn timed<T>(&self, read: impl FnOnce() -> T) -> T {
        let started = Instant::now();
        let value = read();
        let elapsed = started.elapsed();
        let took = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
        self.reads.fetch_add(1, Ordering::Relaxed);
        self.nanos.fetch_add(took, Ordering::Relaxed);
        if elapsed >= STORAGE_READ {
            self.storage_reads.fetch_add(1, Ordering::Relaxed);
            self.storage_nanos.fetch_add(took, Ordering::Relaxed);
        }
        if elapsed >= SLOW_READ {
            self.slow_reads.fetch_add(1, Ordering::Relaxed);
        }
        value
    }
}

impl<R: NodeReader> NodeReader for TimedReader<'_, R> {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        self.timed(|| self.inner.read_node(id))
    }
}

impl<R: OrderedIndexNodeReader> OrderedIndexNodeReader for TimedReader<'_, R> {
    fn read_ordered_index_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, OrderedIndexError> {
        self.timed(|| self.inner.read_ordered_index_node(id))
    }
}
