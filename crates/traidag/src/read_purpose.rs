//! What a thread reads state for. The node cache counts its answers and the store reads behind its
//! misses per purpose, so a run shows which step of the node read what, at a few relaxed atomic
//! additions per read.

use std::cell::Cell;
use std::marker::PhantomData;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadPurpose {
    Other,
    PoolCheck,
    BlockCheck,
    Prefix,
    PrefixPrepare,
    PrefixWarm,
    Warm,
    WarmAhead,
    Proposal,
    ProposalCheck,
    Precheck,
    Install,
    Api,
    Preload,
}

impl ReadPurpose {
    pub const ALL: [Self; 14] = [
        Self::Other,
        Self::PoolCheck,
        Self::BlockCheck,
        Self::Prefix,
        Self::PrefixPrepare,
        Self::PrefixWarm,
        Self::Warm,
        Self::WarmAhead,
        Self::Proposal,
        Self::ProposalCheck,
        Self::Precheck,
        Self::Install,
        Self::Api,
        Self::Preload,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Other => "other",
            Self::PoolCheck => "pool_check",
            Self::BlockCheck => "block_check",
            Self::Prefix => "prefix",
            Self::PrefixPrepare => "prefix_prepare",
            Self::PrefixWarm => "prefix_warm",
            Self::Warm => "warm",
            Self::WarmAhead => "warm_ahead",
            Self::Proposal => "proposal",
            Self::ProposalCheck => "proposal_check",
            Self::Precheck => "precheck",
            Self::Install => "install",
            Self::Api => "api",
            Self::Preload => "preload",
        }
    }

    const fn index(self) -> usize {
        self as usize
    }
}

/// The nodes a store read brought, by kind: leaves and other nodes without a depth, then branches
/// and extensions by their depth.
pub const READ_KINDS: [&str; 6] = [
    "leaf",
    "depth_0_15",
    "depth_16_19",
    "depth_20_21",
    "depth_22_23",
    "depth_24_up",
];

const fn kind_index(depth: Option<u16>) -> usize {
    match depth {
        None => 0,
        Some(0..=15) => 1,
        Some(16..=19) => 2,
        Some(20..=21) => 3,
        Some(22..=23) => 4,
        Some(_) => 5,
    }
}

thread_local! {
    static PURPOSE: Cell<ReadPurpose> = const { Cell::new(ReadPurpose::Other) };
}

struct Counts {
    cached: AtomicU64,
    /// Time of the node cache answers, lock wait and copy included, and the lock wait alone.
    cached_nanos: AtomicU64,
    cache_lock_nanos: AtomicU64,
    stored: AtomicU64,
    store_nanos: AtomicU64,
    kinds: [AtomicU64; 6],
    seen_before: AtomicU64,
    first_time: AtomicU64,
}

impl Counts {
    const fn new() -> Self {
        Self {
            cached: AtomicU64::new(0),
            cached_nanos: AtomicU64::new(0),
            cache_lock_nanos: AtomicU64::new(0),
            stored: AtomicU64::new(0),
            store_nanos: AtomicU64::new(0),
            kinds: [const { AtomicU64::new(0) }; 6],
            seen_before: AtomicU64::new(0),
            first_time: AtomicU64::new(0),
        }
    }
}

static COUNTS: [Counts; 14] = [const { Counts::new() }; 14];

/// The purpose the calling thread reads for.
pub fn read_purpose() -> ReadPurpose {
    PURPOSE.with(Cell::get)
}

/// Counts the calling thread's reads for `purpose` from now on, for threads that do one thing and
/// for workers that take over the purpose of the thread that started them.
pub fn set_thread_read_purpose(purpose: ReadPurpose) {
    PURPOSE.with(|current| current.set(purpose));
}

/// Counts the calling thread's reads for `purpose` until the guard drops, then for the purpose
/// before.
pub fn enter_read_purpose(purpose: ReadPurpose) -> ReadPurposeGuard {
    ReadPurposeGuard(
        PURPOSE.with(|current| current.replace(purpose)),
        PhantomData,
    )
}

#[must_use = "the purpose ends when the guard drops"]
pub struct ReadPurposeGuard(ReadPurpose, PhantomData<Rc<()>>);

impl Drop for ReadPurposeGuard {
    fn drop(&mut self) {
        set_thread_read_purpose(self.0);
    }
}

/// Runs `work` with the calling thread's reads counted for `purpose`, then counts them for the
/// purpose before, also when `work` panics.
pub fn with_read_purpose<T>(purpose: ReadPurpose, work: impl FnOnce() -> T) -> T {
    let _purpose = enter_read_purpose(purpose);
    work()
}

fn counts() -> &'static Counts {
    &COUNTS[read_purpose().index()]
}

fn nanos(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

/// A read the node cache answered.
pub fn note_cached() {
    counts().cached.fetch_add(1, Ordering::Relaxed);
}

/// How long a read the node cache answered took, its copy included.
pub fn note_cached_time(took: Duration) {
    counts()
        .cached_nanos
        .fetch_add(nanos(took), Ordering::Relaxed);
}

/// How long a node cache lookup waited for the cache's lock.
pub fn note_cache_lock_wait(took: Duration) {
    counts()
        .cache_lock_nanos
        .fetch_add(nanos(took), Ordering::Relaxed);
}

/// `count` nodes read from the store in `took`.
pub fn note_stored(count: u64, took: Duration) {
    let counts = counts();
    counts.stored.fetch_add(count, Ordering::Relaxed);
    counts.store_nanos.fetch_add(nanos(took), Ordering::Relaxed);
}

/// A node a store read brought: its depth, if it has one, and whether the cache held it before,
/// where the cache keeps track.
pub fn note_stored_node(depth: Option<u16>, seen_before: Option<bool>) {
    let counts = counts();
    counts.kinds[kind_index(depth)].fetch_add(1, Ordering::Relaxed);
    match seen_before {
        Some(true) => counts.seen_before.fetch_add(1, Ordering::Relaxed),
        Some(false) => counts.first_time.fetch_add(1, Ordering::Relaxed),
        None => 0,
    };
}

/// Node reads of one purpose since the start.
#[derive(Clone, Copy, Debug)]
pub struct PurposeReads {
    pub purpose: ReadPurpose,
    /// Answered by the node cache, how long those answers took and how much of it was lock wait.
    pub cached: u64,
    pub cached_time: Duration,
    pub cache_lock_wait: Duration,
    /// Read from the store.
    pub stored: u64,
    pub store_time: Duration,
    /// The nodes read from the store by [`READ_KINDS`].
    pub kinds: [u64; 6],
    /// Store reads of nodes the cache had held before, and of nodes it never held.
    pub seen_before: u64,
    pub first_time: u64,
}

/// Node reads per purpose since the start.
pub fn reads_by_purpose() -> [PurposeReads; 14] {
    ReadPurpose::ALL.map(|purpose| {
        let counts = &COUNTS[purpose.index()];
        PurposeReads {
            purpose,
            cached: counts.cached.load(Ordering::Relaxed),
            cached_time: Duration::from_nanos(counts.cached_nanos.load(Ordering::Relaxed)),
            cache_lock_wait: Duration::from_nanos(counts.cache_lock_nanos.load(Ordering::Relaxed)),
            stored: counts.stored.load(Ordering::Relaxed),
            store_time: Duration::from_nanos(counts.store_nanos.load(Ordering::Relaxed)),
            kinds: counts
                .kinds
                .each_ref()
                .map(|kind| kind.load(Ordering::Relaxed)),
            seen_before: counts.seen_before.load(Ordering::Relaxed),
            first_time: counts.first_time.load(Ordering::Relaxed),
        }
    })
}
