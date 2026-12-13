use std::{
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

/// Resident memory the kernel counts for the process; reading it walks no pages.
#[derive(Default)]
pub(crate) struct ProcessMemory {
    pub(crate) rss_bytes: Option<u64>,
    pub(crate) anonymous_rss_bytes: Option<u64>,
}

#[derive(Clone, Copy)]
pub(crate) struct GlibcMemory {
    pub(crate) arena_used_bytes: u64,
    pub(crate) mapped_bytes: u64,
    pub(crate) arena_free_bytes: u64,
    pub(crate) allocated_bytes: u64,
}

pub(crate) fn sample() -> ProcessMemory {
    std::fs::read_to_string("/proc/self/status")
        .map(|status| parse_status(&status))
        .unwrap_or_default()
}

/// Anonymous huge pages, from `smaps_rollup`. The kernel walks every mapping for it while holding
/// the process's memory map lock, so this is for rare samples only.
pub(crate) fn sample_huge_pages() -> Option<u64> {
    let rollup = std::fs::read_to_string("/proc/self/smaps_rollup").ok()?;
    kib_field(&rollup, "AnonHugePages:")
}

/// The allocator accounting of the last trim decision and when it was taken.
pub(crate) fn last_heap() -> Option<(Instant, GlibcMemory)> {
    *LAST_HEAP.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How often the anonymous RSS is checked.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
const CHECK_EVERY: Duration = Duration::from_secs(60);

/// Even without growth, the kept heap is looked at this often: memory freed after a burst
/// stays resident without making the RSS grow.
#[cfg(any(test, all(target_os = "linux", target_env = "gnu")))]
const LOOK_AT_LEAST_EVERY: Duration = Duration::from_secs(30 * 60);

/// The longest wait for a periodic look, reached while each trim is soon allocated again.
#[cfg(any(test, all(target_os = "linux", target_env = "gnu")))]
const LOOK_AT_MOST_EVERY: Duration = Duration::from_secs(4 * 60 * 60);

static TRIMS: AtomicU64 = AtomicU64::new(0);
static TRIM_NANOS: AtomicU64 = AtomicU64::new(0);
static LOOK_EVERY_SECONDS: AtomicU64 = AtomicU64::new(0);
static LAST_HEAP: Mutex<Option<(Instant, GlibcMemory)>> = Mutex::new(None);

/// Trims so far and the time they took.
pub(crate) fn trims() -> (u64, Duration) {
    (
        TRIMS.load(Ordering::Relaxed),
        Duration::from_nanos(TRIM_NANOS.load(Ordering::Relaxed)),
    )
}

/// The current wait between periodic looks at the heap; `None` while nothing trims.
pub(crate) fn look_interval() -> Option<Duration> {
    match LOOK_EVERY_SECONDS.load(Ordering::Relaxed) {
        0 => None,
        seconds => Some(Duration::from_secs(seconds)),
    }
}

#[cfg(any(test, all(target_os = "linux", target_env = "gnu")))]
fn needs_trim(kept_free_bytes: u64, above: u64) -> bool {
    kept_free_bytes > above
}

/// glibc locks every arena during a heap walk. Back off while the node reuses trimmed memory.
#[cfg(any(test, all(target_os = "linux", target_env = "gnu")))]
struct TrimSchedule {
    above: u64,
    /// The largest anonymous RSS at a look.
    peak: Option<u64>,
    look_every: Duration,
    /// The RSS before and after the last trim, until the node allocates most of it again.
    trimmed: Option<(u64, u64)>,
}

#[cfg(any(test, all(target_os = "linux", target_env = "gnu")))]
impl TrimSchedule {
    fn new(above: u64) -> Self {
        Self {
            above,
            peak: None,
            look_every: LOOK_AT_LEAST_EVERY,
            trimmed: None,
        }
    }

    fn due_sample(&mut self, memory: ProcessMemory, since_look: Duration) -> Option<u64> {
        let rss = memory.anonymous_rss_bytes?;
        self.due(rss, since_look).then_some(rss)
    }

    fn due(&mut self, anonymous_rss: u64, since_look: Duration) -> bool {
        let peak = *self.peak.get_or_insert(anonymous_rss);
        if let Some((before, after)) = self.trimmed
            && anonymous_rss >= before - (before - after) / 4
        {
            self.trimmed = None;
            self.look_every = self.look_every.saturating_mul(2).min(LOOK_AT_MOST_EVERY);
        }
        if anonymous_rss.saturating_sub(peak) > self.above {
            self.look_every = LOOK_AT_LEAST_EVERY;
            return true;
        }
        since_look >= self.look_every
    }

    /// Records a look at the given RSS and, after a trim, the RSS the trim left.
    fn looked(&mut self, anonymous_rss: u64, after_trim: Option<u64>) {
        self.peak = Some(self.peak.unwrap_or(0).max(anonymous_rss));
        self.trimmed = after_trim.map(|after| (anonymous_rss, after.min(anonymous_rss)));
    }
}

/// Freed heap that still holds resident pages. glibc keeps counting a trimmed chunk as free, so its
/// own free count stays high after a trim and cannot tell whether trimming again would help.
#[cfg(any(test, all(target_os = "linux", target_env = "gnu")))]
fn resident_free(anonymous_rss_bytes: u64, allocated_bytes: u64) -> u64 {
    anonymous_rss_bytes.saturating_sub(allocated_bytes)
}

fn parse_status(status: &str) -> ProcessMemory {
    ProcessMemory {
        rss_bytes: kib_field(status, "VmRSS:"),
        anonymous_rss_bytes: kib_field(status, "RssAnon:"),
    }
}

/// A `kB` field of a /proc file in bytes.
fn kib_field(text: &str, name: &str) -> Option<u64> {
    let value = text.lines().find_map(|line| line.strip_prefix(name))?;
    value
        .trim()
        .strip_suffix("kB")?
        .trim()
        .parse::<u64>()
        .ok()?
        .checked_mul(1024)
}

/// Limit glibc arenas before starting worker threads, and keep freed memory in them.
///
/// glibc otherwise hands memory back to the kernel on ordinary frees: every large block it
/// maps alone and every shrinking arena top costs an munmap or madvise, and the TLB flush
/// that follows interrupts every CPU the node runs on. On a virtual machine those flushes
/// take milliseconds and often happen while a lock is held. Fixed thresholds keep blocks up
/// to 32 MiB in the arenas and their tops resident; the heap trim returns memory when asked.
pub(crate) fn bound_heap_arenas() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        glibc::set_arena_max(arena_max(
            std::thread::available_parallelism().map_or(1, std::num::NonZero::get),
        ));
        glibc::keep_freed_memory();
    }
}

#[cfg(any(test, all(target_os = "linux", target_env = "gnu")))]
fn arena_max(cores: usize) -> i32 {
    i32::try_from(cores.saturating_mul(2).clamp(8, 64)).unwrap_or(64)
}

/// Return unused heap pages once the estimated resident free heap passes the threshold.
pub(crate) fn start_trimming(above: Option<u64>) {
    let Some(above) = above else {
        return;
    };
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    let _ = above;
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        let started = std::thread::Builder::new()
            .name("heap-trim".into())
            .spawn(move || {
                let mut schedule = TrimSchedule::new(above);
                let mut looked = Instant::now();
                LOOK_EVERY_SECONDS.store(schedule.look_every.as_secs(), Ordering::Relaxed);
                loop {
                    std::thread::sleep(CHECK_EVERY);
                    let waited = schedule.look_every;
                    let due = schedule.due_sample(sample(), looked.elapsed());
                    if schedule.look_every != waited {
                        LOOK_EVERY_SECONDS.store(schedule.look_every.as_secs(), Ordering::Relaxed);
                        tracing::debug!(
                            minutes = schedule.look_every.as_secs() / 60,
                            "periodic heap look interval changed"
                        );
                    }
                    let Some(rss) = due else {
                        continue;
                    };
                    looked = Instant::now();
                    let Some(heap) = glibc::sample() else {
                        break;
                    };
                    let look_took = looked.elapsed();
                    *LAST_HEAP.lock().unwrap_or_else(PoisonError::into_inner) =
                        Some((looked, heap));
                    // Anonymous RSS also includes memory outside the allocator.
                    let kept = resident_free(rss, heap.allocated_bytes).min(heap.arena_free_bytes);
                    if !needs_trim(kept, above) {
                        schedule.looked(rss, None);
                        tracing::debug!(
                            kept,
                            rss,
                            look_millis = look_took.as_millis(),
                            "the heap keeps too little to trim"
                        );
                        continue;
                    }
                    let began = Instant::now();
                    if !glibc::trim() {
                        break;
                    }
                    let took = began.elapsed();
                    TRIMS.fetch_add(1, Ordering::Relaxed);
                    TRIM_NANOS.fetch_add(
                        u64::try_from(took.as_nanos()).unwrap_or(u64::MAX),
                        Ordering::Relaxed,
                    );
                    let rss_after = sample().anonymous_rss_bytes.unwrap_or(rss);
                    schedule.looked(rss, Some(rss_after));
                    tracing::debug!(
                        kept,
                        rss_before = rss,
                        rss_after,
                        look_millis = look_took.as_millis(),
                        millis = took.as_millis(),
                        "heap trim completed"
                    );
                }
                LOOK_EVERY_SECONDS.store(0, Ordering::Relaxed);
            });
        if let Err(error) = started {
            tracing::warn!(%error, "the heap is not trimmed");
        }
    }
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod glibc {
    use super::GlibcMemory;
    use std::{
        ffi::{c_char, c_void},
        mem, ptr,
        sync::OnceLock,
    };

    #[repr(C)]
    struct Mallinfo2 {
        arena: usize,
        ordblks: usize,
        smblks: usize,
        hblks: usize,
        hblkhd: usize,
        usmblks: usize,
        fsmblks: usize,
        uordblks: usize,
        fordblks: usize,
        keepcost: usize,
    }

    type ReadMallinfo2 = unsafe extern "C" fn() -> Mallinfo2;

    #[link(name = "dl")]
    unsafe extern "C" {
        fn dlsym(handle: *mut c_void, name: *const c_char) -> *mut c_void;
    }

    fn resolve_mallinfo2() -> Option<ReadMallinfo2> {
        // SAFETY: null is RTLD_DEFAULT and the name is NUL terminated.
        let symbol = unsafe { dlsym(ptr::null_mut(), c"mallinfo2".as_ptr()) };
        if symbol.is_null() {
            return None;
        }
        // SAFETY: the resolved glibc function has the signature above.
        Some(unsafe { mem::transmute::<*mut c_void, ReadMallinfo2>(symbol) })
    }

    type TrimHeap = unsafe extern "C" fn(usize) -> i32;

    type SetOption = unsafe extern "C" fn(i32, i32) -> i32;

    /// glibc's `M_ARENA_MAX`.
    const ARENA_MAX: i32 = -8;
    /// glibc's `M_TRIM_THRESHOLD`.
    const TRIM_THRESHOLD: i32 = -1;
    /// glibc's `M_MMAP_THRESHOLD`.
    const MMAP_THRESHOLD: i32 = -3;
    /// Largest block an arena keeps; glibc's own ceiling for 64-bit systems.
    const KEPT_BLOCK_BYTES: i32 = 32 * 1024 * 1024;
    /// Free memory an arena top may hold before glibc trims it on its own.
    const KEPT_TOP_BYTES: i32 = 1024 * 1024 * 1024;

    fn set_option(option: i32, value: i32) {
        // SAFETY: null is RTLD_DEFAULT and the name is NUL terminated.
        let symbol = unsafe { dlsym(ptr::null_mut(), c"mallopt".as_ptr()) };
        if symbol.is_null() {
            return;
        }
        // SAFETY: the resolved glibc function has the signature above.
        let set = unsafe { mem::transmute::<*mut c_void, SetOption>(symbol) };
        // SAFETY: an option of the allocator, set before the node starts its threads.
        unsafe { set(option, value) };
    }

    pub(super) fn set_arena_max(arenas: i32) {
        set_option(ARENA_MAX, arenas);
    }

    /// Fixed thresholds also end glibc's own raising of them after large frees.
    pub(super) fn keep_freed_memory() {
        set_option(MMAP_THRESHOLD, KEPT_BLOCK_BYTES);
        set_option(TRIM_THRESHOLD, KEPT_TOP_BYTES);
    }

    fn resolve_malloc_trim() -> Option<TrimHeap> {
        // SAFETY: null is RTLD_DEFAULT and the name is NUL terminated.
        let symbol = unsafe { dlsym(ptr::null_mut(), c"malloc_trim".as_ptr()) };
        if symbol.is_null() {
            return None;
        }
        // SAFETY: the resolved glibc function has the signature above.
        Some(unsafe { mem::transmute::<*mut c_void, TrimHeap>(symbol) })
    }

    /// Returns free memory at the top and inside every arena; false if glibc lacks the call.
    pub(super) fn trim() -> bool {
        static TRIM: OnceLock<Option<TrimHeap>> = OnceLock::new();
        let Some(trim) = TRIM.get_or_init(resolve_malloc_trim).as_ref() else {
            return false;
        };
        // SAFETY: a pad of zero keeps nothing beyond what the arenas still use.
        unsafe { trim(0) };
        true
    }

    pub(super) fn sample() -> Option<GlibcMemory> {
        // Older glibc versions can still run the node without this symbol.
        static READ: OnceLock<Option<ReadMallinfo2>> = OnceLock::new();
        let read = READ.get_or_init(resolve_mallinfo2).as_ref()?;
        // SAFETY: the function takes no arguments and returns a snapshot by value.
        let info = unsafe { read() };
        let arena_used_bytes = info.uordblks as u64;
        let mapped_bytes = info.hblkhd as u64;
        Some(GlibcMemory {
            arena_used_bytes,
            mapped_bytes,
            arena_free_bytes: info.fordblks as u64,
            allocated_bytes: arena_used_bytes.saturating_add(mapped_bytes),
        })
    }
}

#[cfg(test)]
#[path = "tests/process_memory.rs"]
mod tests;
