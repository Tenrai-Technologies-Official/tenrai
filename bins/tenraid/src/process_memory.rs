use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

#[derive(Default)]
pub(crate) struct ProcessMemory {
    pub(crate) rss_bytes: Option<u64>,
    pub(crate) anonymous_rss_bytes: Option<u64>,
    pub(crate) anonymous_huge_pages_bytes: Option<u64>,
    pub(crate) glibc: Option<GlibcMemory>,
}

pub(crate) struct GlibcMemory {
    pub(crate) arena_used_bytes: u64,
    pub(crate) mapped_bytes: u64,
    pub(crate) arena_free_bytes: u64,
    pub(crate) allocated_bytes: u64,
}

pub(crate) fn sample() -> ProcessMemory {
    ProcessMemory {
        glibc: sample_glibc(),
        ..sample_resident_memory()
    }
}

/// How often the kept heap is checked.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
const TRIM_EVERY: Duration = Duration::from_secs(60);

static TRIMS: AtomicU64 = AtomicU64::new(0);
static TRIM_NANOS: AtomicU64 = AtomicU64::new(0);

/// Trims so far and the time they took.
pub(crate) fn trims() -> (u64, Duration) {
    (
        TRIMS.load(Ordering::Relaxed),
        Duration::from_nanos(TRIM_NANOS.load(Ordering::Relaxed)),
    )
}

#[cfg(any(test, all(target_os = "linux", target_env = "gnu")))]
fn needs_trim(kept_free_bytes: u64, above: u64) -> bool {
    kept_free_bytes > above
}

/// Freed heap that still holds resident pages. glibc keeps counting a trimmed chunk as free, so its
/// own free count stays high after a trim and cannot tell whether trimming again would help.
#[cfg(any(test, all(target_os = "linux", target_env = "gnu")))]
fn resident_free(anonymous_rss_bytes: u64, allocated_bytes: u64) -> u64 {
    anonymous_rss_bytes.saturating_sub(allocated_bytes)
}

/// `RssAnon` from /proc/self/status, which is cheap to read, unlike smaps_rollup.
#[cfg(any(test, all(target_os = "linux", target_env = "gnu")))]
fn parse_anonymous_rss(status: &str) -> Option<u64> {
    let value = status
        .lines()
        .find_map(|line| line.strip_prefix("RssAnon:"))?;
    value
        .trim()
        .strip_suffix("kB")?
        .trim()
        .parse::<u64>()
        .ok()?
        .checked_mul(1024)
}

/// Limit glibc arenas before starting worker threads.
pub(crate) fn bound_heap_arenas() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    glibc::set_arena_max(arena_max(
        std::thread::available_parallelism().map_or(1, std::num::NonZero::get),
    ));
}

#[cfg(any(test, all(target_os = "linux", target_env = "gnu")))]
fn arena_max(cores: usize) -> i32 {
    i32::try_from(cores.saturating_mul(2).clamp(8, 64)).unwrap_or(64)
}

/// Return unused heap pages once the estimated resident free heap reaches the threshold.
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
                let anonymous_rss = || {
                    std::fs::read_to_string("/proc/self/status")
                        .ok()
                        .and_then(|status| parse_anonymous_rss(&status))
                };
                loop {
                    std::thread::sleep(TRIM_EVERY);
                    let (Some(rss), Some(heap)) = (anonymous_rss(), sample_glibc()) else {
                        return;
                    };
                    // Anonymous RSS also includes memory outside the allocator.
                    let kept = resident_free(rss, heap.allocated_bytes).min(heap.arena_free_bytes);
                    if !needs_trim(kept, above) {
                        continue;
                    }
                    let began = std::time::Instant::now();
                    if !glibc::trim() {
                        return;
                    }
                    let took = began.elapsed();
                    TRIMS.fetch_add(1, Ordering::Relaxed);
                    TRIM_NANOS.fetch_add(
                        u64::try_from(took.as_nanos()).unwrap_or(u64::MAX),
                        Ordering::Relaxed,
                    );
                    tracing::debug!(
                        kept,
                        rss_before = rss,
                        rss_after = anonymous_rss().unwrap_or(0),
                        millis = took.as_millis(),
                        "free heap given back to the system"
                    );
                }
            });
        if let Err(error) = started {
            tracing::warn!(%error, "the heap is not trimmed");
        }
    }
}

#[cfg(target_os = "linux")]
fn sample_resident_memory() -> ProcessMemory {
    std::fs::read_to_string("/proc/self/smaps_rollup")
        .map(|text| parse_rollup(&text))
        .unwrap_or_default()
}

#[cfg(not(target_os = "linux"))]
fn sample_resident_memory() -> ProcessMemory {
    ProcessMemory::default()
}

#[cfg(any(test, target_os = "linux"))]
fn parse_rollup(text: &str) -> ProcessMemory {
    let mut memory = ProcessMemory::default();
    for (name, value) in text.lines().filter_map(|line| line.split_once(':')) {
        let output = match name {
            "Rss" => &mut memory.rss_bytes,
            "Anonymous" => &mut memory.anonymous_rss_bytes,
            "AnonHugePages" => &mut memory.anonymous_huge_pages_bytes,
            _ => continue,
        };
        *output = value
            .trim()
            .strip_suffix("kB")
            .and_then(|amount| amount.trim().parse::<u64>().ok())
            .and_then(|kib| kib.checked_mul(1024));
    }
    memory
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
use glibc::sample as sample_glibc;

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn sample_glibc() -> Option<GlibcMemory> {
    None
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

    pub(super) fn set_arena_max(arenas: i32) {
        // SAFETY: null is RTLD_DEFAULT and the name is NUL terminated.
        let symbol = unsafe { dlsym(ptr::null_mut(), c"mallopt".as_ptr()) };
        if symbol.is_null() {
            return;
        }
        // SAFETY: the resolved glibc function has the signature above.
        let set = unsafe { mem::transmute::<*mut c_void, SetOption>(symbol) };
        // SAFETY: an option of the allocator, set before the node starts its threads.
        unsafe { set(ARENA_MAX, arenas) };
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
