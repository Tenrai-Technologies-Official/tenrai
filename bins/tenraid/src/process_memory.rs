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
