use std::sync::OnceLock;

/// Raise the Unix soft open-file limit to the allowed maximum and return it.
/// Windows returns `None` because handles are limited by memory.
pub fn open_file_limit() -> Option<u64> {
    static LIMIT: OnceLock<Option<u64>> = OnceLock::new();
    *LIMIT.get_or_init(imp::raise)
}

#[cfg(unix)]
mod imp {
    use std::mem::MaybeUninit;

    /// MacOS refuses more than `OPEN_MAX` whatever the hard limit says.
    #[cfg(target_vendor = "apple")]
    const MOST: libc::rlim_t = 10_240;
    /// The system-wide default of Linux for one process, which a hard limit of "unlimited" does
    /// not lift.
    #[cfg(not(target_vendor = "apple"))]
    const MOST: libc::rlim_t = 1 << 20;

    pub(super) fn raise() -> Option<u64> {
        let mut limit = MaybeUninit::<libc::rlimit>::uninit();
        // SAFETY: the call writes one `rlimit` into the space it is given.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limit.as_mut_ptr()) } != 0 {
            return None;
        }
        // SAFETY: the call above succeeded, so it wrote the value.
        let limit = unsafe { limit.assume_init() };
        let wanted = limit.rlim_max.min(MOST);
        if wanted <= limit.rlim_cur {
            return Some(limit.rlim_cur);
        }
        let raised = libc::rlimit {
            rlim_cur: wanted,
            rlim_max: limit.rlim_max,
        };
        // SAFETY: the call reads one `rlimit` and changes nothing but this process's limit.
        let granted = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) } == 0;
        Some(if granted { wanted } else { limit.rlim_cur })
    }
}

#[cfg(not(unix))]
mod imp {
    pub(super) fn raise() -> Option<u64> {
        None
    }
}
