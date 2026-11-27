use std::time::Duration;

/// CPU time the calling thread has used so far, in user and kernel mode together, where the
/// platform reports it.
pub fn thread_cpu_time() -> Option<Duration> {
    imp::thread_cpu_time()
}

#[cfg(windows)]
mod imp {
    use std::time::Duration;
    use windows_sys::Win32::{
        Foundation::FILETIME,
        System::Threading::{GetCurrentThread, GetThreadTimes},
    };

    pub(super) fn thread_cpu_time() -> Option<Duration> {
        let empty = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let (mut created, mut exited, mut kernel, mut user) = (empty, empty, empty, empty);
        // SAFETY: the pseudo handle of the calling thread is always valid, and every pointer
        // names a FILETIME that lives through the call.
        let read = unsafe {
            GetThreadTimes(
                GetCurrentThread(),
                &mut created,
                &mut exited,
                &mut kernel,
                &mut user,
            )
        };
        (read != 0).then(|| ticks(kernel) + ticks(user))
    }

    /// A FILETIME counts 100 ns ticks.
    fn ticks(time: FILETIME) -> Duration {
        let count = (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime);
        Duration::from_nanos(count.saturating_mul(100))
    }
}

#[cfg(unix)]
mod imp {
    use std::time::Duration;

    pub(super) fn thread_cpu_time() -> Option<Duration> {
        let mut time = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `time` is a timespec the call fills in.
        if unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut time) } != 0 {
            return None;
        }
        Some(Duration::new(
            u64::try_from(time.tv_sec).ok()?,
            u32::try_from(time.tv_nsec).ok()?,
        ))
    }
}

#[cfg(not(any(windows, unix)))]
mod imp {
    pub(super) fn thread_cpu_time() -> Option<std::time::Duration> {
        None
    }
}

#[cfg(test)]
#[path = "tests/thread_time.rs"]
mod tests;
