/// Raise the calling thread's scheduling priority for time-sensitive node work.
/// On Linux this needs `CAP_SYS_NICE` or a sufficient `RLIMIT_NICE`.
/// Use `others_step_back` when the process cannot raise its priority.
pub fn favor_this_thread() {
    imp::favor();
}

/// Where a favored thread could not rise, moves every thread that did not ask behind the ones
/// that did, which any thread may do. Called once, when the favored threads run: what the others
/// start later stays behind with them, and what a favored thread starts stays with it, but a
/// thread can never come forward again.
pub fn others_step_back() {
    imp::others_step_back();
}

/// Set idle I/O priority for the calling thread on Linux.
pub fn yield_disk_this_thread() {
    imp::yield_disk();
}

/// Lower the calling thread's scheduling priority for background work.
/// Windows also lowers its file-cache priority. Use on dedicated threads
/// because restoring priority can require privileges.
pub fn step_back_this_thread() {
    thread_local! {
        static STEPPED_BACK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
    if !STEPPED_BACK.replace(true) {
        imp::step_back();
    }
}

#[cfg(windows)]
mod imp {
    use windows_sys::Win32::System::Threading::{
        GetCurrentThread, MEMORY_PRIORITY_INFORMATION, MEMORY_PRIORITY_LOW, SetThreadInformation,
        SetThreadPriority, THREAD_PRIORITY_ABOVE_NORMAL, THREAD_PRIORITY_BELOW_NORMAL,
        ThreadMemoryPriority,
    };

    pub(super) fn favor() {
        // SAFETY: the pseudo handle of the calling thread is always valid.
        unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL) };
    }

    pub(super) fn others_step_back() {}

    pub(super) fn yield_disk() {}

    pub(super) fn step_back() {
        let memory = MEMORY_PRIORITY_INFORMATION {
            MemoryPriority: MEMORY_PRIORITY_LOW,
        };
        let size = u32::try_from(size_of::<MEMORY_PRIORITY_INFORMATION>()).unwrap_or(u32::MAX);
        // SAFETY: the pseudo handle of the calling thread is always valid, and the information
        // is a plain value of the size given, read during the call only.
        unsafe {
            SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
            SetThreadInformation(
                GetCurrentThread(),
                ThreadMemoryPriority,
                (&raw const memory).cast(),
                size,
            );
        }
    }
}

#[cfg(target_vendor = "apple")]
mod imp {
    pub(super) fn favor() {
        // SAFETY: a call with plain values that concerns the calling thread alone.
        unsafe {
            libc::pthread_set_qos_class_self_np(libc::qos_class_t::QOS_CLASS_USER_INITIATED, 0)
        };
    }

    pub(super) fn others_step_back() {}

    pub(super) fn yield_disk() {}

    pub(super) fn step_back() {
        // SAFETY: a call with plain values that concerns the calling thread alone.
        unsafe { libc::pthread_set_qos_class_self_np(libc::qos_class_t::QOS_CLASS_UTILITY, 0) };
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod imp {
    use std::sync::{Mutex, PoisonError};

    /// How many nice steps lie between a favored thread and the others; about three to one in
    /// the share of a busy processor.
    const NICE_STEPS: libc::c_int = 5;

    /// The threads that could not rise, until the others have stepped back.
    static NOT_RISEN: Mutex<Option<Vec<libc::pid_t>>> = Mutex::new(Some(Vec::new()));

    /// `ioprio_set` names one thread by its id, 0 for the calling one.
    pub(super) const IOPRIO_WHO_PROCESS: libc::c_int = 1;
    /// Served when no request of another class waits.
    pub(super) const IOPRIO_CLASS_IDLE: libc::c_int = 3;
    pub(super) const IOPRIO_CLASS_SHIFT: libc::c_int = 13;

    pub(super) fn favor() {
        // SAFETY: a call with plain values; Linux keeps a nice value per thread, and 0 names the
        // calling one.
        if unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, -NICE_STEPS) } != 0
            && let Some(threads) = NOT_RISEN
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_mut()
        {
            // SAFETY: the call takes nothing and cannot fail.
            threads.push(unsafe { libc::gettid() });
        }
    }

    pub(super) fn others_step_back() {
        let not_risen = NOT_RISEN
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let Some(favored) = not_risen.filter(|favored| !favored.is_empty()) else {
            return;
        };
        let Ok(threads) = std::fs::read_dir("/proc/self/task") else {
            return;
        };
        let others = threads
            .flatten()
            .filter_map(|thread| thread.file_name().to_str()?.parse::<libc::id_t>().ok())
            .filter(|id| libc::pid_t::try_from(*id).is_ok_and(|thread| !favored.contains(&thread)));
        for id in others {
            // SAFETY: a call with plain values; a thread that ended meanwhile only gives an error.
            unsafe { libc::setpriority(libc::PRIO_PROCESS, id, NICE_STEPS) };
        }
    }

    pub(super) fn yield_disk() {
        // SAFETY: a call with plain values for the calling thread, which 0 names; moving its own
        // requests to the idle class needs no rights.
        unsafe {
            libc::syscall(
                libc::SYS_ioprio_set,
                IOPRIO_WHO_PROCESS,
                0,
                IOPRIO_CLASS_IDLE << IOPRIO_CLASS_SHIFT,
            )
        };
    }

    pub(super) fn step_back() {
        // SAFETY: calls with plain values for the calling thread, which 0 names; raising its own
        // nice value needs no rights. Behind the threads that stepped back, too.
        unsafe {
            let now = libc::getpriority(libc::PRIO_PROCESS, 0).max(0);
            libc::setpriority(libc::PRIO_PROCESS, 0, (now + NICE_STEPS).min(19));
        }
    }
}

#[cfg(not(any(
    windows,
    target_vendor = "apple",
    target_os = "linux",
    target_os = "android"
)))]
mod imp {
    pub(super) fn favor() {}

    pub(super) fn others_step_back() {}

    pub(super) fn yield_disk() {}

    pub(super) fn step_back() {}
}

#[cfg(test)]
#[path = "tests/thread_priority.rs"]
mod tests;
