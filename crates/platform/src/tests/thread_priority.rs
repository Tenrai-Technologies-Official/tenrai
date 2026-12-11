use super::{favor_this_thread, others_step_back, step_back_this_thread, yield_disk_this_thread};

#[test]
fn a_favored_thread_goes_on_working() {
    let worked = std::thread::spawn(|| {
        favor_this_thread();
        others_step_back();
        others_step_back();
        favor_this_thread();
        true
    });
    assert!(worked.join().unwrap());
}

#[cfg(windows)]
#[test]
fn windows_runs_a_favored_thread_above_the_normal_priority() {
    use windows_sys::Win32::System::Threading::{
        GetCurrentThread, GetThreadPriority, THREAD_PRIORITY_ABOVE_NORMAL,
    };
    let priority = std::thread::spawn(|| {
        favor_this_thread();
        // SAFETY: the pseudo handle of the calling thread is always valid.
        unsafe { GetThreadPriority(GetCurrentThread()) }
    });
    assert_eq!(priority.join().unwrap(), THREAD_PRIORITY_ABOVE_NORMAL);
}

#[test]
fn a_thread_that_stepped_back_goes_on_working() {
    let worked = std::thread::spawn(|| {
        step_back_this_thread();
        step_back_this_thread();
        true
    });
    assert!(worked.join().unwrap());
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn linux_steps_a_thread_back_once_however_often_it_asks() {
    let (before, after) = std::thread::spawn(|| {
        // SAFETY: calls with plain values for the calling thread, which 0 names.
        let before = unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) };
        step_back_this_thread();
        step_back_this_thread();
        // SAFETY: as above.
        let after = unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) };
        (before, after)
    })
    .join()
    .unwrap();
    assert_eq!(after, (before.max(0) + 5).min(19));
}

#[test]
fn a_thread_that_yields_the_disk_goes_on_working() {
    let worked = std::thread::spawn(|| {
        yield_disk_this_thread();
        yield_disk_this_thread();
        std::fs::read_dir(".").is_ok()
    });
    assert!(worked.join().unwrap());
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn linux_moves_only_the_thread_that_yields_the_disk_to_the_idle_class() {
    use super::imp::{IOPRIO_CLASS_IDLE, IOPRIO_CLASS_SHIFT, IOPRIO_WHO_PROCESS};
    fn class() -> libc::c_long {
        // SAFETY: a call with plain values for the calling thread, which 0 names.
        unsafe { libc::syscall(libc::SYS_ioprio_get, IOPRIO_WHO_PROCESS, 0) >> IOPRIO_CLASS_SHIFT }
    }
    // A test run started in the idle class already, as under `ionice -c3`, keeps that class.
    let before = class();
    let yielded = std::thread::spawn(|| {
        yield_disk_this_thread();
        class()
    })
    .join()
    .unwrap();
    let other = std::thread::spawn(class).join().unwrap();
    assert_eq!(yielded, libc::c_long::from(IOPRIO_CLASS_IDLE));
    assert_eq!((class(), other), (before, before));
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn linux_threads_a_yielding_thread_starts_stay_in_the_idle_class() {
    use super::imp::{IOPRIO_CLASS_IDLE, IOPRIO_CLASS_SHIFT, IOPRIO_WHO_PROCESS};
    fn class() -> libc::c_long {
        // SAFETY: a call with plain values for the calling thread, which 0 names.
        unsafe { libc::syscall(libc::SYS_ioprio_get, IOPRIO_WHO_PROCESS, 0) >> IOPRIO_CLASS_SHIFT }
    }
    let started = std::thread::spawn(|| {
        yield_disk_this_thread();
        std::thread::spawn(class).join().unwrap()
    })
    .join()
    .unwrap();
    assert_eq!(started, libc::c_long::from(IOPRIO_CLASS_IDLE));
}

#[cfg(windows)]
#[test]
fn windows_runs_a_thread_that_stepped_back_below_the_normal_priority_with_low_pages() {
    use windows_sys::Win32::System::Threading::{
        GetCurrentThread, GetThreadInformation, GetThreadPriority, MEMORY_PRIORITY_INFORMATION,
        MEMORY_PRIORITY_LOW, THREAD_PRIORITY_BELOW_NORMAL, ThreadMemoryPriority,
    };
    let stepped_back = std::thread::spawn(|| {
        step_back_this_thread();
        let mut memory = MEMORY_PRIORITY_INFORMATION { MemoryPriority: 0 };
        let size = u32::try_from(size_of::<MEMORY_PRIORITY_INFORMATION>()).unwrap();
        // SAFETY: the pseudo handle of the calling thread is always valid, and the information
        // is a plain value of the size given, written during the call only.
        unsafe {
            GetThreadInformation(
                GetCurrentThread(),
                ThreadMemoryPriority,
                (&raw mut memory).cast(),
                size,
            );
            (GetThreadPriority(GetCurrentThread()), memory.MemoryPriority)
        }
    });
    assert_eq!(
        stepped_back.join().unwrap(),
        (THREAD_PRIORITY_BELOW_NORMAL, MEMORY_PRIORITY_LOW)
    );
}
