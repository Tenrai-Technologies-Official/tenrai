use super::{favor_this_thread, others_step_back, step_back_this_thread};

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
