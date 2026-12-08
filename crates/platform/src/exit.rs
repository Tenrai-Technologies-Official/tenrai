/// Ends the process at once: no destructor, exit handler or flush runs, on this thread or any
/// other, so none that hangs or that active threads still depend on can hold the exit up.
pub fn exit_now(code: i32) -> ! {
    imp::exit_now(code)
}

#[cfg(unix)]
mod imp {
    pub(super) fn exit_now(code: i32) -> ! {
        unsafe { libc::_exit(code) }
    }
}

#[cfg(windows)]
mod imp {
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, TerminateProcess};

    /// Ends the process at once, as `_exit` does on Unix: no exit handler and no flush runs, so
    /// none of them can hold the exit up.
    pub(super) fn exit_now(code: i32) -> ! {
        // SAFETY: the pseudo handle of the current process is always valid; the call ends it.
        unsafe { TerminateProcess(GetCurrentProcess(), code.cast_unsigned()) };
        std::process::exit(code)
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    pub(super) fn exit_now(code: i32) -> ! {
        std::process::exit(code)
    }
}
