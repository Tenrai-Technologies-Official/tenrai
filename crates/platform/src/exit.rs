/// Exit without running Unix native destructors that active threads may still depend on.
pub fn exit_now(code: i32) -> ! {
    imp::exit_now(code)
}

#[cfg(unix)]
mod imp {
    pub(super) fn exit_now(code: i32) -> ! {
        unsafe { libc::_exit(code) }
    }
}

#[cfg(not(unix))]
mod imp {
    pub(super) fn exit_now(code: i32) -> ! {
        std::process::exit(code)
    }
}
