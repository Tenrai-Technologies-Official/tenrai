/// Request millisecond timer resolution on Windows while the guard lives.
/// QUIC pacing uses these wakeups.
pub fn fine_timers() -> FineTimers {
    FineTimers { held: imp::hold() }
}

/// Keeps the finer timer wake-ups of [`fine_timers`] until dropped.
pub struct FineTimers {
    held: bool,
}

impl FineTimers {
    /// Whether the system granted the finer wake-ups; always false where they need no asking.
    pub fn held(&self) -> bool {
        self.held
    }
}

impl Drop for FineTimers {
    fn drop(&mut self) {
        if self.held {
            imp::release();
        }
    }
}

#[cfg(windows)]
mod imp {
    // Declared here rather than through a windows-sys feature, which would rebuild every crate
    // that shares windows-sys for two functions.
    #[link(name = "winmm")]
    unsafe extern "system" {
        fn timeBeginPeriod(period: u32) -> u32;
        fn timeEndPeriod(period: u32) -> u32;
    }

    const PERIOD_MILLIS: u32 = 1;
    const TIMERR_NOERROR: u32 = 0;

    pub(super) fn hold() -> bool {
        // SAFETY: the call takes a plain value and only changes how often timers wake.
        unsafe { timeBeginPeriod(PERIOD_MILLIS) == TIMERR_NOERROR }
    }

    pub(super) fn release() {
        // SAFETY: as above; it ends the one period `hold` began.
        unsafe { timeEndPeriod(PERIOD_MILLIS) };
    }
}

#[cfg(not(windows))]
mod imp {
    pub(super) fn hold() -> bool {
        false
    }

    pub(super) fn release() {}
}

#[cfg(test)]
mod tests {
    use super::fine_timers;

    #[test]
    fn windows_grants_the_finer_wake_ups_and_other_systems_need_none() {
        let timers = fine_timers();
        assert_eq!(timers.held(), cfg!(windows));
        let nested = fine_timers();
        assert_eq!(nested.held(), cfg!(windows), "periods nest");
    }
}
