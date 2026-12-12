//! A process stop that long coin cache statements notice while they run.
use std::sync::atomic::{AtomicBool, Ordering};

static STOP: AtomicBool = AtomicBool::new(false);

#[cfg(test)]
thread_local! {
    /// A stop that only this test thread sees.
    pub(crate) static STOP_FOR_TEST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Ends every long coin cache statement of this process at its next step.
pub fn request_stop() {
    STOP.store(true, Ordering::Relaxed);
}

pub(crate) fn stopping() -> bool {
    #[cfg(test)]
    if STOP_FOR_TEST.with(std::cell::Cell::get) {
        return true;
    }
    requested()
}

/// The process-wide stop alone, for threads other than the one that runs the statement.
pub(crate) fn requested() -> bool {
    STOP.load(Ordering::Relaxed)
}
