/// Ends the process where a test names this point, as a crash would: nothing is dropped and nothing
/// flushed, so a later start finds only what the disk holds.
#[cfg(any(test, feature = "test-support"))]
pub fn crash_point(name: &str) {
    if std::env::var("TENRAI_CRASH_AT").as_deref() == Ok(name) {
        std::process::exit(CRASH_EXIT_CODE);
    }
}

#[cfg(not(any(test, feature = "test-support")))]
pub fn crash_point(_name: &str) {}

/// Exit status for a triggered [`crash_point`].
pub const CRASH_EXIT_CODE: i32 = 86;
