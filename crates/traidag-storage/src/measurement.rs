//! Settings a measurement changes from the environment, such as cache sizes or a switched-off state expiry.
//! Only builds with the `measurement` or `test-support` feature read them; a release node has none of them
//! and always runs its defaults.

/// The value a measurement sets for `name`, or `None` in a build without measurements.
pub fn measurement(name: &str) -> Option<std::ffi::OsString> {
    if cfg!(any(test, feature = "test-support", feature = "measurement")) {
        std::env::var_os(name)
    } else {
        None
    }
}

/// The value a measurement sets for `name` as text, or `None`.
pub fn measurement_text(name: &str) -> Option<String> {
    measurement(name)?.into_string().ok()
}
