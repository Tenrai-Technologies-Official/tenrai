//! NUL-terminated Win32 paths. Long absolute paths use the verbatim prefix.

use std::{io, os::windows::ffi::OsStrExt, path::Path};

/// From this many UTF-16 units on, a path takes its `\\?\` form: a directory must leave room for
/// an 8.3 name inside MAX_PATH, as Rust's file functions also assume.
const LONG: usize = 248;

/// `path` as a NUL-terminated wide string for a Win32 call.
pub(crate) fn win32_path(path: &Path) -> io::Result<Vec<u16>> {
    let mut wide = path.as_os_str().encode_wide().collect::<Vec<_>>();
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a path may not hold a NUL character",
        ));
    }
    if wide.len() >= LONG && !starts_with(&wide, r"\\?\") {
        wide = verbatim(&std::path::absolute(path)?);
    }
    wide.push(0);
    Ok(wide)
}

fn starts_with(wide: &[u16], prefix: &str) -> bool {
    let prefix = prefix.encode_utf16().collect::<Vec<_>>();
    wide.starts_with(&prefix)
}

/// The `\\?\` form of an absolute path: `C:\a` becomes `\\?\C:\a`, `\\server\share` becomes
/// `\\?\UNC\server\share`; a path already in that form or a device path stays as it is.
fn verbatim(absolute: &Path) -> Vec<u16> {
    let wide = absolute.as_os_str().encode_wide().collect::<Vec<_>>();
    if starts_with(&wide, r"\\?\") || starts_with(&wide, r"\\.\") {
        return wide;
    }
    let (prefix, rest) = if starts_with(&wide, r"\\") {
        (r"\\?\UNC\", &wide[2..])
    } else {
        (r"\\?\", &wide[..])
    };
    prefix.encode_utf16().chain(rest.iter().copied()).collect()
}

#[cfg(test)]
#[path = "tests/long_path.rs"]
mod tests;
