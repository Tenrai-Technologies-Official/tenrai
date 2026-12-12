use std::{ffi::CString, io, os::unix::ffi::OsStrExt, path::Path};

pub(super) fn available_disk_bytes(path: &Path) -> io::Result<u64> {
    let stat = statvfs(path)?;
    widened(stat.f_bavail)
        .checked_mul(widened(stat.f_frsize))
        .ok_or_else(|| io::Error::other("filesystem free-space value overflows u64"))
}

pub(super) fn total_disk_bytes(path: &Path) -> io::Result<u64> {
    let stat = statvfs(path)?;
    widened(stat.f_blocks)
        .checked_mul(widened(stat.f_frsize))
        .ok_or_else(|| io::Error::other("filesystem size value overflows u64"))
}

fn statvfs(path: &Path) -> io::Result<libc::statvfs> {
    let path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "the path contains an interior NUL byte",
        )
    })?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { stat.assume_init() })
}

/// The two fields are 32 or 64 bits wide depending on the system.
fn widened(value: impl Into<u64>) -> u64 {
    value.into()
}
