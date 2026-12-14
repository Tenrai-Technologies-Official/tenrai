//! A long write of a large file can put each part on its way to the disk as it goes, so the page
//! cache never holds enough of it for one writeback that queues every other write behind it.

use std::fs::File;
use std::io;

/// Starts writing `length` bytes of `file` from `offset` to the disk and returns at once. Elsewhere
/// than on Linux the page cache writes them back on its own.
pub fn start_writeback(file: &File, offset: u64, length: u64) -> io::Result<()> {
    imp::range(file, offset, length, false)
}

/// Returns once `length` bytes of `file` from `offset` are written to the disk, starting what is
/// not on its way yet. Elsewhere than on Linux it returns at once.
pub fn wait_writeback(file: &File, offset: u64, length: u64) -> io::Result<()> {
    imp::range(file, offset, length, true)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod imp {
    use std::fs::File;
    use std::io;
    use std::os::fd::AsRawFd;

    pub(super) fn range(file: &File, offset: u64, length: u64, wait: bool) -> io::Result<()> {
        let flags = if wait {
            libc::SYNC_FILE_RANGE_WAIT_BEFORE
                | libc::SYNC_FILE_RANGE_WRITE
                | libc::SYNC_FILE_RANGE_WAIT_AFTER
        } else {
            libc::SYNC_FILE_RANGE_WRITE
        };
        let (Ok(offset), Ok(length)) = (i64::try_from(offset), i64::try_from(length)) else {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        };
        // SAFETY: a call with plain values on a descriptor the caller holds open.
        if unsafe { libc::sync_file_range(file.as_raw_fd(), offset, length, flags) } == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod imp {
    use std::fs::File;
    use std::io;

    pub(super) fn range(_: &File, _: u64, _: u64, _: bool) -> io::Result<()> {
        Ok(())
    }
}
