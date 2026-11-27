use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

/// Whether files in `directory` can be written past the operating system's file cache, as a
/// database does for its flushes and compactions so that the cache keeps what it reads. A probe
/// file with the flag is created and removed again; any error, a missing directory included,
/// means no, and the caller writes through the cache as before.
pub fn unbuffered_writes_in(directory: &Path) -> bool {
    static PROBES: AtomicU64 = AtomicU64::new(0);
    let probe = directory.join(format!(
        "unbuffered-write-probe-{}-{}",
        std::process::id(),
        PROBES.fetch_add(1, Ordering::Relaxed)
    ));
    let opened = imp::open_unbuffered(&probe);
    let supported = opened.is_ok();
    drop(opened);
    // A file system may create the file before it refuses the flag.
    let _ = std::fs::remove_file(&probe);
    supported
}

#[cfg(windows)]
mod imp {
    use std::fs::{File, OpenOptions};
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::Path;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_NO_BUFFERING;

    pub(super) fn open_unbuffered(path: &Path) -> std::io::Result<File> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(FILE_FLAG_NO_BUFFERING)
            .open(path)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod imp {
    use std::fs::{File, OpenOptions};
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Path;

    /// Some file systems refuse `O_DIRECT` when the file opens, tmpfs and older ZFS among them.
    pub(super) fn open_unbuffered(path: &Path) -> std::io::Result<File> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_DIRECT)
            .open(path)
    }
}

#[cfg(target_vendor = "apple")]
mod imp {
    use std::fs::{File, OpenOptions};
    use std::os::fd::AsRawFd;
    use std::path::Path;

    /// MacOS has no open flag for it; a file stops using the cache with `F_NOCACHE`.
    pub(super) fn open_unbuffered(path: &Path) -> std::io::Result<File> {
        let file = OpenOptions::new().write(true).create_new(true).open(path)?;
        // SAFETY: a call with plain values on a descriptor this function owns.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_NOCACHE, 1) } == -1 {
            let error = std::io::Error::last_os_error();
            let _ = std::fs::remove_file(path);
            return Err(error);
        }
        Ok(file)
    }
}

#[cfg(not(any(
    windows,
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple"
)))]
mod imp {
    use std::fs::File;
    use std::path::Path;

    pub(super) fn open_unbuffered(_path: &Path) -> std::io::Result<File> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

#[cfg(test)]
#[path = "tests/unbuffered_io.rs"]
mod tests;
