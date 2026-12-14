//! Small operating-system boundaries shared by local secret storage.

use std::{
    fs::{self, File, OpenOptions},
    io,
    path::Path,
};

mod atomic_replace;
#[cfg(not(target_arch = "wasm32"))]
mod crash_log;
mod durable_directory;
mod echo;
mod exclusive_file_lock;
mod exit;
mod fine_timers;
#[cfg(any(target_os = "linux", target_os = "android", test))]
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
mod linux_memory;
#[cfg(windows)]
mod long_path;
#[cfg(target_os = "macos")]
mod macos_memory;
mod open_files;
mod private_directory;
mod single_link;
#[cfg(all(feature = "sqlite", not(target_arch = "wasm32")))]
mod sqlite_sector;
#[cfg(all(feature = "signals", not(target_arch = "wasm32")))]
mod stop_signal;
mod thread_priority;
mod thread_time;
mod unbuffered_io;
#[cfg(unix)]
mod unix_disk_space;
mod window;
#[cfg(windows)]
mod windows_disk_space;
#[cfg(windows)]
mod windows_memory;
#[cfg(windows)]
mod windows_private_file;
#[cfg(not(target_arch = "wasm32"))]
mod writeback;

#[cfg(not(target_arch = "wasm32"))]
pub use crash_log::record_crashes;
pub use durable_directory::install_directory_durably;
pub use echo::without_echo;
pub use exclusive_file_lock::{ExclusiveFileLock, lock_exclusive_file};
pub use exit::exit_now;
pub use fine_timers::{FineTimers, fine_timers};
pub use open_files::open_file_limit;
pub use private_directory::{create_private_directory, validate_private_directory};
pub use single_link::validate_single_link_file;
#[cfg(all(feature = "sqlite", not(target_arch = "wasm32")))]
pub use sqlite_sector::sqlite_sector_size;
#[cfg(all(feature = "signals", not(target_arch = "wasm32")))]
pub use stop_signal::stop_requested;
pub use thread_priority::{
    favor_this_thread, others_step_back, step_back_this_thread, yield_disk_this_thread,
};
pub use thread_time::thread_cpu_time;
pub use unbuffered_io::unbuffered_writes_in;
pub use window::{hold_window, owns_console_window};
#[cfg(not(target_arch = "wasm32"))]
pub use writeback::{start_writeback, wait_writeback};

/// Replaces a same-directory regular file without exposing a partial destination.
pub fn replace_file_atomically(source: &Path, destination: &Path) -> io::Result<()> {
    atomic_replace::replace_file_atomically(source, destination)
}

/// Installs a same-directory regular file only when no destination exists yet.
pub fn install_file_atomically(source: &Path, destination: &Path) -> io::Result<()> {
    atomic_replace::install_file_atomically(source, destination)
}

/// Moves a written same-directory file into place, replacing any older one, and keeps the move across a power loss.
pub fn put_file_atomically(source: &Path, destination: &Path) -> io::Result<()> {
    match fs::symlink_metadata(destination) {
        Ok(_) => replace_file_atomically(source, destination),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            install_file_atomically(source, destination)
        }
        Err(error) => Err(error),
    }
}

/// Installs an owner-only staging file atomically, keeping its private access
/// controls even when the old destination was public. Both paths share a parent.
pub fn put_private_file_atomically(source: &Path, destination: &Path) -> io::Result<()> {
    atomic_replace::put_private_file_atomically(source, destination)
}

/// Returns the bytes available to the current account on the path's volume.
#[cfg(unix)]
pub fn available_disk_bytes(path: &Path) -> io::Result<u64> {
    unix_disk_space::available_disk_bytes(path)
}

/// Returns the bytes available to the current account on the path's volume.
#[cfg(windows)]
pub fn available_disk_bytes(path: &Path) -> io::Result<u64> {
    windows_disk_space::available_disk_bytes(path)
}

/// Returns the bytes available to the current account on the path's volume.
#[cfg(not(any(unix, windows)))]
pub fn available_disk_bytes(_: &Path) -> io::Result<u64> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "free-space queries are not implemented for this platform",
    ))
}

/// Returns the size of the path's volume.
#[cfg(unix)]
pub fn total_disk_bytes(path: &Path) -> io::Result<u64> {
    unix_disk_space::total_disk_bytes(path)
}

/// Returns the size of the path's volume.
#[cfg(windows)]
pub fn total_disk_bytes(path: &Path) -> io::Result<u64> {
    windows_disk_space::total_disk_bytes(path)
}

/// Returns the size of the path's volume.
#[cfg(not(any(unix, windows)))]
pub fn total_disk_bytes(_: &Path) -> io::Result<u64> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "volume size queries are not implemented for this platform",
    ))
}

/// Returns the bytes of memory available without swapping, within the cgroup limits on Linux.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn available_memory_bytes() -> io::Result<u64> {
    linux_memory::available_memory_bytes()
}

/// Returns the bytes of memory available without swapping.
#[cfg(target_os = "macos")]
pub fn available_memory_bytes() -> io::Result<u64> {
    macos_memory::available_memory_bytes()
}

/// Returns available physical bytes within the process commit limit.
#[cfg(windows)]
pub fn available_memory_bytes() -> io::Result<u64> {
    windows_memory::available_memory_bytes()
}

/// Returns the bytes of memory available without swapping.
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    windows
)))]
pub fn available_memory_bytes() -> io::Result<u64> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "free-memory queries are not implemented for this platform",
    ))
}

/// Creates a new file with private permissions for the current account.
pub fn create_private_file(path: &Path) -> io::Result<File> {
    ensure_private_file_support()?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    configure_private_open(&mut options);
    let file = options.open(path)?;
    secure_new_private_file(&file)?;
    Ok(file)
}

/// Opens a private file with the access needed to inspect its access controls.
pub fn open_private_read_file(path: &Path) -> io::Result<File> {
    ensure_private_file_support()?;
    let mut options = OpenOptions::new();
    options.read(true);
    configure_private_read_open(&mut options);
    options.open(path)
}

#[cfg(any(unix, windows))]
fn ensure_private_file_support() -> io::Result<()> {
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn ensure_private_file_support() -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "private-file access control is not implemented for this platform",
    ))
}

/// Refuses a private file whose access control cannot be trusted.
pub fn validate_private_file(file: &File) -> io::Result<()> {
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "private file is not a regular file",
        ));
    }
    validate_existing_private_file(file)
}

#[cfg(unix)]
fn configure_private_open(options: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;

    options.mode(0o600);
}

#[cfg(windows)]
fn configure_private_open(options: &mut OpenOptions) {
    windows_private_file::configure_private_open(options);
}

#[cfg(unix)]
fn configure_private_read_open(_: &mut OpenOptions) {}

#[cfg(windows)]
fn configure_private_read_open(options: &mut OpenOptions) {
    windows_private_file::configure_private_read_open(options);
}

#[cfg(not(any(unix, windows)))]
fn configure_private_read_open(_: &mut OpenOptions) {}

#[cfg(not(any(unix, windows)))]
fn configure_private_open(_: &mut OpenOptions) {}

#[cfg(unix)]
fn validate_existing_private_file(file: &File) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    if file.metadata()?.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "private file permissions allow group or other access",
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn validate_existing_private_file(file: &File) -> io::Result<()> {
    windows_private_file::validate_current_user_file(file)
}

#[cfg(not(any(unix, windows)))]
fn validate_existing_private_file(_: &File) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "private-file access control is not implemented for this platform",
    ))
}

#[cfg(windows)]
fn secure_new_private_file(file: &File) -> io::Result<()> {
    windows_private_file::secure_new_file(file)
}

#[cfg(not(windows))]
fn secure_new_private_file(file: &File) -> io::Result<()> {
    validate_existing_private_file(file)
}

#[cfg(test)]
mod tests;
