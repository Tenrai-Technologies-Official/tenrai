use std::{fs, io, path::Path};

pub(super) fn replace_file_atomically(source: &Path, destination: &Path) -> io::Result<()> {
    require_same_parent(source, destination)?;
    require_regular_file(source)?;
    require_regular_file(destination)?;
    replace(source, destination)?;
    sync_parent(destination)
}

pub(super) fn install_file_atomically(source: &Path, destination: &Path) -> io::Result<()> {
    require_same_parent(source, destination)?;
    require_regular_file(source)?;
    match fs::symlink_metadata(destination) {
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "atomic installation destination already exists",
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    install(source, destination)?;
    sync_parent(destination)
}

pub(super) fn put_private_file_atomically(source: &Path, destination: &Path) -> io::Result<()> {
    require_same_parent(source, destination)?;
    require_regular_file(source)?;
    reject_reparse_point(source)?;
    match fs::symlink_metadata(destination) {
        Ok(_) => {
            require_regular_file(destination)?;
            reject_reparse_point(destination)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let staging = crate::open_private_read_file(source)?;
    crate::validate_private_file(&staging)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if staging.metadata()?.uid() != unsafe { libc::geteuid() } {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "private staging file is not owned by the current user",
            ));
        }
    }
    move_private(source, destination)?;
    sync_parent(destination)
}

#[cfg(windows)]
fn reject_reparse_point(path: &Path) -> io::Result<()> {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    if fs::symlink_metadata(path)?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "private atomic installation refuses reparse points",
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
fn reject_reparse_point(_: &Path) -> io::Result<()> {
    Ok(()) // require_regular_file already rejects Unix symbolic links.
}

#[cfg(unix)]
fn move_private(source: &Path, destination: &Path) -> io::Result<()> {
    fs::rename(source, destination)
}

#[cfg(windows)]
fn move_private(source: &Path, destination: &Path) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };
    let source = crate::long_path::win32_path(source)?;
    let destination = crate::long_path::win32_path(destination)?;
    // ReplaceFileW merges the old destination's DACL into the replacement.
    // A same-directory move preserves the already validated staging DACL.
    if unsafe {
        MoveFileExW(
            source.as_ptr(),
            destination.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    } != 0
    {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(any(unix, windows)))]
fn move_private(_: &Path, _: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "private atomic installation is not implemented for this platform",
    ))
}

fn require_same_parent(source: &Path, destination: &Path) -> io::Result<()> {
    if source.parent() == destination.parent() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "atomic replacement requires one parent directory",
        ))
    }
}

fn require_regular_file(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "atomic replacement requires regular files",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn replace(source: &Path, destination: &Path) -> io::Result<()> {
    fs::rename(source, destination)
}

#[cfg(windows)]
fn replace(source: &Path, destination: &Path) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{REPLACEFILE_WRITE_THROUGH, ReplaceFileW};

    let source = crate::long_path::win32_path(source)?;
    let destination = crate::long_path::win32_path(destination)?;
    if unsafe {
        ReplaceFileW(
            destination.as_ptr(),
            source.as_ptr(),
            std::ptr::null(),
            REPLACEFILE_WRITE_THROUGH,
            std::ptr::null(),
            std::ptr::null(),
        )
    } != 0
    {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(any(unix, windows)))]
fn replace(_: &Path, _: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "atomic replacement is not implemented for this platform",
    ))
}

/// Rename without overwriting a concurrent writer.
#[cfg(target_os = "linux")]
fn install(source: &Path, destination: &Path) -> io::Result<()> {
    let (from, to) = (c_path(source)?, c_path(destination)?);
    // SAFETY: both paths are NUL-terminated and live through the call, which only reads them.
    let renamed = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if renamed == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP) => {
            install_by_link(source, destination)
        }
        _ => Err(error),
    }
}

#[cfg(target_vendor = "apple")]
fn install(source: &Path, destination: &Path) -> io::Result<()> {
    let (from, to) = (c_path(source)?, c_path(destination)?);
    // SAFETY: both paths are NUL-terminated and live through the call, which only reads them.
    if unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL) } == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::ENOTSUP | libc::EINVAL) => install_by_link(source, destination),
        _ => Err(error),
    }
}

#[cfg(all(unix, not(any(target_os = "linux", target_vendor = "apple"))))]
fn install(source: &Path, destination: &Path) -> io::Result<()> {
    install_by_link(source, destination)
}

/// Publish without replacing an existing destination, then remove the staging name.
#[cfg(unix)]
fn install_by_link(source: &Path, destination: &Path) -> io::Result<()> {
    fs::hard_link(source, destination)?;
    fs::remove_file(source)
}

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
fn c_path(path: &Path) -> io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a path holds a NUL byte"))
}

#[cfg(windows)]
fn install(source: &Path, destination: &Path) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_WRITE_THROUGH, MoveFileExW};

    let source = crate::long_path::win32_path(source)?;
    let destination = crate::long_path::win32_path(destination)?;
    if unsafe {
        MoveFileExW(
            source.as_ptr(),
            destination.as_ptr(),
            MOVEFILE_WRITE_THROUGH,
        )
    } != 0
    {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(any(unix, windows)))]
fn install(_: &Path, _: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "atomic installation is not implemented for this platform",
    ))
}

#[cfg(unix)]
fn sync_parent(path: &Path) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "atomic replacement destination has no parent directory",
        )
    })?;
    fs::File::open(parent)?.sync_all()
}

#[cfg(not(unix))]
fn sync_parent(_: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
#[path = "tests/atomic_replace.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/private_atomic_replace.rs"]
mod private_tests;
