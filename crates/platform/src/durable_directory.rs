use std::{fs, io, path::Path};

/// Publishes a completed immutable directory without replacing an existing destination.
/// The caller must sync all file contents first. A failure after the move leaves the
/// destination intact so recovery can validate it before publishing its metadata.
pub fn install_directory_durably(source: &Path, destination: &Path) -> io::Result<()> {
    require_directory(source)?;
    let source_parent = source.parent().ok_or_else(invalid_path)?;
    let destination_parent = destination.parent().ok_or_else(invalid_path)?;
    require_directory(source_parent)?;
    require_directory(destination_parent)?;
    match fs::symlink_metadata(destination) {
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "directory destination exists",
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let source = source.canonicalize()?;
    let source_parent = source_parent.canonicalize()?;
    let destination_parent = destination_parent.canonicalize()?;
    let destination = destination_parent.join(destination.file_name().ok_or_else(invalid_path)?);
    if destination.starts_with(&source) {
        return Err(invalid_path());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fs::metadata(&source)?.dev() != fs::metadata(&destination_parent)?.dev() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "directory publication requires one volume",
            ));
        }
    }
    sync_entries(&source, 0)?;
    move_directory(&source, &destination)?;
    sync_ancestors(&destination_parent)?;
    if source_parent != destination_parent {
        sync_ancestors(&source_parent)?;
    }
    Ok(())
}

fn invalid_path() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid directory publication path",
    )
}

fn require_directory(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() || is_reparse(&metadata) {
        return Err(invalid_path());
    }
    Ok(())
}

fn sync_entries(path: &Path, depth: usize) -> io::Result<()> {
    if depth > 16 {
        return Err(invalid_path());
    }
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let metadata = fs::symlink_metadata(entry.path())?;
        if metadata.file_type().is_symlink() || is_reparse(&metadata) {
            return Err(invalid_path());
        }
        if metadata.is_dir() {
            sync_entries(&entry.path(), depth + 1)?;
        } else if !metadata.is_file() {
            return Err(invalid_path());
        }
    }
    sync_directory(path)
}

#[cfg(windows)]
fn is_reparse(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    metadata.file_attributes()
        & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
        != 0
}

#[cfg(not(windows))]
fn is_reparse(_: &fs::Metadata) -> bool {
    false
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> io::Result<()> {
    fs::File::open(path)?.sync_all()
}

#[cfg(not(unix))]
fn sync_directory(_: &Path) -> io::Result<()> {
    // Windows publishes the complete directory through a write-through move below.
    Ok(())
}

#[cfg(unix)]
fn sync_ancestors(path: &Path) -> io::Result<()> {
    for ancestor in path.ancestors() {
        sync_directory(ancestor)?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn sync_ancestors(_: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(windows)]
fn move_directory(source: &Path, destination: &Path) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_WRITE_THROUGH, MoveFileExW};
    let source = crate::long_path::win32_path(source)?;
    let destination = crate::long_path::win32_path(destination)?;
    // No replace or copy flag: an existing target or another volume must fail.
    if unsafe {
        MoveFileExW(
            source.as_ptr(),
            destination.as_ptr(),
            MOVEFILE_WRITE_THROUGH,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
fn move_directory(source: &Path, destination: &Path) -> io::Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let source = CString::new(source.as_os_str().as_bytes()).map_err(|_| invalid_path())?;
    let destination =
        CString::new(destination.as_os_str().as_bytes()).map_err(|_| invalid_path())?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let result = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            source.as_ptr(),
            libc::AT_FDCWD,
            destination.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    #[cfg(target_os = "macos")]
    let result =
        unsafe { libc::renamex_np(source.as_ptr(), destination.as_ptr(), libc::RENAME_EXCL) };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(any(
    windows,
    target_os = "linux",
    target_os = "android",
    target_os = "macos"
)))]
fn move_directory(_: &Path, _: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "durable directory publication is unsupported",
    ))
}

#[cfg(test)]
#[path = "tests/durable_directory.rs"]
mod tests;
