//! Owner-private directories under a caller-managed parent; no existing ACL is changed.
#[cfg(windows)]
use std::fs::File;
#[cfg(any(unix, windows))]
use std::fs::{self, OpenOptions};
use std::{io, path::Path};

/// Creates a new owner-private directory. Existing paths are never repaired or chmodded.
/// On a permission-setup failure the newly created empty directory can remain.
pub fn create_private_directory(path: &Path) -> io::Result<()> {
    create(path)
}
/// Refuses symlinks/reparse points, non-directories, foreign owners and broad access.
/// The caller must keep the parent protected against replacement throughout subsequent use.
pub fn validate_private_directory(path: &Path) -> io::Result<()> {
    validate(path)
}
#[cfg(any(unix, windows))]
fn denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}
#[cfg(any(unix, windows))]
fn plain_components(path: &Path) -> io::Result<()> {
    for component in path.ancestors() {
        if component.as_os_str().is_empty() {
            continue;
        }
        let metadata = fs::symlink_metadata(component)?;
        if metadata.file_type().is_symlink() {
            return Err(denied("a private directory path contains a symbolic link"));
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if metadata.file_attributes()
                & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
                != 0
            {
                return Err(denied("a private directory path contains a reparse point"));
            }
        }
    }
    Ok(())
}
#[cfg(any(unix, windows))]
fn plain_parent(path: &Path) -> io::Result<()> {
    match path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        Some(parent) => plain_components(parent),
        None => Ok(()),
    }
}
#[cfg(unix)]
fn create(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    plain_parent(path)?;
    fs::DirBuilder::new().mode(0o700).create(path)?;
    validate(path)
}
#[cfg(unix)]
fn validate(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    plain_components(path)?;
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let metadata = directory.metadata()?;
    if !metadata.is_dir() {
        return Err(denied("private path is not a directory"));
    }
    // The descriptor is inspected, so replacement of the final path component cannot validate a link target.
    check_unix_owner(metadata.uid(), unsafe { libc::geteuid() })?;
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(denied("private directory allows group or other access"));
    }
    Ok(())
}
#[cfg(unix)]
fn check_unix_owner(owner: u32, current: u32) -> io::Result<()> {
    if owner != current {
        return Err(denied(
            "private directory is not owned by the current account",
        ));
    }
    Ok(())
}
#[cfg(windows)]
fn open_windows(path: &Path, creating: bool) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL, WRITE_DAC,
    };
    let access = READ_CONTROL | FILE_READ_ATTRIBUTES | if creating { WRITE_DAC } else { 0 };
    OpenOptions::new()
        .read(true)
        .access_mode(access)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}
#[cfg(windows)]
fn check_windows_kind(directory: &File) -> io::Result<()> {
    use std::os::windows::fs::MetadataExt;
    let metadata = directory.metadata()?;
    if !metadata.is_dir()
        || metadata.file_attributes()
            & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
            != 0
    {
        return Err(denied("private path is not an ordinary directory"));
    }
    Ok(())
}
#[cfg(windows)]
fn create(path: &Path) -> io::Result<()> {
    plain_parent(path)?;
    fs::create_dir(path)?;
    let directory = open_windows(path, true)?;
    check_windows_kind(&directory)?;
    // Check ownership before changing even a newly created directory's controls.
    crate::windows_private_file::validate_current_user_owner(&directory)?;
    crate::secure_new_private_file(&directory)?;
    plain_components(path)?;
    crate::windows_private_file::validate_current_user_file(&directory)
}
#[cfg(windows)]
fn validate(path: &Path) -> io::Result<()> {
    plain_components(path)?;
    let directory = open_windows(path, false)?;
    check_windows_kind(&directory)?;
    crate::windows_private_file::validate_current_user_file(&directory)
}
#[cfg(not(any(unix, windows)))]
fn create(_: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "private directories are unsupported on this platform",
    ))
}
#[cfg(not(any(unix, windows)))]
fn validate(_: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "private directories are unsupported on this platform",
    ))
}
#[cfg(all(test, any(unix, windows)))]
#[path = "tests/private_directory.rs"]
mod tests;
