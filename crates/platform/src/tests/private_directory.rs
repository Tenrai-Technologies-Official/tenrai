use super::*;
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};
static NEXT: AtomicU64 = AtomicU64::new(0);
fn path(label: &str) -> PathBuf {
    std::fs::canonicalize(std::env::temp_dir())
        .unwrap()
        .join(format!(
            "tenrai-private-dir-{label}-{}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
}
#[cfg(any(unix, windows))]
#[test]
fn creation_is_private_and_existing_paths_are_not_modified() {
    let directory = path("create");
    create_private_directory(&directory).unwrap();
    validate_private_directory(&directory).unwrap();
    assert_eq!(
        create_private_directory(&directory).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    validate_private_directory(&directory).unwrap();
    fs::remove_dir(directory).unwrap();
}
#[cfg(any(unix, windows))]
#[test]
fn regular_files_are_never_accepted_as_directories() {
    let file = path("file");
    drop(crate::create_private_file(&file).unwrap());
    assert!(validate_private_directory(&file).is_err());
    fs::remove_file(file).unwrap();
}
#[cfg(unix)]
#[test]
fn broad_unix_permissions_are_rejected_without_repair() {
    use std::os::unix::fs::PermissionsExt;
    let directory = path("mode");
    create_private_directory(&directory).unwrap();
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o750)).unwrap();
    assert_eq!(
        validate_private_directory(&directory).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        fs::symlink_metadata(&directory)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o750
    );
    assert_eq!(
        create_private_directory(&directory).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(
        fs::symlink_metadata(&directory)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o750
    );
    fs::remove_dir(directory).unwrap();
}
#[cfg(unix)]
#[test]
fn symbolic_links_and_linked_ancestors_are_not_followed() {
    use std::os::unix::fs::symlink;
    let directory = path("real");
    let link = path("link");
    create_private_directory(&directory).unwrap();
    symlink(&directory, &link).unwrap();
    assert!(validate_private_directory(&link).is_err());
    assert!(create_private_directory(&link.join("child")).is_err());
    assert!(!directory.join("child").exists());
    fs::remove_file(link).unwrap();
    fs::remove_dir(directory).unwrap();
}
#[cfg(unix)]
#[test]
fn foreign_uid_is_rejected_even_when_permissions_are_private() {
    let current = unsafe { libc::geteuid() };
    assert!(check_unix_owner(current, current).is_ok());
    assert_eq!(
        check_unix_owner(current.wrapping_add(1), current)
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
}
#[cfg(windows)]
#[test]
fn inherited_windows_acl_is_rejected_and_not_repaired() {
    let directory = path("inherited");
    fs::create_dir(&directory).unwrap();
    assert_eq!(
        validate_private_directory(&directory).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        create_private_directory(&directory).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert!(validate_private_directory(&directory).is_err());
    fs::remove_dir(directory).unwrap();
}
#[cfg(windows)]
#[test]
fn windows_directory_symlinks_are_rejected_when_the_account_can_create_them() {
    use std::os::windows::fs::symlink_dir;
    let directory = path("real");
    let link = path("link");
    create_private_directory(&directory).unwrap();
    match symlink_dir(&directory, &link) {
        Ok(()) => {
            assert!(validate_private_directory(&link).is_err());
            assert!(create_private_directory(&link.join("child")).is_err());
            assert!(!directory.join("child").exists());
            fs::remove_dir(link).unwrap();
        }
        Err(error) if error.raw_os_error() == Some(1314) => {}
        Err(error) => panic!("unexpected symlink failure: {error}"),
    }
    fs::remove_dir(directory).unwrap();
}
