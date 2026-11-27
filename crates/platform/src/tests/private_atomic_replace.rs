use super::*;
use std::{
    io::Write,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);

fn directory() -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "tenrai-private-put-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&path).unwrap();
    path
}

fn private_file(path: &Path, bytes: &[u8]) {
    let mut file = crate::create_private_file(path).unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}

#[test]
fn a_private_replacement_does_not_inherit_the_old_public_access_controls() {
    let directory = directory();
    let source = directory.join("private");
    let destination = directory.join("previous_public");
    private_file(&source, b"new-complete-value");
    fs::write(&destination, b"old-complete-value").unwrap();
    put_private_file_atomically(&source, &destination).unwrap();
    assert_eq!(fs::read(&destination).unwrap(), b"new-complete-value");
    assert!(!source.exists());
    crate::validate_private_file(&crate::open_private_read_file(&destination).unwrap()).unwrap();
    let _ = fs::remove_dir_all(directory);
}

#[test]
fn an_owner_only_file_can_be_installed_without_an_old_destination() {
    let directory = directory();
    let source = directory.join("private");
    let destination = directory.join("active");
    private_file(&source, b"complete");
    put_private_file_atomically(&source, &destination).unwrap();
    assert_eq!(fs::read(&destination).unwrap(), b"complete");
    crate::validate_private_file(&crate::open_private_read_file(&destination).unwrap()).unwrap();
    let _ = fs::remove_dir_all(directory);
}

#[test]
fn a_public_staging_file_cannot_replace_an_existing_private_file() {
    let directory = directory();
    let source = directory.join("public");
    let destination = directory.join("active");
    fs::write(&source, b"untrusted").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&source, fs::Permissions::from_mode(0o644)).unwrap();
    }
    private_file(&destination, b"keep");
    assert!(put_private_file_atomically(&source, &destination).is_err());
    assert_eq!(fs::read(&destination).unwrap(), b"keep");
    assert_eq!(fs::read(&source).unwrap(), b"untrusted");
    let _ = fs::remove_dir_all(directory);
}

#[test]
fn private_installation_refuses_different_parents_and_directory_targets() {
    let directory = directory();
    let source = directory.join("private");
    let subdirectory = directory.join("subdirectory");
    fs::create_dir(&subdirectory).unwrap();
    private_file(&source, b"keep");
    assert!(put_private_file_atomically(&source, &subdirectory.join("active")).is_err());
    assert!(put_private_file_atomically(&source, &subdirectory).is_err());
    assert_eq!(fs::read(&source).unwrap(), b"keep");
    let _ = fs::remove_dir_all(directory);
}

#[cfg(any(unix, windows))]
#[test]
fn symbolic_links_do_not_redirect_private_installation() {
    let directory = directory();
    let protected = directory.join("protected");
    let source = directory.join("private");
    let link = directory.join("link");
    private_file(&protected, b"outside");
    private_file(&source, b"new");
    #[cfg(unix)]
    let linked = std::os::unix::fs::symlink(&protected, &link);
    #[cfg(windows)]
    let linked = std::os::windows::fs::symlink_file(&protected, &link);
    if let Err(error) = linked {
        if error.kind() == io::ErrorKind::PermissionDenied {
            let _ = fs::remove_dir_all(directory);
            eprintln!(
                "symbolic-link fixture unavailable: this Windows account lacks symbolic-link privilege"
            );
            return;
        }
        panic!("cannot create symbolic-link fixture: {error}");
    }
    assert!(put_private_file_atomically(&source, &link).is_err());
    assert!(put_private_file_atomically(&link, &source).is_err());
    assert_eq!(fs::read(&protected).unwrap(), b"outside");
    assert_eq!(fs::read(&source).unwrap(), b"new");
    fs::remove_file(link).unwrap();
    let _ = fs::remove_dir_all(directory);
}
