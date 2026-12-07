use super::*;
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

fn test_directory() -> PathBuf {
    let suffix = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "tenrai-platform-replace-{}-{suffix}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

#[test]
fn replacement_preserves_the_complete_new_file() {
    let directory = test_directory();
    fs::create_dir_all(&directory).unwrap();
    let source = directory.join("new");
    let destination = directory.join("active");
    fs::write(&source, b"new-value").unwrap();
    fs::write(&destination, b"old-value").unwrap();
    replace_file_atomically(&source, &destination).unwrap();
    assert_eq!(fs::read(&destination).unwrap(), b"new-value");
    assert!(!source.exists());
    let _ = fs::remove_dir_all(directory);
}

#[test]
fn installation_never_replaces_an_existing_file() {
    let directory = test_directory();
    fs::create_dir_all(&directory).unwrap();
    let source = directory.join("new");
    let destination = directory.join("active");
    fs::write(&source, b"new-value").unwrap();
    fs::write(&destination, b"old-value").unwrap();
    assert_eq!(
        install_file_atomically(&source, &destination)
            .unwrap_err()
            .kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(fs::read(&source).unwrap(), b"new-value");
    assert_eq!(fs::read(&destination).unwrap(), b"old-value");
    let _ = fs::remove_dir_all(directory);
}

/// The move itself refuses a taken name, also for a writer that checked before another one won.
#[test]
fn the_move_of_an_installation_never_replaces_a_file_that_appeared_meanwhile() {
    let directory = test_directory();
    fs::create_dir_all(&directory).unwrap();
    let source = directory.join("new");
    let destination = directory.join("active");
    fs::write(&source, b"new-value").unwrap();
    fs::write(&destination, b"old-value").unwrap();
    assert_eq!(
        install(&source, &destination).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(fs::read(&source).unwrap(), b"new-value");
    assert_eq!(fs::read(&destination).unwrap(), b"old-value");
    fs::remove_file(&destination).unwrap();
    install(&source, &destination).unwrap();
    assert_eq!(fs::read(&destination).unwrap(), b"new-value");
    assert!(!source.exists());
    let _ = fs::remove_dir_all(directory);
}
