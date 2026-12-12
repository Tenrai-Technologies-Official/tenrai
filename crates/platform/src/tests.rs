use super::*;
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

static NEXT_PATH: AtomicU64 = AtomicU64::new(0);

fn test_path(label: &str) -> PathBuf {
    let suffix = NEXT_PATH.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "tenrai-platform-{label}-{}-{suffix}.secret",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

#[test]
fn newly_created_private_file_validates() {
    let path = test_path("create");
    let file = create_private_file(&path).unwrap();
    validate_private_file(&file).unwrap();
    drop(file);
    let _ = std::fs::remove_file(path);
}

#[cfg(any(unix, windows))]
#[test]
fn free_space_is_queryable_for_the_temp_directory() {
    let free = available_disk_bytes(&std::env::temp_dir()).unwrap();
    let total = total_disk_bytes(&std::env::temp_dir()).unwrap();
    assert!(total > 0 && free <= total, "free={free} total={total}");
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    windows
))]
#[test]
fn free_memory_is_queryable() {
    assert!(available_memory_bytes().unwrap() > 0);
}

#[cfg(unix)]
#[test]
fn the_open_file_limit_is_raised_as_far_as_the_system_grants() {
    let limit = open_file_limit().unwrap();
    let mut held = std::mem::MaybeUninit::<libc::rlimit>::uninit();
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, held.as_mut_ptr()) },
        0
    );
    let held = unsafe { held.assume_init() };
    assert_eq!(held.rlim_cur, limit);
    assert_eq!(open_file_limit(), Some(limit), "asked once");
}

#[cfg(windows)]
#[test]
fn windows_sets_no_open_file_limit() {
    assert_eq!(open_file_limit(), None);
}

#[cfg(unix)]
#[test]
fn unix_private_file_rejects_group_access() {
    use std::os::unix::fs::PermissionsExt;

    let path = test_path("permissions");
    let file = create_private_file(&path).unwrap();
    drop(file);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    let file = File::open(&path).unwrap();
    assert_eq!(
        validate_private_file(&file).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    drop(file);
    let _ = std::fs::remove_file(path);
}
