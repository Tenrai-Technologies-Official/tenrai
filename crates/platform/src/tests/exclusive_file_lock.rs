use super::*;
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

static NEXT_PATH: AtomicU64 = AtomicU64::new(0);

fn test_path() -> PathBuf {
    let suffix = NEXT_PATH.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "tenrai-platform-lock-{}-{suffix}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

#[test]
fn a_second_process_lock_attempt_is_rejected() {
    let path = test_path();
    let first = lock_exclusive_file(&path).unwrap();
    assert!(lock_exclusive_file(&path).is_err());
    drop(first);
    let second = lock_exclusive_file(&path).unwrap();
    drop(second);
    let _ = std::fs::remove_file(path);
}
