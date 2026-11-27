use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TEST_DIRECTORY: AtomicU64 = AtomicU64::new(0);

fn test_directory() -> PathBuf {
    let suffix = NEXT_TEST_DIRECTORY.fetch_add(1, Ordering::Relaxed);
    let directory = std::env::temp_dir().join(format!(
        "tenrai-private-file-{}-{suffix}",
        std::process::id()
    ));
    fs::create_dir_all(&directory).unwrap();
    directory
}

fn stages(path: &Path) -> usize {
    let prefix = stage_prefix(path).unwrap();
    fs::read_dir(path.parent().unwrap())
        .unwrap()
        .filter(|entry| {
            entry
                .as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(&prefix)
        })
        .count()
}

#[test]
fn a_private_file_appears_whole_and_is_never_replaced() {
    let directory = test_directory();
    let path = directory.join("key.seed");

    assert!(install_private_file(&path, &[1; 32]).unwrap());
    assert!(!install_private_file(&path, &[2; 32]).unwrap());
    assert_eq!(fs::read(&path).unwrap(), vec![1; 32]);
    assert_eq!(stages(&path), 0);
    let _ = fs::remove_dir_all(directory);
}

#[test]
fn a_stage_left_by_a_crash_does_not_stop_the_next_start() {
    let directory = test_directory();
    let path = directory.join("key.seed");
    let left = directory.join(format!("{}crashed.tmp", stage_prefix(&path).unwrap()));
    fs::write(&left, [9; 3]).unwrap();

    assert!(install_private_file(&path, &[1; 32]).unwrap());
    assert_eq!(fs::read(&path).unwrap(), vec![1; 32]);
    let _ = fs::remove_dir_all(directory);
}
