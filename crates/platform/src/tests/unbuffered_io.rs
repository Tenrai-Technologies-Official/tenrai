use super::*;

#[test]
fn a_missing_directory_takes_no_unbuffered_writes() {
    assert!(!unbuffered_writes_in(Path::new(
        "a directory that does not exist"
    )));
}

#[test]
fn the_probe_leaves_nothing_behind() {
    let directory =
        std::env::temp_dir().join(format!("unbuffered-probe-test-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    unbuffered_writes_in(&directory);
    unbuffered_writes_in(&directory);
    assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 0);
    std::fs::remove_dir(&directory).unwrap();
}

#[cfg(windows)]
#[test]
fn ntfs_takes_unbuffered_writes() {
    let directory =
        std::env::temp_dir().join(format!("unbuffered-probe-ntfs-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    assert!(unbuffered_writes_in(&directory));
    std::fs::remove_dir(&directory).unwrap();
}
