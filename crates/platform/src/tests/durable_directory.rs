use super::*;
use std::time::{SystemTime, UNIX_EPOCH};

struct Directory(std::path::PathBuf);
impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "tenrai-directory-publish-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn package(&self) -> std::path::PathBuf {
        let source = self.0.join("staging").join("package");
        fs::create_dir_all(source.join("segments")).unwrap();
        for (name, bytes) in [
            ("manifest", b"manifest".as_slice()),
            ("segments/one", b"segment".as_slice()),
            ("ready", b"complete".as_slice()),
        ] {
            let mut file = fs::File::create(source.join(name)).unwrap();
            std::io::Write::write_all(&mut file, bytes).unwrap();
            file.sync_all().unwrap();
        }
        source
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_complete_directory_publishes_across_parents_and_reopens() {
    let root = Directory::new();
    let source = root.package();
    let target = root.0.join("published");
    install_directory_durably(&source, &target).unwrap();
    assert!(!source.exists());
    assert_eq!(fs::read(target.join("manifest")).unwrap(), b"manifest");
    assert_eq!(fs::read(target.join("segments/one")).unwrap(), b"segment");
    assert_eq!(fs::read(target.join("ready")).unwrap(), b"complete");
}

#[test]
fn publication_never_replaces_an_existing_empty_or_populated_destination() {
    for populated in [false, true] {
        let root = Directory::new();
        let source = root.package();
        let target = root.0.join("published");
        fs::create_dir(&target).unwrap();
        if populated {
            fs::write(target.join("held"), b"old").unwrap();
        }
        assert_eq!(
            install_directory_durably(&source, &target)
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        assert!(source.join("ready").exists());
        assert!(!target.join("ready").exists());
        if populated {
            assert_eq!(fs::read(target.join("held")).unwrap(), b"old");
        }
    }
}

#[test]
fn non_directory_missing_and_nested_destinations_fail_without_moving_source() {
    let root = Directory::new();
    let source = root.package();
    let plain = root.0.join("file");
    fs::write(&plain, b"file").unwrap();
    assert!(install_directory_durably(&plain, &root.0.join("published")).is_err());
    assert!(install_directory_durably(&root.0.join("missing"), &root.0.join("published")).is_err());
    assert!(install_directory_durably(&source, &source.join("inside")).is_err());
    assert!(source.join("ready").exists());
}

#[cfg(windows)]
#[test]
fn a_denied_move_keeps_the_old_source_complete_and_target_absent() {
    use std::os::windows::fs::OpenOptionsExt;
    let root = Directory::new();
    let source = root.package();
    let target = root.0.join("published");
    let held = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS)
        .open(&source)
        .unwrap();
    assert!(install_directory_durably(&source, &target).is_err());
    assert!(!target.exists());
    drop(held);
    assert_eq!(fs::read(source.join("ready")).unwrap(), b"complete");
    install_directory_durably(&source, &target).unwrap();
}
