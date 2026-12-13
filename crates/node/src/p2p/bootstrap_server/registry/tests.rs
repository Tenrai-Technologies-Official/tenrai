#[cfg(unix)]
use super::BootstrapPackageRegistryError;
use super::{canonical_registry_root, package_paths};
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct RegistryDirectory(PathBuf);

impl Drop for RegistryDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn directory(label: &str) -> RegistryDirectory {
    let nonce = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "tenrai-bootstrap-registry-{label}-{}-{nonce}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&path).unwrap();
    RegistryDirectory(path)
}

#[test]
fn a_local_storage_failure_does_not_reject_the_package() {
    use super::{BootstrapPackageCheckError, verification_error};
    use tenrai_traidag::{DirectBootstrapSinkError::Snapshot, SnapshotPayloadSinkError::Insert};
    use tenrai_traidag_storage::{
        BootstrapBundlePackageError::Io,
        BootstrapBundlePackageSinkVerificationError::{Package, Recovery},
        BootstrapRecoveryStreamError::Direct,
        RocksSnapshotStateNodeSinkError,
    };

    let disk = Package(Io(std::io::Error::other("disk")));
    assert!(matches!(
        verification_error(disk),
        BootstrapPackageCheckError::Io(_)
    ));
    let sink = |error| verification_error(Recovery(Direct(Snapshot(Insert(error)))));
    assert!(matches!(
        sink(RocksSnapshotStateNodeSinkError::LocalReadFailure),
        BootstrapPackageCheckError::Sink(_)
    ));
    assert!(matches!(
        sink(RocksSnapshotStateNodeSinkError::DuplicateNode),
        BootstrapPackageCheckError::Verify(_)
    ));
}

#[test]
fn registry_entries_have_a_stable_order() {
    let root = directory("order");
    fs::create_dir(root.0.join("checkpoint-z")).unwrap();
    fs::create_dir(root.0.join("checkpoint-a")).unwrap();

    let root_path = canonical_registry_root(&root.0).unwrap();
    let paths = package_paths(&root_path).unwrap();
    let names = paths
        .iter()
        .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    assert_eq!(names, vec!["checkpoint-a", "checkpoint-z"]);
}

#[cfg(unix)]
#[test]
fn registry_rejects_a_linked_package_directory() {
    use std::os::unix::fs::symlink;

    let root = directory("symlink");
    let outside = directory("symlink-outside");
    symlink(&outside.0, root.0.join("checkpoint-a")).unwrap();

    let root_path = canonical_registry_root(&root.0).unwrap();
    assert!(matches!(
        package_paths(&root_path),
        Err(BootstrapPackageRegistryError::PathEscape)
    ));
}
