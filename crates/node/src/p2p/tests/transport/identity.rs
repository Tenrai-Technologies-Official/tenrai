use super::*;
use crate::identity::private_file::create_private_file;
use std::{
    io::Write,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

static NEXT_TEST_DIRECTORY: AtomicU64 = AtomicU64::new(0);

fn test_directory() -> PathBuf {
    let suffix = NEXT_TEST_DIRECTORY.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "tenrai-host-identity-{}-{suffix}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

#[test]
fn host_identity_survives_restart() {
    let directory = test_directory();
    let first = load_or_create_host_key(&directory).unwrap();
    let first_id = peer_id(&first);
    drop(first);

    let second = load_or_create_host_key(&directory).unwrap();
    assert_eq!(peer_id(&second), first_id);

    let _ = fs::remove_dir_all(directory);
}

#[test]
fn malformed_host_key_is_not_replaced() {
    let directory = test_directory();
    let path = host_key_path(&directory);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut file = create_private_file(&path).unwrap();
    file.write_all(&[0_u8; 8]).unwrap();
    file.sync_all().unwrap();
    drop(file);

    assert_eq!(
        load_or_create_host_key(&directory).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(fs::read(&path).unwrap(), vec![0_u8; 8]);

    let _ = fs::remove_dir_all(directory);
}

#[test]
fn validator_overlay_host_identity_is_separate_and_survives_restart() {
    let directory = test_directory();
    let public = load_or_create_host_key(&directory).unwrap();
    let first = load_or_create_validator_overlay_host_key(&directory).unwrap();
    let first_id = peer_id(&first);
    drop(first);

    let second = load_or_create_validator_overlay_host_key(&directory).unwrap();
    assert_eq!(peer_id(&second), first_id);
    assert_ne!(peer_id(&public), first_id);
    assert_eq!(
        validator_overlay_host_key_path(&directory),
        directory
            .join(NETWORK_DIRECTORY)
            .join(VALIDATOR_OVERLAY_DIRECTORY)
            .join(HOST_KEY_FILE)
    );

    let _ = fs::remove_dir_all(directory);
}

#[cfg(unix)]
#[test]
fn host_key_requires_private_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let directory = test_directory();
    let path = host_key_path(&directory);
    let _ = load_or_create_host_key(&directory).unwrap();
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();

    assert_eq!(
        load_or_create_host_key(&directory).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );

    let _ = fs::remove_dir_all(directory);
}
