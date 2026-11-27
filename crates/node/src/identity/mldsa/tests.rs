use super::*;
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

static NEXT_TEST_DIRECTORY: AtomicU64 = AtomicU64::new(0);

fn test_directory() -> PathBuf {
    let suffix = NEXT_TEST_DIRECTORY.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "tenrai-mldsa-identity-{}-{suffix}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

#[test]
fn identity_survives_restart() {
    let directory = test_directory();
    let first = load_or_create_mldsa_identity(&directory).unwrap();
    let public_key = first.public_key().to_bytes();
    drop(first);

    let second = load_or_create_mldsa_identity(&directory).unwrap();
    assert_eq!(second.public_key().to_bytes(), public_key);
    assert_eq!(
        fs::metadata(mldsa_identity_path(&directory)).unwrap().len(),
        32
    );

    let _ = fs::remove_dir_all(directory);
}

#[cfg(unix)]
#[test]
fn identity_requires_private_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let directory = test_directory();
    let path = mldsa_identity_path(&directory);
    let _ = load_or_create_mldsa_identity(&directory).unwrap();
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();

    assert_eq!(
        load_or_create_mldsa_identity(&directory)
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );

    let _ = fs::remove_dir_all(directory);
}

#[test]
fn malformed_identity_is_not_replaced() {
    let directory = test_directory();
    let path = mldsa_identity_path(&directory);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, [0_u8; ML_DSA65_KEYGEN_SEED_BYTES - 1]).unwrap();

    assert_eq!(
        load_or_create_mldsa_identity(&directory)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(
        fs::read(&path).unwrap(),
        vec![0_u8; ML_DSA65_KEYGEN_SEED_BYTES - 1]
    );

    let _ = fs::remove_dir_all(directory);
}

#[test]
fn validator_overlay_identity_is_separate_and_survives_restart() {
    let directory = test_directory();
    let public = load_or_create_mldsa_identity(&directory).unwrap();
    let first = load_or_create_validator_overlay_mldsa_identity(&directory).unwrap();
    let first_public_key = first.public_key().to_bytes();
    drop(first);

    let second = load_or_create_validator_overlay_mldsa_identity(&directory).unwrap();
    assert_eq!(second.public_key().to_bytes(), first_public_key);
    assert_ne!(public.public_key().to_bytes(), first_public_key);
    assert_eq!(
        validator_overlay_mldsa_identity_path(&directory),
        directory
            .join(NETWORK_DIRECTORY)
            .join(VALIDATOR_OVERLAY_DIRECTORY)
            .join(MLDSA_IDENTITY_FILE)
    );

    let _ = fs::remove_dir_all(directory);
}

#[test]
fn directory_cannot_replace_identity_file() {
    let directory = test_directory();
    fs::create_dir_all(mldsa_identity_path(&directory)).unwrap();

    assert_eq!(
        load_or_create_mldsa_identity(&directory)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );

    let _ = fs::remove_dir_all(directory);
}
