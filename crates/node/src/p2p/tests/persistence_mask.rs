use super::*;
use crate::identity::private_file::{create_private_file, stage_prefix};
use std::{
    io::Write,
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{SystemTime, UNIX_EPOCH},
};

static NEXT_TEST_DIRECTORY: AtomicU64 = AtomicU64::new(0);

fn test_directory() -> PathBuf {
    let suffix = NEXT_TEST_DIRECTORY.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "tenrai-persistence-mask-{}-{suffix}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

#[test]
fn key_survives_restart_with_a_versioned_record() {
    let directory = test_directory();
    let first = load_or_create_persistence_mask_key(&directory).unwrap();
    let first_bytes = first.copy_bytes();
    drop(first);

    let second = load_or_create_persistence_mask_key(&directory).unwrap();
    assert_eq!(second.copy_bytes(), first_bytes);
    assert_eq!(
        fs::metadata(persistence_mask_key_path(&directory))
            .unwrap()
            .len(),
        KEY_FILE_BYTES as u64
    );
    assert_eq!(
        fs::read(persistence_mask_key_path(&directory)).unwrap(),
        encode_record(first_bytes)
    );
    drop(second);
    let _ = fs::remove_dir_all(directory);
}

#[test]
fn parallel_starts_install_one_shared_key() {
    let directory = test_directory();
    let (first, second) = thread::scope(|scope| {
        let first = scope.spawn(|| load_or_create_persistence_mask_key(&directory));
        let second = scope.spawn(|| load_or_create_persistence_mask_key(&directory));
        (
            first.join().unwrap().unwrap(),
            second.join().unwrap().unwrap(),
        )
    });
    assert_eq!(first.copy_bytes(), second.copy_bytes());
    drop(first);
    drop(second);
    let network = directory.join(NETWORK_DIRECTORY);
    let prefix = stage_prefix(&persistence_mask_key_path(&directory)).unwrap();
    assert!(fs::read_dir(network).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(&prefix)
    }));
    let _ = fs::remove_dir_all(directory);
}

#[test]
fn malformed_or_tampered_records_are_not_replaced() {
    let directory = test_directory();
    let path = persistence_mask_key_path(&directory);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut file = create_private_file(&path).unwrap();
    let mut record = encode_record([9; KEY_BYTES]);
    *record.last_mut().unwrap() ^= 1;
    file.write_all(&record).unwrap();
    file.sync_all().unwrap();
    drop(file);

    assert_eq!(
        load_or_create_persistence_mask_key(&directory)
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(fs::read(&path).unwrap(), record);
    let _ = fs::remove_dir_all(directory);
}

#[test]
fn missing_key_with_a_masked_snapshot_sink_fails_closed() {
    let directory = test_directory();
    let sink = directory
        .join(SNAPSHOT_SLOT_DIRECTORY)
        .join("slot")
        .join(SNAPSHOT_SINK_DIRECTORY);
    fs::create_dir_all(&sink).unwrap();
    fs::write(sink.join("CURRENT"), b"MANIFEST-000001\n").unwrap();

    assert_eq!(
        load_or_create_persistence_mask_key(&directory)
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::InvalidData
    );
    assert!(!persistence_mask_key_path(&directory).exists());
    let _ = fs::remove_dir_all(directory);
}

#[test]
fn offset_mask_matches_one_shot_and_authenticates_context() {
    let mask = PersistenceMaskKey::new([4; KEY_BYTES]).offset_mask();
    let source = b"TENRAI_AV_TEST_MARKER_2026: resumable bridge bytes";
    let mut whole = source.to_vec();
    mask.apply_at(b"bridge", 0, &mut whole);

    let mut chunked = source.to_vec();
    mask.apply_at(b"bridge", 0, &mut chunked[..17]);
    mask.apply_at(b"bridge", 17, &mut chunked[17..]);
    assert_eq!(chunked, whole);
    assert!(!whole.windows(source.len()).any(|window| window == source));

    let tag = mask.tag(b"bridge-record", &whole);
    assert!(mask.verify_tag(b"bridge-record", &whole, &tag));
    assert!(!mask.verify_tag(b"other-record", &whole, &tag));
}

#[cfg(unix)]
#[test]
fn key_requires_private_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let directory = test_directory();
    let _ = load_or_create_persistence_mask_key(&directory).unwrap();
    let path = persistence_mask_key_path(&directory);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    assert_eq!(
        load_or_create_persistence_mask_key(&directory)
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    let _ = fs::remove_dir_all(directory);
}
