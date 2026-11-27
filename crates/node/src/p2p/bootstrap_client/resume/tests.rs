use super::*;

#[test]
fn progress_refresh_keeps_a_long_active_download_and_never_rebinds_another_offer() {
    let data_dir = directory("active-progress");
    let current = binding(11);
    let stage = BootstrapResumeStage::prepare(&data_dir, current).unwrap();
    fs::create_dir_all(stage.root()).unwrap();
    std::thread::sleep(Duration::from_millis(20));
    BootstrapResumeStage::refresh_progress_binding(&data_dir, current).unwrap();
    forget_snapshot_download_older_than(&data_dir, Duration::from_secs(60)).unwrap();
    assert!(stage.root().exists());
    assert!(BootstrapResumeStage::refresh_progress_binding(&data_dir, binding(12)).is_err());
    assert_eq!(read_binding(&data_dir).unwrap(), Some(current));
    fs::remove_dir_all(data_dir).unwrap();
}

#[test]
fn a_resume_hint_needs_both_the_small_binding_and_local_segment_presence() {
    let data_dir = directory("checkpoint-hint");
    let current = binding(13);
    let stage = BootstrapResumeStage::prepare(&data_dir, current).unwrap();
    assert_eq!(
        BootstrapResumeStage::checkpoint_with_local_segments(&data_dir).unwrap(),
        None
    );
    let segments = stage
        .root()
        .join(tenrai_traidag_storage::BOOTSTRAP_PACKAGE_SEGMENTS_DIRECTORY);
    fs::create_dir_all(&segments).unwrap();
    fs::write(segments.join("untrusted-local-hint.masked"), b"hint").unwrap();
    assert_eq!(
        BootstrapResumeStage::checkpoint_with_local_segments(&data_dir).unwrap(),
        Some(current.checkpoint_id)
    );
    // Presence remains routing information only; it does not validate a masked package.
    fs::write(data_dir.join(BINDING_FILE), b"corrupt-untrusted-hint").unwrap();
    assert_eq!(
        BootstrapResumeStage::checkpoint_with_local_segments(&data_dir).unwrap(),
        None
    );
    assert!(segments.exists());
    fs::remove_dir_all(data_dir).unwrap();
}

#[test]
fn a_download_that_broke_off_long_ago_goes_and_a_recent_one_stays() {
    let data_dir = std::env::temp_dir().join(format!("tenrai-resume-stale-{}", std::process::id()));
    let _ = fs::remove_dir_all(&data_dir);
    fs::create_dir_all(&data_dir).unwrap();
    forget_stale_snapshot_download(&data_dir).unwrap();

    let binding = BootstrapResumeBinding::new(Hash384([1; 48]), Hash384([2; 48])).unwrap();
    let stage = BootstrapResumeStage::prepare(&data_dir, binding).unwrap();
    fs::create_dir_all(stage.root()).unwrap();
    fs::write(stage.root().join("segment"), b"bytes").unwrap();

    forget_stale_snapshot_download(&data_dir).unwrap();
    assert!(
        stage.root().join("segment").exists(),
        "the next attempt may go on from it"
    );

    std::thread::sleep(Duration::from_millis(20));
    forget_snapshot_download_older_than(&data_dir, Duration::from_millis(1)).unwrap();
    let (root, files) = BootstrapResumeStage::paths(&data_dir);
    assert!(!root.exists());
    assert!(files.iter().all(|file| !file.exists()));
    fs::remove_dir_all(&data_dir).unwrap();
}
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

fn directory(label: &str) -> PathBuf {
    let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "tenrai-bootstrap-resume-{label}-{}-{sequence}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("test clock is after the Unix epoch")
            .as_nanos()
    ));
    fs::create_dir(&path).unwrap();
    path
}

fn binding(value: u8) -> BootstrapResumeBinding {
    BootstrapResumeBinding::new(Hash384([value; 48]), Hash384([value + 1; 48])).unwrap()
}

#[test]
fn a_changed_offer_keeps_cache_ownership_with_storage() {
    let data_dir = directory("replace");
    let first = BootstrapResumeStage::prepare(&data_dir, binding(1)).unwrap();
    fs::create_dir(first.root()).unwrap();
    fs::write(first.root().join("incomplete"), b"old").unwrap();

    let second = BootstrapResumeStage::prepare(&data_dir, binding(3)).unwrap();
    assert_eq!(second.root(), first.root());
    assert!(second.root().exists());
    assert_eq!(fs::read(second.root().join("incomplete")).unwrap(), b"old");
    assert_eq!(read_binding(&data_dir).unwrap(), Some(binding(3)));
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn a_corrupt_binding_keeps_cache_ownership_with_storage() {
    let data_dir = directory("malformed");
    let root = data_dir.join(STAGING_DIRECTORY);
    fs::create_dir(&root).unwrap();
    fs::write(root.join("incomplete"), b"old").unwrap();
    fs::write(data_dir.join(BINDING_FILE), b"corrupt").unwrap();

    let stage = BootstrapResumeStage::prepare(&data_dir, binding(1)).unwrap();
    assert_eq!(
        stage.root(),
        &data_dir.canonicalize().unwrap().join(STAGING_DIRECTORY)
    );
    assert!(root.exists());
    assert_eq!(fs::read(root.join("incomplete")).unwrap(), b"old");
    assert_eq!(read_binding(&data_dir).unwrap(), Some(binding(1)));
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn an_unsafe_binding_path_never_deletes_the_stage() {
    let data_dir = directory("unsafe");
    let root = data_dir.join(STAGING_DIRECTORY);
    fs::create_dir(&root).unwrap();
    fs::write(root.join("incomplete"), b"old").unwrap();
    fs::create_dir(data_dir.join(BINDING_FILE)).unwrap();

    assert!(matches!(
        BootstrapResumeStage::prepare(&data_dir, binding(1)),
        Err(BootstrapResumeError::Malformed)
    ));
    assert!(root.exists());
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn stale_cleanup_does_not_claim_an_unowned_previous_directory() {
    let data_dir = directory("foreign-previous");
    let previous = BootstrapResumeStage::previous_path(&data_dir);
    fs::create_dir(&previous).unwrap();
    fs::write(previous.join("operator-file"), b"keep").unwrap();
    assert!(discard_previous(&data_dir).is_err());
    assert_eq!(fs::read(previous.join("operator-file")).unwrap(), b"keep");
    fs::remove_dir_all(data_dir).unwrap();
}
