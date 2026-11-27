use super::*;
use std::{
    fs,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

fn directory(label: &str) -> PathBuf {
    let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "tenrai-bridge-stage-{label}-{}-{sequence}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("test clock is after the Unix epoch")
            .as_nanos()
    ));
    fs::create_dir(&path).unwrap();
    path
}

fn head(height: u64, marker: u8) -> FinalizedHead {
    let mut encoded = [0_u8; tenrai_traidag::FINALIZED_HEAD_RECORD_BYTES];
    encoded[0..48].copy_from_slice(Hash384([1; 48]).as_bytes());
    encoded[48..50].copy_from_slice(&1_u16.to_be_bytes());
    encoded[50..58].copy_from_slice(&height.to_be_bytes());
    encoded[58..66].copy_from_slice(&height.to_be_bytes());
    encoded[66..114].copy_from_slice(Hash384([marker; 48]).as_bytes());
    encoded[114..162].copy_from_slice(Hash384([marker.wrapping_add(1); 48]).as_bytes());
    encoded[162..210].copy_from_slice(Hash384([marker.wrapping_add(2); 48]).as_bytes());
    encoded[210..258].copy_from_slice(Hash384([2; 48]).as_bytes());
    FinalizedHead::decode_record(&encoded).unwrap().into_head()
}

fn request(bytes: u64, marker: u8) -> BootstrapSnapshotBridgeRequest {
    BootstrapSnapshotBridgeRequest::new(head(7, 11), head(8, 12), Hash384([marker; 48]), bytes, 0)
        .unwrap()
}

#[test]
fn explicit_stage_replacement_discards_the_previous_payload() {
    let data_dir = directory("replace");
    let first_request = request(4, 13);
    let mut first = SnapshotBridgeStage::prepare(&data_dir, first_request).unwrap();
    first.append(first_request, &[1, 2, 3, 4]).unwrap();

    assert!(SnapshotBridgeStage::discard_matching(&data_dir, first_request).unwrap());
    let second = SnapshotBridgeStage::prepare(&data_dir, request(4, 14)).unwrap();
    assert_eq!(second.resume_offset(request(4, 14)).unwrap(), 0);
    assert!(!first.payload_path().exists());
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn existing_stage_descriptor_is_loaded_without_replacement() {
    let data_dir = directory("existing");
    let request = request(4, 18);
    let _stage = SnapshotBridgeStage::prepare(&data_dir, request).unwrap();

    assert_eq!(
        SnapshotBridgeStage::existing_request(&data_dir).unwrap(),
        Some(request)
    );
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn torn_final_chunk_is_rewound_to_a_verified_chunk_boundary() {
    let data_dir = directory("torn");
    let request = request(u64::try_from(MAX_BOOTSTRAP_CHUNK_BYTES + 7).unwrap(), 15);
    let mut stage = SnapshotBridgeStage::prepare(&data_dir, request).unwrap();
    let first = vec![0xAA; MAX_BOOTSTRAP_CHUNK_BYTES];
    stage.append(request, &first).unwrap();
    let mut file = OpenOptions::new()
        .append(true)
        .open(stage.payload_path())
        .unwrap();
    file.write_all(&[0xAB, 0xAC, 0xAD]).unwrap();
    file.sync_all().unwrap();
    drop(file);
    assert_eq!(
        stage.resume_offset(request).unwrap(),
        u64::try_from(MAX_BOOTSTRAP_CHUNK_BYTES).unwrap()
    );
    assert_eq!(
        fs::metadata(stage.payload_path()).unwrap().len(),
        u64::try_from(MAX_BOOTSTRAP_CHUNK_BYTES).unwrap()
    );
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn bridge_payload_is_masked_without_changing_its_logical_bytes() {
    let data_dir = directory("masked");
    let bytes = b"TENRAI_AV_TEST_MARKER_2026";
    let request = request(u64::try_from(bytes.len()).unwrap(), 19);
    let mut stage = SnapshotBridgeStage::prepare(&data_dir, request).unwrap();
    stage.append(request, bytes).unwrap();

    let stored = fs::read(stage.payload_path()).unwrap();
    assert_eq!(stored.len(), bytes.len());
    assert!(!stored.windows(bytes.len()).any(|window| window == bytes));
    assert_eq!(stage.resume_offset(request).unwrap(), bytes.len() as u64);
    assert_eq!(stage.read_complete(request).unwrap(), bytes);
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn missing_or_tampered_sidecar_discards_the_staged_payload() {
    let data_dir = directory("tampered-sidecar");
    let request = request(4, 20);
    let mut stage = SnapshotBridgeStage::prepare(&data_dir, request).unwrap();
    stage.append(request, &[1, 2, 3, 4]).unwrap();
    let sidecar = stage.root.join(BRIDGE_AUTH_FILE);
    let mut bytes = fs::read(&sidecar).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&sidecar, bytes).unwrap();
    drop(stage);

    let stage = SnapshotBridgeStage::prepare(&data_dir, request).unwrap();
    assert_eq!(stage.resume_offset(request).unwrap(), 0);
    assert!(!stage.payload_path().exists());
    assert_eq!(
        read_payload_manifest(&stage.root, stage.binding, &stage.mask)
            .unwrap()
            .bytes,
        0
    );
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn missing_sidecar_discards_an_untrusted_payload() {
    let data_dir = directory("missing-sidecar");
    let request = request(4, 21);
    let mut stage = SnapshotBridgeStage::prepare(&data_dir, request).unwrap();
    stage.append(request, &[4, 3, 2, 1]).unwrap();
    fs::remove_file(stage.root.join(BRIDGE_AUTH_FILE)).unwrap();
    drop(stage);

    let stage = SnapshotBridgeStage::prepare(&data_dir, request).unwrap();
    assert_eq!(stage.resume_offset(request).unwrap(), 0);
    assert!(!stage.payload_path().exists());
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn tampered_payload_discards_the_staged_payload() {
    let data_dir = directory("tampered-payload");
    let request = request(4, 23);
    let mut stage = SnapshotBridgeStage::prepare(&data_dir, request).unwrap();
    stage.append(request, &[4, 3, 2, 1]).unwrap();
    let payload = stage.payload_path();
    let mut bytes = fs::read(&payload).unwrap();
    bytes[0] ^= 1;
    fs::write(payload, bytes).unwrap();
    drop(stage);

    let stage = SnapshotBridgeStage::prepare(&data_dir, request).unwrap();
    assert_eq!(stage.resume_offset(request).unwrap(), 0);
    assert!(!stage.payload_path().exists());
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn reset_rotates_the_mask_stream() {
    let data_dir = directory("reset-stream");
    let bytes = b"TENRAI_AV_TEST_MARKER_2026_reset";
    let request = request(u64::try_from(bytes.len()).unwrap(), 22);
    let mut stage = SnapshotBridgeStage::prepare(&data_dir, request).unwrap();
    stage.append(request, bytes).unwrap();
    let first = fs::read(stage.payload_path()).unwrap();

    stage.reset_payload().unwrap();
    stage.append(request, bytes).unwrap();
    let second = fs::read(stage.payload_path()).unwrap();

    assert_ne!(first, second);
    assert_eq!(stage.read_complete(request).unwrap(), bytes);
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn bridge_binding_rejects_a_different_descriptor() {
    let binding = SnapshotBridgeBinding::from_request(request(4, 16));
    assert!(matches!(
        binding.require_request(request(4, 17)),
        Err(SnapshotBridgeStageError::Binding)
    ));
}
