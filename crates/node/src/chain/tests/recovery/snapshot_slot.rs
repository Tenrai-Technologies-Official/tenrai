use super::*;
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

#[path = "snapshot_slot/package_return.rs"]
mod package_return;
#[path = "snapshot_slot/preserved.rs"]
mod preserved;
#[path = "snapshot_slot/selector.rs"]
mod selector;

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

fn directory() -> PathBuf {
    let suffix = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "tenrai-snapshot-slot-{}-{suffix}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

fn reservation(data_dir: &Path, id: [u8; SLOT_ID_BYTES]) -> RecoveredSlotReservation {
    RecoveredSlotReservation {
        data_dir: data_dir.to_path_buf(),
        id,
        cleanup_armed: true,
    }
}

#[cfg(unix)]
fn create_directory_link(target: &Path, link: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

#[cfg(windows)]
fn create_directory_link(target: &Path, link: &Path) -> std::io::Result<()> {
    std::os::windows::fs::symlink_dir(target, link)
}

fn head_record(marker: u8) -> [u8; FINALIZED_HEAD_RECORD_BYTES] {
    let mut encoded = [0_u8; FINALIZED_HEAD_RECORD_BYTES];
    encoded[0..48].copy_from_slice(Hash384([1; 48]).as_bytes());
    encoded[48..50].copy_from_slice(&1_u16.to_be_bytes());
    encoded[50..58].copy_from_slice(&7_u64.to_be_bytes());
    encoded[58..66].copy_from_slice(&7_u64.to_be_bytes());
    encoded[66..114].copy_from_slice(Hash384([marker; 48]).as_bytes());
    encoded[114..162].copy_from_slice(Hash384([3; 48]).as_bytes());
    encoded[162..210].copy_from_slice(Hash384([4; 48]).as_bytes());
    encoded[210..258].copy_from_slice(Hash384([5; 48]).as_bytes());
    encoded
}

fn recovery_head_record(
    genesis: GenesisDescriptor,
    height: u64,
    marker: u8,
) -> [u8; FINALIZED_HEAD_RECORD_BYTES] {
    let mut encoded = genesis.finalized_head().encode();
    encoded[50..58].copy_from_slice(&height.to_be_bytes());
    encoded[58..66].copy_from_slice(&height.to_be_bytes());
    encoded[66..114].copy_from_slice(Hash384([marker; 48]).as_bytes());
    encoded
}

fn recovered_slot(
    genesis: GenesisDescriptor,
    id: [u8; SLOT_ID_BYTES],
    height: u64,
    marker: u8,
) -> RecoveredSlot {
    RecoveredSlot {
        id,
        genesis_id: genesis.genesis_id(),
        head_record: recovery_head_record(genesis, height, marker),
        manifest_commitment: Hash384([marker; 48]),
    }
}
