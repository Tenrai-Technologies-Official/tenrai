use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    SnapshotFrame, SnapshotFrameKind, SnapshotNamespace, SnapshotSegment, StateCommitment,
    ValidatorOverlayEndpoint, ValidatorOverlayHost, ValidatorOverlayRoute, encode_snapshot_frames,
};

static NEXT_TEST_DIRECTORY: AtomicU64 = AtomicU64::new(0);

/// A directory no other test in this process or run can collide with.
pub(crate) fn test_directory(label: &str) -> PathBuf {
    let nonce = NEXT_TEST_DIRECTORY.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "tenrai-traidag-{label}-{}-{nonce}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

pub(crate) fn remove_test_directory(path: PathBuf) {
    let _ = std::fs::remove_dir_all(path);
}

/// The length of each write-ahead log in a store directory.
pub(crate) fn wal_lengths(path: &Path) -> BTreeMap<String, u64> {
    let mut lengths = BTreeMap::new();
    for entry in std::fs::read_dir(path).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        if name.ends_with(".log") {
            // Windows directory entries can report stale sizes for open logs.
            let file = std::fs::File::open(entry.path()).unwrap();
            lengths.insert(name, file.metadata().unwrap().len());
        }
    }
    lengths
}

/// A copy of a store directory that was never closed, as a power cut leaves it: each log keeps the
/// bytes `kept` names for it, and a log `kept` does not name loses all of them.
pub(crate) fn power_cut_copy(path: &Path, kept: &BTreeMap<String, u64>, label: &str) -> PathBuf {
    let copy = test_directory(label);
    std::fs::create_dir_all(&copy).unwrap();
    for entry in std::fs::read_dir(path).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        if name == "LOCK" || !entry.file_type().unwrap().is_file() {
            continue;
        }
        let target = copy.join(&name);
        std::fs::copy(entry.path(), &target).unwrap();
        if name.ends_with(".log") {
            let file = std::fs::OpenOptions::new()
                .write(true)
                .open(&target)
                .unwrap();
            file.set_len(kept.get(&name).copied().unwrap_or(0)).unwrap();
        }
    }
    copy
}

pub(crate) fn validator_endpoint(marker: u8) -> ValidatorOverlayEndpoint {
    let mut peer_id = vec![0, 32];
    peer_id.extend([marker; 32]);
    ValidatorOverlayEndpoint::new(
        vec![marker; 32],
        peer_id,
        vec![
            ValidatorOverlayRoute::tcp(
                ValidatorOverlayHost::ipv4([10, 0, 0, marker]),
                4_000 + u16::from(marker),
            )
            .expect("test endpoint route is valid"),
        ],
    )
    .expect("test endpoint is valid")
}

pub(crate) fn canonical_snapshot_segments(state: StateCommitment) -> Vec<SnapshotSegment> {
    SnapshotNamespace::ALL
        .into_iter()
        .map(|namespace| {
            SnapshotSegment::new(
                namespace,
                0,
                encode_snapshot_frames(&canonical_snapshot_frames(namespace, state)).unwrap(),
            )
            .unwrap()
        })
        .collect()
}

fn canonical_snapshot_frames(
    namespace: SnapshotNamespace,
    state: StateCommitment,
) -> Vec<SnapshotFrame> {
    match namespace {
        SnapshotNamespace::StateNodes => vec![snapshot_frame(
            SnapshotFrameKind::StateNode,
            Hash384([80; 48]),
        )],
        SnapshotNamespace::RegistrationQueue => {
            vec![snapshot_frame(
                SnapshotFrameKind::DirectValue,
                state.queue_root(),
            )]
        }
        SnapshotNamespace::AvailabilityQueue => vec![snapshot_frame(
            SnapshotFrameKind::DirectValue,
            state.availability_queue_root(),
        )],
        SnapshotNamespace::ProposerPriority => vec![snapshot_frame(
            SnapshotFrameKind::DirectValue,
            state.proposer_priority_root(),
        )],
        SnapshotNamespace::EpochState => vec![snapshot_frame(
            SnapshotFrameKind::CommitteeMembers,
            Hash384([81; 48]),
        )],
        SnapshotNamespace::Emission => vec![snapshot_frame(
            SnapshotFrameKind::EmissionRecord,
            state.emission_root(),
        )],
        SnapshotNamespace::Daa => {
            vec![snapshot_frame(
                SnapshotFrameKind::DaaRecord,
                state.daa_root(),
            )]
        }
        SnapshotNamespace::Settlement => vec![snapshot_frame(
            SnapshotFrameKind::DirectValue,
            state.settlement_root(),
        )],
        SnapshotNamespace::EmissionAccounting => vec![snapshot_frame(
            SnapshotFrameKind::DirectValue,
            state.emission_accounting_root(),
        )],
        SnapshotNamespace::Utxo
        | SnapshotNamespace::BlockStatus
        | SnapshotNamespace::ValidatorRegistry
        | SnapshotNamespace::KeyRegistry
        | SnapshotNamespace::StakeState
        | SnapshotNamespace::Compute
        | SnapshotNamespace::PendingExit
        | SnapshotNamespace::Attendance
        | SnapshotNamespace::PrivateNullifiers
        | SnapshotNamespace::PrivateRecipients
        | SnapshotNamespace::PrivateRecordLog
        | SnapshotNamespace::AnchorChanges
        | SnapshotNamespace::PrivateNoteLog
        | SnapshotNamespace::PrivateSpendLog => Vec::new(),
    }
}

fn snapshot_frame(kind: SnapshotFrameKind, key: Hash384) -> SnapshotFrame {
    SnapshotFrame::new(kind, key, vec![1]).unwrap()
}
