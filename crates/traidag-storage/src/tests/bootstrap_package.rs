use crate::{
    BOOTSTRAP_PACKAGE_FORMAT_FILE, BootstrapBundlePackage, BootstrapBundlePackageArtifacts,
    BootstrapBundlePackageError, BootstrapBundlePackageLimits, BootstrapBundlePackageMetadata,
    BootstrapBundlePackageSinkVerificationError, BootstrapBundlePackageStaging,
    BootstrapBundlePackageStagingError, BootstrapBundlePackageStagingOpen, BootstrapRecoveryError,
    BootstrapRecoveryStreamError, LocalMaskedBootstrapBundlePackage,
    LocalMaskedBootstrapBundlePackageError, LocalMaskedBootstrapBundlePackageSinkVerificationError,
    LocalMaskedBootstrapBundlePackageStaging, LocalMaskedBootstrapBundlePackageStagingOpen,
    SnapshotRestoreLimits,
};
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
use tenrai_primitives::Hash384;
use tenrai_traidag::consensus_profile::canonical::NetworkIdentity;
use tenrai_traidag::{
    BootstrapContinuation, BootstrapContinuationLimits, BootstrapContinuationRecord,
    BootstrapContinuationRecordKind, ConsensusProfile, GenesisDescriptor, Network,
    SegmentDescriptor, SnapshotNamespace, SnapshotSegment, SnapshotSegmentError,
    SnapshotSemanticLimits, SnapshotStateNodeLimits, SnapshotStateNodes, StateCommitment,
    StateSnapshotManifest, Target, TrustedFinalizedCheckpoint, ValueRoot,
};

#[path = "bootstrap_package/manifest.rs"]
mod manifest;
#[path = "bootstrap_package/masked.rs"]
mod masked;
#[path = "bootstrap_package/retarget.rs"]
mod retarget;
#[path = "bootstrap_package/reuse.rs"]
mod reuse;
#[path = "bootstrap_package/static_package.rs"]
mod static_package;

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    profile: ConsensusProfile,
    genesis: GenesisDescriptor,
    limits: BootstrapBundlePackageLimits,
    manifest: StateSnapshotManifest,
    continuation: BootstrapContinuation,
    segments: Vec<SnapshotSegment>,
}

impl Fixture {
    fn metadata(&self) -> BootstrapBundlePackageMetadata {
        BootstrapBundlePackageMetadata::new(
            self.manifest.encode(),
            self.continuation.encode().unwrap(),
        )
        .unwrap()
    }

    fn artifacts(&self) -> BootstrapBundlePackageArtifacts<'_> {
        BootstrapBundlePackageArtifacts {
            manifest: &self.manifest,
            continuation: &self.continuation,
            segments: &self.segments,
        }
    }
}

fn fixture() -> Fixture {
    fixture_with_segment_bytes(None, Vec::new())
}

fn fixture_with_segment_bytes(
    replacement_namespace: Option<SnapshotNamespace>,
    replacement_bytes: Vec<u8>,
) -> Fixture {
    let profile = ConsensusProfile::for_network(Network::Development, identity()).unwrap();
    let state = StateCommitment::new(
        profile.execution_rules().protocol_version(),
        0,
        ValueRoot::new(Hash384([3; 48]), 64),
        Hash384([4; 48]),
        Hash384([5; 48]),
        Hash384([6; 48]),
        Hash384([7; 48]),
        Hash384([8; 48]),
        Hash384([9; 48]),
        Hash384([10; 48]),
        Hash384([11; 48]),
        Hash384([12; 48]),
        Hash384([13; 48]),
        Hash384([14; 48]),
        Hash384([15; 48]),
        Hash384([16; 48]),
        Hash384([17; 48]),
        profile.params_hash(),
    );
    let genesis =
        GenesisDescriptor::new(profile, Hash384([1; 48]), state.root(), Hash384([2; 48])).unwrap();
    let segments = SnapshotNamespace::ALL
        .into_iter()
        .map(|namespace| {
            let bytes = if Some(namespace) == replacement_namespace {
                replacement_bytes.clone()
            } else {
                vec![namespace.as_byte()]
            };
            SnapshotSegment::new(namespace, 0, bytes).unwrap()
        })
        .collect::<Vec<_>>();
    let descriptors = segments
        .iter()
        .map(|segment| {
            SegmentDescriptor::new(
                segment.namespace(),
                segment.index(),
                segment.namespace().state_root(state),
                segment.commitment(),
                u32::try_from(segment.bytes().len()).unwrap(),
            )
            .unwrap()
        })
        .collect();
    let manifest =
        StateSnapshotManifest::new(genesis, Hash384([1; 48]), state, descriptors).unwrap();
    let continuation = BootstrapContinuation::new(
        vec![BootstrapContinuationRecord::new(
            BootstrapContinuationRecordKind::DaaState,
            vec![1],
            vec![2],
        )],
        continuation_limits(),
    )
    .unwrap();
    let limits = BootstrapBundlePackageLimits::new(
        SnapshotRestoreLimits::new(
            segments.len(),
            segments
                .iter()
                .map(|segment| u64::try_from(segment.bytes().len()).unwrap())
                .sum(),
        )
        .unwrap(),
        continuation_limits(),
        1_024 * 1_024
            + u64::try_from(
                segments
                    .iter()
                    .map(|segment| segment.bytes().len())
                    .sum::<usize>(),
            )
            .unwrap(),
    )
    .unwrap();
    Fixture {
        profile,
        genesis,
        limits,
        manifest,
        continuation,
        segments,
    }
}

fn identity() -> NetworkIdentity {
    NetworkIdentity {
        chain_id: Hash384([20; 48]),
        work_profile_id: Hash384([21; 48]),
        registration_profile_id: Hash384([22; 48]),
        controller_segment_id: Hash384([23; 48]),
        initial_target: target(1),
        pow_limit: target(2),
    }
}

fn target(value: u8) -> Target {
    let mut bytes = [0_u8; 32];
    bytes[31] = value;
    Target::from_be_bytes(bytes).unwrap()
}

fn continuation_limits() -> BootstrapContinuationLimits {
    BootstrapContinuationLimits::new(4, 16, 16, 128).unwrap()
}

fn package_path(label: &str) -> PathBuf {
    let nonce = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("tenrai-bootstrap-package-{label}-{nonce}"))
}

fn remove_package(path: &PathBuf) {
    let _ = std::fs::remove_dir_all(path);
}

#[cfg(unix)]
fn create_file_link(target: &std::path::Path, link: &std::path::Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

#[cfg(windows)]
fn create_file_link(target: &std::path::Path, link: &std::path::Path) -> std::io::Result<()> {
    std::os::windows::fs::symlink_file(target, link)
}

#[cfg(unix)]
fn create_directory_link(target: &std::path::Path, link: &std::path::Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

#[cfg(windows)]
fn create_directory_link(target: &std::path::Path, link: &std::path::Path) -> std::io::Result<()> {
    std::os::windows::fs::symlink_dir(target, link)
}

#[cfg(unix)]
fn remove_directory_link(path: &std::path::Path) -> std::io::Result<()> {
    std::fs::remove_file(path)
}

#[cfg(windows)]
fn remove_directory_link(path: &std::path::Path) -> std::io::Result<()> {
    std::fs::remove_dir(path)
}

#[test]
fn repeated_immutable_opens_and_clones_share_one_physical_metadata_owner() {
    let fixture = fixture();
    let path = package_path("shared-metadata-budget");
    let first = BootstrapBundlePackage::write_new(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.artifacts(),
    )
    .unwrap();
    let opened = BootstrapBundlePackage::open(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
    )
    .unwrap();
    let cloned = opened.clone();
    assert!(opened.shares_metadata_for_test(&cloned));
    let again = BootstrapBundlePackage::open(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
    )
    .unwrap();
    assert!(opened.shares_metadata_for_test(&again));
    let changed = path.join(crate::BOOTSTRAP_PACKAGE_CONTINUATION_FILE);
    let mut bytes = std::fs::read(&changed).unwrap();
    bytes.push(0);
    std::fs::write(&changed, bytes).unwrap();
    assert!(
        BootstrapBundlePackage::open(
            &path,
            fixture.genesis,
            fixture.profile.into(),
            fixture.limits
        )
        .is_err(),
        "changed file fingerprint cannot inherit a cached validation"
    );
    drop((again, cloned, opened, first));
    remove_package(&path);
}

#[test]
fn a_partial_cache_upgrade_keeps_its_physical_reservation_after_the_last_package_drops() {
    let fixture = fixture();
    let path = package_path("cache-partial-upgrade");
    let first = BootstrapBundlePackage::write_new(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.artifacts(),
    )
    .unwrap();
    let original = BootstrapBundlePackage::open(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
    )
    .unwrap();
    drop(first);
    let canonical = original.root().to_owned();
    let fired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hook_fired = std::sync::Arc::clone(&fired);
    crate::bootstrap_package::test_after_first_buffer(canonical, move |reservation| {
        drop(original);
        hook_fired.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(
            reservation.strong_count() > 0,
            "the reader must still own the physical reservation after the original drops"
        );
    });
    let resumed = BootstrapBundlePackage::open(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
    )
    .unwrap();
    assert!(
        fired.load(std::sync::atomic::Ordering::SeqCst),
        "the controlled partial upgrade must execute"
    );
    assert_eq!(
        resumed
            .continuation_bytes()
            .range(0, resumed.continuation_bytes().len())
            .unwrap()
            .as_slice(),
        fixture.continuation.encode().unwrap().as_slice()
    );
    drop(resumed);
    remove_package(&path);
}
