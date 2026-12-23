use super::*;

fn stage_local_masked_package(
    fixture: &Fixture,
    path: &PathBuf,
    key: [u8; 32],
) -> LocalMaskedBootstrapBundlePackage {
    let mut staging = LocalMaskedBootstrapBundlePackageStaging::begin(
        path,
        key,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.metadata(),
    )
    .unwrap();
    for segment in &fixture.segments {
        let descriptor = fixture
            .manifest
            .segments()
            .iter()
            .copied()
            .find(|descriptor| {
                descriptor.namespace() == segment.namespace()
                    && descriptor.index() == segment.index()
            })
            .unwrap();
        staging
            .write_segment(descriptor, segment.bytes().to_vec())
            .unwrap();
    }
    staging.finish().unwrap()
}

fn local_masked_package_bytes(path: &PathBuf) -> u64 {
    std::fs::read_dir(path)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .map(|path| {
            let metadata = std::fs::metadata(&path).unwrap();
            if metadata.is_dir() {
                std::fs::read_dir(path)
                    .unwrap()
                    .map(|entry| entry.unwrap().metadata().unwrap().len())
                    .sum()
            } else {
                metadata.len()
            }
        })
        .sum()
}

fn local_masked_tree_contains(path: &std::path::Path, needle: &[u8]) -> bool {
    assert!(!needle.is_empty());
    let metadata = std::fs::symlink_metadata(path).unwrap();
    if metadata.is_dir() {
        return std::fs::read_dir(path)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .any(|entry| local_masked_tree_contains(&entry, needle));
    }
    metadata.is_file()
        && std::fs::read(path)
            .unwrap()
            .windows(needle.len())
            .any(|window| window == needle)
}

#[test]
fn static_package_round_trips_typed_and_raw_artifacts() {
    let fixture = fixture();
    let path = package_path("round-trip");
    let package = BootstrapBundlePackage::write_new(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.artifacts(),
    )
    .unwrap();

    assert_eq!(package.manifest(), &fixture.manifest);
    assert_eq!(package.continuation(), &fixture.continuation);
    assert_eq!(package.load_segments().unwrap(), fixture.segments);
    assert_eq!(
        package.manifest_bytes(),
        fixture.manifest.encode().as_slice()
    );
    assert_eq!(
        package
            .continuation_bytes()
            .range(0, package.continuation_bytes().len())
            .unwrap()
            .as_slice(),
        fixture.continuation.encode().unwrap().as_slice()
    );

    let reopened = BootstrapBundlePackage::load(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
    )
    .unwrap();
    assert_eq!(
        reopened.manifest_commitment(),
        fixture.manifest.commitment()
    );
    remove_package(&path);
}

#[test]
fn local_masked_cache_hides_physical_artifacts_and_round_trips() {
    let marker = b"TENRAI_LOCAL_MASK_TEST_MARKER_2026".to_vec();
    let fixture = fixture_with_segment_bytes(Some(SnapshotNamespace::Utxo), marker.clone());
    let path = package_path("local-masked-round-trip");
    let key = [41; 32];
    let package = stage_local_masked_package(&fixture, &path, key);

    assert!(!local_masked_tree_contains(&path, &marker));
    assert_eq!(package.continuation(), &fixture.continuation);
    let descriptor = fixture
        .manifest
        .segments()
        .iter()
        .copied()
        .find(|descriptor| descriptor.namespace() == SnapshotNamespace::Utxo)
        .unwrap();

    assert_eq!(package.load_segments().unwrap(), fixture.segments);
    assert_eq!(
        package
            .load_segment_range(descriptor, 0, u64::try_from(marker.len()).unwrap())
            .unwrap(),
        marker
    );
    let resumed = match LocalMaskedBootstrapBundlePackageStaging::resume_or_begin(
        &path,
        key,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.metadata(),
    )
    .unwrap()
    {
        LocalMaskedBootstrapBundlePackageStagingOpen::Complete(package) => package,
        LocalMaskedBootstrapBundlePackageStagingOpen::Incomplete(_) => {
            panic!("complete local cache reopened as incomplete")
        }
    };
    assert_eq!(resumed.load_segments().unwrap(), fixture.segments);
    let reopened = LocalMaskedBootstrapBundlePackage::load(
        &path,
        key,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
    )
    .unwrap();
    assert_eq!(reopened.load_segments().unwrap(), fixture.segments);
    remove_package(&path);
}

#[test]
fn local_masked_package_binds_the_checkpoint_before_streaming() {
    let fixture = fixture();
    let path = package_path("local-masked-sink-checkpoint");
    let package = stage_local_masked_package(&fixture, &path, [51; 32]);
    let limits = SnapshotSemanticLimits::new(
        SnapshotStateNodeLimits::new(16, 16 * 1024).unwrap(),
        16 * 1024,
        16,
        16,
    )
    .unwrap();
    let sink = SnapshotStateNodes::empty(limits.state_nodes());
    let checkpoint =
        TrustedFinalizedCheckpoint::for_test(Hash384([99; 48]), fixture.genesis.finalized_head());

    assert!(matches!(
        package.verify_into_sink(checkpoint, &[], limits, sink),
        Err(
            LocalMaskedBootstrapBundlePackageSinkVerificationError::Recovery(
                BootstrapRecoveryStreamError::Recovery(BootstrapRecoveryError::GenesisCheckpoint)
            )
        )
    ));
    remove_package(&path);
}

#[test]
fn local_masked_cache_accounts_for_framing_and_atomic_publish_space() {
    let fixture = fixture();
    let path = package_path("local-masked-reservation");
    let key = [40; 32];
    let mut staging = LocalMaskedBootstrapBundlePackageStaging::begin(
        &path,
        key,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.metadata(),
    )
    .unwrap();
    let reservation = staging.physical_reservation_bytes();
    for segment in &fixture.segments {
        let descriptor = fixture
            .manifest
            .segments()
            .iter()
            .copied()
            .find(|descriptor| {
                descriptor.namespace() == segment.namespace()
                    && descriptor.index() == segment.index()
            })
            .unwrap();
        staging
            .write_segment(descriptor, segment.bytes().to_vec())
            .unwrap();
    }
    let package = staging.finish().unwrap();
    assert_eq!(package.physical_bytes(), local_masked_package_bytes(&path));
    assert!(package.physical_bytes() > package.total_bytes());
    assert!(reservation > package.physical_bytes());
    remove_package(&path);
}

#[test]
fn local_masked_cache_rejects_tampered_missing_and_plain_layouts() {
    let fixture = fixture();
    let path = package_path("local-masked-tamper");
    let key = [42; 32];
    let package = stage_local_masked_package(&fixture, &path, key);
    let descriptor = fixture.manifest.segments()[0];
    assert!(matches!(
        LocalMaskedBootstrapBundlePackage::load(
            &path,
            [43; 32],
            fixture.genesis,
            fixture.profile.into(),
            fixture.limits,
        ),
        Err(LocalMaskedBootstrapBundlePackageError::Authentication)
    ));
    let segment_path = path.join("segments").join(format!(
        "{:02x}-{:08x}.bin.masked",
        descriptor.namespace().as_byte(),
        descriptor.index()
    ));
    let mut bytes = std::fs::read(&segment_path).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    std::fs::write(&segment_path, bytes).unwrap();
    assert!(matches!(
        package.load_segment(descriptor),
        Err(LocalMaskedBootstrapBundlePackageError::Authentication)
    ));
    remove_package(&path);

    let missing_mode_path = package_path("local-masked-missing-mode");
    let _package = stage_local_masked_package(&fixture, &missing_mode_path, key);
    std::fs::remove_file(missing_mode_path.join("local-mask-mode.bin")).unwrap();
    assert!(matches!(
        LocalMaskedBootstrapBundlePackage::load(
            &missing_mode_path,
            key,
            fixture.genesis,
            fixture.profile.into(),
            fixture.limits,
        ),
        Err(LocalMaskedBootstrapBundlePackageError::Mode)
    ));
    remove_package(&missing_mode_path);

    let invalid_mode_path = package_path("local-masked-invalid-mode");
    let _package = stage_local_masked_package(&fixture, &invalid_mode_path, key);
    std::fs::write(
        invalid_mode_path.join("local-mask-mode.bin"),
        b"invalid-local-mask-mode",
    )
    .unwrap();
    assert!(matches!(
        LocalMaskedBootstrapBundlePackage::load(
            &invalid_mode_path,
            key,
            fixture.genesis,
            fixture.profile.into(),
            fixture.limits,
        ),
        Err(LocalMaskedBootstrapBundlePackageError::Mode)
    ));
    remove_package(&invalid_mode_path);

    let plain_path = package_path("local-masked-plain-layout");
    BootstrapBundlePackageStaging::begin(
        &plain_path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.metadata(),
    )
    .unwrap();
    assert!(matches!(
        LocalMaskedBootstrapBundlePackage::load(
            &plain_path,
            key,
            fixture.genesis,
            fixture.profile.into(),
            fixture.limits,
        ),
        Err(LocalMaskedBootstrapBundlePackageError::Mode)
    ));
    remove_package(&plain_path);
}

#[test]
fn local_masked_cache_rejects_a_same_length_segment_swap() {
    let fixture = fixture();
    let path = package_path("local-masked-segment-swap");
    let key = [44; 32];
    let package = stage_local_masked_package(&fixture, &path, key);
    let first = fixture.manifest.segments()[0];
    let second = fixture.manifest.segments()[1];
    let first_path = path.join("segments").join(format!(
        "{:02x}-{:08x}.bin.masked",
        first.namespace().as_byte(),
        first.index()
    ));
    let second_path = path.join("segments").join(format!(
        "{:02x}-{:08x}.bin.masked",
        second.namespace().as_byte(),
        second.index()
    ));
    let first_bytes = std::fs::read(&first_path).unwrap();
    let second_bytes = std::fs::read(&second_path).unwrap();
    assert_eq!(first_bytes.len(), second_bytes.len());
    std::fs::write(&first_path, second_bytes).unwrap();
    std::fs::write(&second_path, first_bytes).unwrap();

    assert!(matches!(
        package.load_segment(first),
        Err(LocalMaskedBootstrapBundlePackageError::Authentication)
    ));
    remove_package(&path);
}

#[test]
fn local_masked_cache_never_deletes_an_owned_stage_with_a_wrong_key() {
    let fixture = fixture();
    let path = package_path("local-masked-wrong-resume-key");
    let key = [45; 32];
    let mut staging = LocalMaskedBootstrapBundlePackageStaging::begin(
        &path,
        key,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.metadata(),
    )
    .unwrap();
    let descriptor = fixture.manifest.segments()[0];
    staging
        .write_segment(descriptor, fixture.segments[0].bytes().to_vec())
        .unwrap();
    drop(staging);

    assert!(
        LocalMaskedBootstrapBundlePackageStaging::resume_or_begin(
            &path,
            [46; 32],
            fixture.genesis,
            fixture.profile.into(),
            fixture.limits,
            fixture.metadata(),
        )
        .is_err()
    );
    assert!(path.join("local-mask-owner.bin").is_file());
    assert!(
        path.join("segments")
            .join(format!(
                "{:02x}-{:08x}.bin.masked",
                descriptor.namespace().as_byte(),
                descriptor.index()
            ))
            .is_file()
    );
    remove_package(&path);
}

#[test]
fn local_masked_cache_restarts_an_owned_truncated_stage() {
    let fixture = fixture();
    let path = package_path("local-masked-truncated-stage");
    let key = [47; 32];
    let mut staging = LocalMaskedBootstrapBundlePackageStaging::begin(
        &path,
        key,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.metadata(),
    )
    .unwrap();
    let descriptor = fixture.manifest.segments()[0];
    staging
        .write_segment(descriptor, fixture.segments[0].bytes().to_vec())
        .unwrap();
    drop(staging);

    let segment_path = path.join("segments").join(format!(
        "{:02x}-{:08x}.bin.masked",
        descriptor.namespace().as_byte(),
        descriptor.index()
    ));
    let mut frame = std::fs::read(&segment_path).unwrap();
    frame.pop();
    std::fs::write(segment_path, frame).unwrap();

    let mut staging = match LocalMaskedBootstrapBundlePackageStaging::resume_or_begin(
        &path,
        key,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.metadata(),
    )
    .unwrap()
    {
        LocalMaskedBootstrapBundlePackageStagingOpen::Incomplete(staging) => staging,
        LocalMaskedBootstrapBundlePackageStagingOpen::Complete(_) => {
            panic!("corrupt local cache reopened as complete")
        }
    };
    assert_eq!(staging.remaining_segments(), fixture.segments.len());
    for (descriptor, segment) in fixture.manifest.segments().iter().zip(&fixture.segments) {
        staging
            .write_segment(*descriptor, segment.bytes().to_vec())
            .unwrap();
    }
    assert_eq!(
        staging.finish().unwrap().load_segments().unwrap(),
        fixture.segments
    );
    remove_package(&path);
}

#[test]
fn local_masked_cache_restarts_an_owned_stage_without_its_mode_record() {
    let fixture = fixture();
    let path = package_path("local-masked-missing-mode-resume");
    let key = [48; 32];
    let package = stage_local_masked_package(&fixture, &path, key);
    drop(package);
    std::fs::remove_file(path.join("local-mask-mode.bin")).unwrap();

    let staging = match LocalMaskedBootstrapBundlePackageStaging::resume_or_begin(
        &path,
        key,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.metadata(),
    )
    .unwrap()
    {
        LocalMaskedBootstrapBundlePackageStagingOpen::Incomplete(staging) => staging,
        LocalMaskedBootstrapBundlePackageStagingOpen::Complete(_) => {
            panic!("cache without a mode record reopened as complete")
        }
    };
    assert_eq!(staging.remaining_segments(), fixture.segments.len());
    drop(staging);
    remove_package(&path);
}

#[test]
fn local_masked_cache_never_resets_a_portable_package() {
    let fixture = fixture();
    let path = package_path("local-masked-portable-resume");
    let key = [49; 32];
    BootstrapBundlePackageStaging::begin(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.metadata(),
    )
    .unwrap();

    assert!(
        LocalMaskedBootstrapBundlePackageStaging::resume_or_begin(
            &path,
            key,
            fixture.genesis,
            fixture.profile.into(),
            fixture.limits,
            fixture.metadata(),
        )
        .is_err()
    );
    assert!(path.join(BOOTSTRAP_PACKAGE_FORMAT_FILE).exists());
    remove_package(&path);
}

#[test]
#[cfg(any(unix, windows))]
fn local_masked_cache_never_resets_a_root_link() {
    let fixture = fixture();
    let path = package_path("local-masked-root-link");
    let outside = package_path("local-masked-root-link-outside");
    std::fs::create_dir(&outside).unwrap();
    let sentinel = outside.join("sentinel");
    std::fs::write(&sentinel, b"keep").unwrap();
    if let Err(error) = create_directory_link(&outside, &path) {
        let _ = std::fs::remove_dir_all(&outside);
        if error.kind() == std::io::ErrorKind::PermissionDenied {
            return;
        }
        panic!("test link creation failed: {error}");
    }

    assert!(
        LocalMaskedBootstrapBundlePackageStaging::resume_or_begin(
            &path,
            [50; 32],
            fixture.genesis,
            fixture.profile.into(),
            fixture.limits,
            fixture.metadata(),
        )
        .is_err()
    );
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"keep");
    remove_directory_link(&path).unwrap();
    std::fs::remove_dir_all(outside).unwrap();
}

#[test]
fn package_visits_verified_segments_in_manifest_order() {
    let fixture = fixture();
    let path = package_path("stream-verified-segments");
    let package = BootstrapBundlePackage::write_new(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.artifacts(),
    )
    .unwrap();
    let mut seen = Vec::new();

    package
        .visit_verified_segments(|segment| -> Result<(), std::io::Error> {
            seen.push((segment.namespace(), segment.index(), segment.commitment()));
            Ok(())
        })
        .unwrap();

    let expected = fixture
        .segments
        .iter()
        .map(|segment| (segment.namespace(), segment.index(), segment.commitment()))
        .collect::<Vec<_>>();
    assert_eq!(seen, expected);
    remove_package(&path);
}

#[test]
fn downloaded_cuts_survive_masked_staging_and_reopen() {
    round_trip_large_cuts(33);
}

#[test]
#[ignore = "writes a GiB of synthetic certificates"]
fn continuation_crosses_the_legacy_gib_boundary() {
    round_trip_large_cuts(1025);
}

fn round_trip_large_cuts(count: u32) {
    use crate::{BootstrapMetadataReservation, ContinuationBlob, ContinuationDownload};
    use std::io::{Seek, SeekFrom, Write};
    let f = fixture();
    let unit = 1024usize * 1024;
    let size = 6 + count as u64 * (unit as u64 + 57);
    let limits = BootstrapBundlePackageLimits::new(
        f.limits.snapshot(),
        BootstrapContinuationLimits::new(count, 48, unit, size).unwrap(),
        size + 1024 * 1024,
    )
    .unwrap();
    let path = package_path(&format!("stream-{count}-{}", std::process::id()));
    let dir = path.parent().unwrap();
    let key = [0x35; 32];
    let mut download = ContinuationDownload::new(dir, size as usize).unwrap();
    download.append(&2u16.to_be_bytes()).unwrap();
    download.append(&count.to_be_bytes()).unwrap();
    for index in 0..count {
        let mut id = [0; 48];
        id[..4].copy_from_slice(&index.to_be_bytes());
        download
            .append(&[BootstrapContinuationRecordKind::CertifiedCut.as_byte()])
            .unwrap();
        download.append(&48u32.to_be_bytes()).unwrap();
        download.append(&id).unwrap();
        download.append(&(unit as u32).to_be_bytes()).unwrap();
        let value = vec![index as u8; unit];
        download.append(&value[..73]).unwrap();
        download.append(&value[73..]).unwrap();
    }
    let bytes = download.finish().unwrap();
    assert_eq!(bytes.len() as u64, size);
    assert!(bytes.charge() < size);
    assert!(bytes.range(size - 1, 2).is_err());
    let admission = BootstrapMetadataReservation::try_reserve(
        ContinuationBlob::memory_budget(size) + 1024 * 1024,
    )
    .unwrap();
    let metadata =
        BootstrapBundlePackageMetadata::admitted(f.manifest.encode(), bytes, admission).unwrap();
    let mut stage = LocalMaskedBootstrapBundlePackageStaging::begin(
        &path,
        key,
        f.genesis,
        f.profile.into(),
        limits,
        metadata,
    )
    .unwrap();
    for segment in &f.segments {
        let d = f
            .manifest
            .segment(segment.namespace(), segment.index())
            .unwrap();
        stage.write_segment(d, segment.bytes().to_vec()).unwrap();
    }
    let package = stage.finish().unwrap();
    let records = package.continuation().records();
    assert_eq!(records.len(), count as usize);
    assert!(records.iter().all(|r| r.is_stored()));
    assert_eq!(
        package.continuation().resident_bytes(),
        6 + 57 * count as u64
    );
    for i in [0, count / 2, count - 1] {
        assert_eq!(
            records[i as usize].value().unwrap().as_ref(),
            vec![i as u8; unit]
        );
    }
    assert_eq!(package.physical_bytes(), local_masked_package_bytes(&path));
    let stored = path.join("continuation.bin.masked");
    let file_size = std::fs::metadata(&stored).unwrap().len();
    assert_eq!(file_size, size + 41 * size.div_ceil(1 << 30));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(&stored)
        .unwrap();
    file.seek(SeekFrom::Start(150)).unwrap();
    file.write_all(&[0x55; 16]).unwrap();
    file.sync_all().unwrap();
    drop(file);
    assert!(records[0].value().is_err());
    drop(package);
    assert!(
        LocalMaskedBootstrapBundlePackage::load(&path, key, f.genesis, f.profile.into(), limits)
            .is_err()
    );
    remove_package(&path);
}

#[test]
fn interrupted_continuation_drops_scratch_without_publishing() {
    use crate::{ContinuationBlob, ContinuationDownload};
    let path = package_path(&format!("interrupt-{}", std::process::id()));
    std::fs::create_dir(&path).unwrap();
    let mut sink =
        ContinuationDownload::new(&path, ContinuationBlob::MEMORY_LIMIT as usize + 1).unwrap();
    sink.append(&vec![1; 300_000]).unwrap();
    assert!(sink.finish().is_err());
    assert_eq!(std::fs::read_dir(&path).unwrap().count(), 0);
    std::fs::remove_dir(path).unwrap();
}
