use super::*;

fn fixture_with_empty_segment(empty_namespace: Option<SnapshotNamespace>) -> Fixture {
    fixture_with_segment_bytes(empty_namespace, Vec::new())
}

#[test]
fn package_stops_streaming_when_the_visitor_rejects_a_segment() {
    let fixture = fixture();
    let path = package_path("stream-visitor-error");
    let package = BootstrapBundlePackage::write_new(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.artifacts(),
    )
    .unwrap();
    let mut visits = 0;

    assert!(
        package
            .visit_verified_segments(|_| -> Result<(), std::io::Error> {
                visits += 1;
                Err(std::io::Error::other("stop after the first segment"))
            })
            .is_err()
    );
    assert_eq!(visits, 1);
    remove_package(&path);
}

#[test]
fn package_streaming_rechecks_a_segment_before_visiting_it() {
    let fixture = fixture();
    let path = package_path("stream-changed-segment");
    let package = BootstrapBundlePackage::write_new(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.artifacts(),
    )
    .unwrap();
    std::fs::write(path.join("segments").join("00-00000000.bin"), [255]).unwrap();
    let mut visits = 0;

    assert!(
        package
            .visit_verified_segments(|_| -> Result<(), std::io::Error> {
                visits += 1;
                Ok(())
            })
            .is_err()
    );
    assert_eq!(visits, 0);
    remove_package(&path);
}

#[test]
fn package_sink_verification_binds_the_checkpoint_before_streaming() {
    let fixture = fixture();
    let path = package_path("sink-checkpoint");
    let package = BootstrapBundlePackage::write_new(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.artifacts(),
    )
    .unwrap();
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
        Err(BootstrapBundlePackageSinkVerificationError::Recovery(
            BootstrapRecoveryStreamError::Recovery(BootstrapRecoveryError::GenesisCheckpoint)
        ))
    ));
    remove_package(&path);
}

#[test]
fn package_rejects_the_prior_state_commitment_layout() {
    let fixture = fixture();
    let path = package_path("prior-layout");
    let package = BootstrapBundlePackage::write_new(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.artifacts(),
    )
    .unwrap();
    drop(package);
    std::fs::write(
        path.join(BOOTSTRAP_PACKAGE_FORMAT_FILE),
        1_u16.to_be_bytes(),
    )
    .unwrap();

    assert!(matches!(
        BootstrapBundlePackage::load(
            &path,
            fixture.genesis,
            fixture.profile.into(),
            fixture.limits
        ),
        Err(BootstrapBundlePackageError::Format)
    ));
    remove_package(&path);
}

#[test]
fn a_large_segment_is_read_in_exact_bounded_ranges() {
    const RANGE_BYTES: usize = 256 * 1024;

    let bytes = (0..(RANGE_BYTES * 2 + 17))
        .map(|index| index as u8)
        .collect::<Vec<_>>();
    let fixture = fixture_with_segment_bytes(Some(SnapshotNamespace::Utxo), bytes.clone());
    let path = package_path("segment-ranges");
    let package = BootstrapBundlePackage::write_new(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.artifacts(),
    )
    .unwrap();
    let descriptor = fixture
        .manifest
        .segments()
        .iter()
        .copied()
        .find(|descriptor| descriptor.namespace() == SnapshotNamespace::Utxo)
        .unwrap();

    assert_eq!(
        package
            .load_segment_range(descriptor, 0, RANGE_BYTES as u64)
            .unwrap(),
        bytes[..RANGE_BYTES].to_vec()
    );
    assert_eq!(
        package
            .load_segment_range(descriptor, RANGE_BYTES as u64, RANGE_BYTES as u64)
            .unwrap(),
        bytes[RANGE_BYTES..RANGE_BYTES * 2].to_vec()
    );
    assert_eq!(
        package
            .load_segment_range(descriptor, (RANGE_BYTES * 2) as u64, 17)
            .unwrap(),
        bytes[RANGE_BYTES * 2..].to_vec()
    );
    assert!(matches!(
        package.load_segment_range(descriptor, (RANGE_BYTES * 2 + 17) as u64, 1),
        Err(BootstrapBundlePackageError::ArtifactRange)
    ));
    remove_package(&path);
}

#[test]
fn staged_package_seals_only_after_every_checked_segment_arrives() {
    let fixture = fixture();
    let path = package_path("staged");
    let mut staging = BootstrapBundlePackageStaging::begin(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.metadata(),
    )
    .unwrap();

    assert_eq!(staging.remaining_segments(), fixture.segments.len());
    assert!(matches!(
        staging.finish(),
        Err(BootstrapBundlePackageStagingError::Incomplete { .. })
    ));
    for (descriptor, segment) in fixture
        .manifest
        .segments()
        .iter()
        .zip(&fixture.segments)
        .rev()
    {
        staging
            .write_segment(*descriptor, segment.bytes().to_vec())
            .unwrap();
    }
    let package = staging.finish().unwrap();

    assert_eq!(package.manifest(), &fixture.manifest);
    assert_eq!(package.load_segments().unwrap(), fixture.segments);
    remove_package(&path);
}

#[test]
fn staged_package_resumes_only_manifest_checked_segments() {
    let fixture = fixture();
    let path = package_path("resume");
    let first = fixture.manifest.segments()[0];
    let first_bytes = fixture.segments[0].bytes().to_vec();

    let mut staging = BootstrapBundlePackageStaging::begin(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.metadata(),
    )
    .unwrap();
    staging.write_segment(first, first_bytes).unwrap();
    drop(staging);

    let mut staging = match BootstrapBundlePackageStaging::resume_or_begin(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.metadata(),
    )
    .unwrap()
    {
        BootstrapBundlePackageStagingOpen::Incomplete(staging) => staging,
        BootstrapBundlePackageStagingOpen::Complete(_) => panic!("partial package sealed early"),
    };
    assert_eq!(staging.remaining_segments(), fixture.segments.len() - 1);
    assert!(!staging.expects_segment(first));
    for (descriptor, segment) in fixture.manifest.segments().iter().zip(&fixture.segments) {
        if staging.expects_segment(*descriptor) {
            staging
                .write_segment(*descriptor, segment.bytes().to_vec())
                .unwrap();
        }
    }
    let package = staging.finish().unwrap();
    assert_eq!(package.load_segments().unwrap(), fixture.segments);
    remove_package(&path);
}

#[test]
fn staged_package_rechecks_bytes_before_resuming() {
    let fixture = fixture();
    let path = package_path("resume-corrupt");
    let first = fixture.manifest.segments()[0];
    let mut staging = BootstrapBundlePackageStaging::begin(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.metadata(),
    )
    .unwrap();
    staging
        .write_segment(first, fixture.segments[0].bytes().to_vec())
        .unwrap();
    drop(staging);
    let segment = path.join("segments").join(format!(
        "{:02x}-{:08x}.bin",
        first.namespace().as_byte(),
        first.index()
    ));
    let mut corrupt = fixture.segments[0].bytes().to_vec();
    corrupt[0] ^= 0x80;
    std::fs::write(segment, corrupt).unwrap();

    let staging = match BootstrapBundlePackageStaging::resume_or_begin(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.metadata(),
    )
    .unwrap()
    {
        BootstrapBundlePackageStagingOpen::Incomplete(staging) => staging,
        BootstrapBundlePackageStagingOpen::Complete(_) => panic!("corrupt package sealed early"),
    };
    assert_eq!(staging.remaining_segments(), fixture.segments.len());
    remove_package(&path);
}

#[test]
fn staging_checks_the_complete_budget_before_creating_its_root() {
    let fixture = fixture();
    let path = package_path("staging-preflight");
    let limits = BootstrapBundlePackageLimits::new(
        fixture.limits.snapshot(),
        fixture.limits.continuation(),
        1,
    )
    .unwrap();

    let result = BootstrapBundlePackageStaging::begin(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        limits,
        fixture.metadata(),
    );

    assert!(matches!(
        result,
        Err(BootstrapBundlePackageStagingError::Package(
            BootstrapBundlePackageError::TotalByteLimit
        ))
    ));
    assert!(!path.exists());
}

#[test]
fn a_local_staging_write_failure_aborts_that_attempt() {
    let fixture = fixture();
    let path = package_path("staging-write-failure");
    let mut staging = BootstrapBundlePackageStaging::begin(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.metadata(),
    )
    .unwrap();
    let descriptor = fixture.manifest.segments()[0];
    let segment = fixture.segments[0].clone();

    std::fs::remove_dir_all(staging.root()).unwrap();
    assert!(matches!(
        staging.write_segment(descriptor, segment.clone().into_bytes()),
        Err(BootstrapBundlePackageStagingError::Package(
            BootstrapBundlePackageError::Io(_)
        ))
    ));
    assert!(matches!(
        staging.write_segment(descriptor, segment.into_bytes()),
        Err(BootstrapBundlePackageStagingError::Aborted)
    ));
}

#[test]
fn staging_metadata_failure_removes_the_fresh_root_for_a_retry() {
    let fixture = fixture();
    let path = package_path("staging-metadata-failure");

    let result = BootstrapBundlePackageStaging::begin_with_metadata_writer_for_test(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.metadata(),
        |root, _, _| {
            std::fs::write(root.join("format.bin"), b"partial")?;
            Err(BootstrapBundlePackageError::Io(std::io::Error::other(
                "injected metadata write failure",
            )))
        },
    );

    assert!(matches!(
        result,
        Err(BootstrapBundlePackageStagingError::Package(
            BootstrapBundlePackageError::Io(_)
        ))
    ));
    assert!(!path.exists());

    let staging = BootstrapBundlePackageStaging::begin(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.metadata(),
    )
    .unwrap();
    drop(staging);
    remove_package(&path);
}

#[test]
fn staged_package_preserves_a_zero_byte_snapshot_segment() {
    let fixture = fixture_with_empty_segment(Some(SnapshotNamespace::Utxo));
    let path = package_path("staged-empty-segment");
    let mut staging = BootstrapBundlePackageStaging::begin(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.metadata(),
    )
    .unwrap();

    for (descriptor, segment) in fixture.manifest.segments().iter().zip(&fixture.segments) {
        staging
            .write_segment(*descriptor, segment.bytes().to_vec())
            .unwrap();
    }
    let package = staging.finish().unwrap();
    let zero_byte_descriptor = fixture
        .manifest
        .segments()
        .iter()
        .copied()
        .find(|descriptor| descriptor.namespace() == SnapshotNamespace::Utxo)
        .unwrap();

    assert!(
        package
            .load_segment(zero_byte_descriptor)
            .unwrap()
            .bytes()
            .is_empty()
    );
    let reopened = BootstrapBundlePackage::load(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
    )
    .unwrap();
    assert!(
        reopened
            .load_segment(zero_byte_descriptor)
            .unwrap()
            .bytes()
            .is_empty()
    );
    remove_package(&path);
}

#[test]
fn staged_package_rejects_a_repeated_segment() {
    let fixture = fixture();
    let path = package_path("staged-duplicate");
    let mut staging = BootstrapBundlePackageStaging::begin(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.metadata(),
    )
    .unwrap();
    let descriptor = fixture.manifest.segments()[0];
    let bytes = fixture.segments[0].bytes().to_vec();

    staging.write_segment(descriptor, bytes.clone()).unwrap();
    assert!(matches!(
        staging.write_segment(descriptor, bytes),
        Err(BootstrapBundlePackageStagingError::DuplicateSegment)
    ));
    remove_package(&path);
}

#[test]
fn static_package_rejects_unexpected_files() {
    let fixture = fixture();
    let path = package_path("unexpected");
    BootstrapBundlePackage::write_new(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.artifacts(),
    )
    .unwrap();
    std::fs::write(path.join("extra.bin"), [1]).unwrap();

    assert!(matches!(
        BootstrapBundlePackage::load(
            &path,
            fixture.genesis,
            fixture.profile.into(),
            fixture.limits
        ),
        Err(BootstrapBundlePackageError::UnexpectedEntry)
    ));
    remove_package(&path);
}

#[test]
fn static_package_rejects_missing_required_artifacts() {
    let fixture = fixture();
    let path = package_path("missing");
    BootstrapBundlePackage::write_new(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.artifacts(),
    )
    .unwrap();
    std::fs::remove_file(path.join("continuation.bin")).unwrap();

    assert!(matches!(
        BootstrapBundlePackage::load(
            &path,
            fixture.genesis,
            fixture.profile.into(),
            fixture.limits
        ),
        Err(BootstrapBundlePackageError::MissingArtifact)
    ));
    remove_package(&path);
}
