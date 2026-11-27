use super::*;

#[test]
fn static_package_requires_the_last_written_ready_marker() {
    let fixture = fixture();
    let path = package_path("not-ready");
    BootstrapBundlePackage::write_new(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.artifacts(),
    )
    .unwrap();
    std::fs::remove_file(path.join("ready.bin")).unwrap();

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

#[test]
fn static_package_rejects_extra_segment_entries() {
    let fixture = fixture();
    let path = package_path("extra-segment");
    BootstrapBundlePackage::write_new(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.artifacts(),
    )
    .unwrap();
    std::fs::write(path.join("segments").join("00-00000000.duplicate"), [1]).unwrap();

    assert!(matches!(
        BootstrapBundlePackage::load(
            &path,
            fixture.genesis,
            fixture.profile.into(),
            fixture.limits
        ),
        Err(BootstrapBundlePackageError::SegmentLayout)
    ));
    remove_package(&path);
}

#[test]
fn static_package_rejects_a_directory_in_place_of_a_segment() {
    let fixture = fixture();
    let path = package_path("segment-directory");
    BootstrapBundlePackage::write_new(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.artifacts(),
    )
    .unwrap();
    let segment = path.join("segments").join("00-00000000.bin");
    std::fs::remove_file(&segment).unwrap();
    std::fs::create_dir(&segment).unwrap();

    assert!(matches!(
        BootstrapBundlePackage::load(
            &path,
            fixture.genesis,
            fixture.profile.into(),
            fixture.limits
        ),
        Err(BootstrapBundlePackageError::NonRegularFile)
    ));
    remove_package(&path);
}

#[test]
#[cfg(any(unix, windows))]
fn static_package_rejects_a_segment_link_outside_its_root() {
    let fixture = fixture();
    let path = package_path("linked-segment");
    let outside = package_path("outside");
    BootstrapBundlePackage::write_new(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.artifacts(),
    )
    .unwrap();
    std::fs::write(&outside, [0]).unwrap();
    let segment = path.join("segments").join("00-00000000.bin");
    std::fs::remove_file(&segment).unwrap();
    if let Err(error) = create_file_link(&outside, &segment) {
        remove_package(&path);
        let _ = std::fs::remove_file(&outside);
        if error.kind() == std::io::ErrorKind::PermissionDenied {
            return;
        }
        panic!("test link creation failed: {error}");
    }

    assert!(matches!(
        BootstrapBundlePackage::load(
            &path,
            fixture.genesis,
            fixture.profile.into(),
            fixture.limits
        ),
        Err(BootstrapBundlePackageError::PathEscape)
    ));
    remove_package(&path);
    std::fs::remove_file(outside).unwrap();
}

#[test]
#[cfg(any(unix, windows))]
fn static_package_writer_never_follows_an_existing_root_link() {
    let fixture = fixture();
    let path = package_path("writer-link");
    let outside = package_path("writer-outside");
    std::fs::create_dir(&outside).unwrap();
    if let Err(error) = create_directory_link(&outside, &path) {
        let _ = std::fs::remove_dir(&outside);
        if error.kind() == std::io::ErrorKind::PermissionDenied {
            return;
        }
        panic!("test link creation failed: {error}");
    }

    assert!(matches!(
        BootstrapBundlePackage::write_new(
            &path,
            fixture.genesis,
            fixture.profile.into(),
            fixture.limits,
            fixture.artifacts(),
        ),
        Err(BootstrapBundlePackageError::PackageExists)
    ));
    assert!(!outside.join("format.bin").exists());

    remove_directory_link(&path).unwrap();
    std::fs::remove_dir_all(outside).unwrap();
}

#[test]
#[cfg(any(unix, windows))]
fn stale_stage_cleanup_never_follows_a_nested_link() {
    let stage = package_path("stale-stage-link");
    let outside = package_path("stale-stage-outside");
    let _ = std::fs::remove_dir_all(&stage);
    let _ = std::fs::remove_dir_all(&outside);
    std::fs::create_dir(&stage).unwrap();
    std::fs::create_dir(&outside).unwrap();
    let sentinel = outside.join("sentinel");
    std::fs::write(&sentinel, b"keep").unwrap();
    let link = stage.join("outside");
    if let Err(error) = create_directory_link(&outside, &link) {
        let _ = std::fs::remove_dir_all(&stage);
        let _ = std::fs::remove_dir_all(&outside);
        if error.kind() == std::io::ErrorKind::PermissionDenied {
            return;
        }
        panic!("test link creation failed: {error}");
    }

    BootstrapBundlePackageStaging::discard_stale(&stage).unwrap();
    assert!(!stage.exists());
    assert_eq!(std::fs::read(sentinel).unwrap(), b"keep");
    std::fs::remove_dir_all(outside).unwrap();
}

#[test]
#[cfg(any(unix, windows))]
fn stale_stage_cleanup_rejects_a_root_link() {
    let stage = package_path("stale-stage-root-link");
    let outside = package_path("stale-stage-root-outside");
    let _ = std::fs::remove_dir_all(&stage);
    let _ = std::fs::remove_dir_all(&outside);
    std::fs::create_dir(&outside).unwrap();
    let sentinel = outside.join("sentinel");
    std::fs::write(&sentinel, b"keep").unwrap();
    if let Err(error) = create_directory_link(&outside, &stage) {
        let _ = std::fs::remove_dir_all(&outside);
        if error.kind() == std::io::ErrorKind::PermissionDenied {
            return;
        }
        panic!("test link creation failed: {error}");
    }

    assert!(BootstrapBundlePackageStaging::discard_stale(&stage).is_err());
    assert_eq!(std::fs::read(sentinel).unwrap(), b"keep");
    remove_directory_link(&stage).unwrap();
    std::fs::remove_dir_all(outside).unwrap();
}

#[test]
fn static_package_rejects_an_oversized_continuation_before_decoding() {
    let fixture = fixture();
    let path = package_path("oversized-continuation");
    BootstrapBundlePackage::write_new(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.artifacts(),
    )
    .unwrap();
    std::fs::write(path.join("continuation.bin"), vec![0; 129]).unwrap();

    assert!(matches!(
        BootstrapBundlePackage::load(
            &path,
            fixture.genesis,
            fixture.profile.into(),
            fixture.limits
        ),
        Err(BootstrapBundlePackageError::ArtifactByteLimit)
    ));
    remove_package(&path);
}

#[test]
fn static_package_rejects_changed_segment_length() {
    let fixture = fixture();
    let path = package_path("segment-length");
    BootstrapBundlePackage::write_new(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.artifacts(),
    )
    .unwrap();
    std::fs::write(path.join("segments").join("00-00000000.bin"), [0, 1]).unwrap();

    assert!(matches!(
        BootstrapBundlePackage::load(
            &path,
            fixture.genesis,
            fixture.profile.into(),
            fixture.limits
        ),
        Err(BootstrapBundlePackageError::ArtifactByteLimit)
    ));
    remove_package(&path);
}

#[test]
fn loaded_package_rechecks_a_segment_before_serving_it() {
    let fixture = fixture();
    let path = package_path("changed-segment");
    let package = BootstrapBundlePackage::write_new(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.artifacts(),
    )
    .unwrap();
    let descriptor = fixture.manifest.segments()[0];
    std::fs::write(path.join("segments").join("00-00000000.bin"), [255]).unwrap();

    assert!(matches!(
        package.load_segment(descriptor),
        Err(BootstrapBundlePackageError::Segment(
            SnapshotSegmentError::CommitmentMismatch
        ))
    ));
    remove_package(&path);
}

#[test]
fn static_package_never_creates_a_directory_when_the_byte_budget_is_too_small() {
    let fixture = fixture();
    let path = package_path("budget");
    let limits = BootstrapBundlePackageLimits::new(
        fixture.limits.snapshot(),
        fixture.limits.continuation(),
        1,
    )
    .unwrap();

    assert!(matches!(
        BootstrapBundlePackage::write_new(
            &path,
            fixture.genesis,
            fixture.profile.into(),
            limits,
            fixture.artifacts(),
        ),
        Err(BootstrapBundlePackageError::TotalByteLimit)
    ));
    assert!(!path.exists());
}

#[test]
fn a_namespace_read_through_a_damaged_segment_names_the_damage() {
    use tenrai_traidag::{SnapshotFrame, SnapshotFrameKind, encode_segment_frames};

    let namespace = SnapshotNamespace::Utxo;
    let frames = (1_u8..=4)
        .map(|number| {
            SnapshotFrame::new(
                SnapshotFrameKind::StateNode,
                Hash384([number; 48]),
                vec![number; 9],
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let bytes = encode_segment_frames(namespace, &frames).unwrap();
    let fixture = fixture_with_segment_bytes(Some(namespace), bytes);
    let path = package_path("damaged-namespace");
    // Keep the files left by a failed write.
    remove_package(&path);
    let package = BootstrapBundlePackage::write_new(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.artifacts(),
    )
    .unwrap();
    let mut keys = Vec::new();
    package
        .visit_namespace_keys(namespace, |key| keys.push(key))
        .unwrap();
    assert_eq!(
        keys,
        frames.iter().map(SnapshotFrame::key).collect::<Vec<_>>()
    );
    let failed = std::sync::OnceLock::new();
    let mut nodes = package.namespace_nodes(namespace, &failed);
    let mut handed_out = Vec::new();
    while let Some((key, _)) = nodes() {
        handed_out.push(key);
    }
    assert_eq!(handed_out, keys);
    assert!(failed.get().is_none(), "a whole package names nothing");

    // Include a segment whose bytes cannot decode.
    let other = SnapshotNamespace::ALL
        .into_iter()
        .find(|other| *other != namespace)
        .unwrap();
    assert!(matches!(
        package.visit_namespace_keys(other, |_| {}),
        Err(BootstrapBundlePackageError::Frame(_))
    ));

    // Flip a bit to test the commitment independently of the frame length.
    let file = path
        .join("segments")
        .join(format!("{:02x}-00000000.bin", namespace.as_byte()));
    let mut bytes = std::fs::read(&file).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    std::fs::write(&file, bytes).unwrap();
    assert!(matches!(
        package.visit_namespace_keys(namespace, |_| {}),
        Err(BootstrapBundlePackageError::Segment(
            SnapshotSegmentError::CommitmentMismatch
        ))
    ));
    let failed = std::sync::OnceLock::new();
    let mut nodes = package.namespace_nodes(namespace, &failed);
    assert!(nodes().is_none());
    assert!(nodes().is_none(), "it stays ended");
    assert!(matches!(
        failed.get(),
        Some(BootstrapBundlePackageError::Segment(
            SnapshotSegmentError::CommitmentMismatch
        ))
    ));
    remove_package(&path);
}
