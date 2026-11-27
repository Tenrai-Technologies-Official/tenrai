use super::*;

const KEY: [u8; 32] = [53; 32];

fn previous(path: &std::path::Path) -> PathBuf {
    let mut name = path.file_name().unwrap().to_owned();
    name.push(".previous");
    path.with_file_name(name)
}

fn checkpoint(fixture: &Fixture) -> TrustedFinalizedCheckpoint {
    TrustedFinalizedCheckpoint::for_test(
        fixture.genesis.genesis_id(),
        fixture.genesis.finalized_head(),
    )
}

fn seeded(fixture: &Fixture, path: &PathBuf) {
    let mut stage = LocalMaskedBootstrapBundlePackageStaging::begin(
        path,
        KEY,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.metadata(),
    )
    .unwrap();
    for (descriptor, segment) in fixture.manifest.segments().iter().zip(&fixture.segments) {
        stage
            .write_segment(*descriptor, segment.bytes().to_vec())
            .unwrap();
    }
    stage.finish().unwrap();
}

fn retarget(
    fixture: &Fixture,
    path: &PathBuf,
    admit: &mut impl FnMut(SegmentDescriptor) -> std::io::Result<()>,
) -> Result<
    LocalMaskedBootstrapBundlePackageStagingOpen,
    crate::LocalMaskedBootstrapBundlePackageStagingError,
> {
    LocalMaskedBootstrapBundlePackageStaging::resume_or_begin_verified(
        path,
        KEY,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        checkpoint(fixture),
        fixture.metadata(),
        admit,
    )
}

fn incomplete(
    opened: LocalMaskedBootstrapBundlePackageStagingOpen,
) -> LocalMaskedBootstrapBundlePackageStaging {
    match opened {
        LocalMaskedBootstrapBundlePackageStagingOpen::Incomplete(stage) => stage,
        LocalMaskedBootstrapBundlePackageStagingOpen::Complete(_) => {
            panic!("changed descriptor must be downloaded")
        }
    }
}

fn stored_bytes(root: &std::path::Path) -> u64 {
    if !root.exists() {
        return 0;
    }
    std::fs::read_dir(root)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stored_bytes(&path)
            } else {
                std::fs::metadata(path).unwrap().len()
            }
        })
        .sum()
}

#[test]
fn a_new_trusted_target_reuses_exact_bytes_with_new_authenticated_masking() {
    let first = fixture();
    let next = fixture_with_segment_bytes(
        Some(SnapshotNamespace::PrivateNoteLog),
        b"new note suffix".to_vec(),
    );
    let path = package_path("retarget-reuse");
    seeded(&first, &path);
    let first_namespace = first
        .manifest
        .segments()
        .iter()
        .find(|descriptor| descriptor.namespace() != SnapshotNamespace::PrivateNoteLog)
        .unwrap()
        .namespace()
        .as_byte();
    let first_path = path.join(format!(
        "segments/{first_namespace:02x}-00000000.bin.masked"
    ));
    let old = std::fs::read(&first_path).unwrap();
    let mut reused = 0;
    let mut stage = incomplete(
        retarget(&next, &path, &mut |_| {
            reused += 1;
            Ok(())
        })
        .unwrap(),
    );
    assert_eq!(reused, first.segments.len() - 1);
    assert_eq!(stage.remaining_segments(), 1);
    assert!(!previous(&path).exists());
    assert_ne!(
        old,
        std::fs::read(first_path).unwrap(),
        "Q cannot keep P's AAD"
    );
    let descriptor = next
        .manifest
        .segment(SnapshotNamespace::PrivateNoteLog, 0)
        .unwrap();
    let bytes = next
        .segments
        .iter()
        .find(|segment| segment.namespace() == descriptor.namespace())
        .unwrap()
        .bytes()
        .to_vec();
    stage.write_segment(descriptor, bytes).unwrap();
    let package = stage.finish().unwrap();
    for descriptor in next.manifest.segments() {
        package.load_segment(*descriptor).unwrap();
    }
    remove_package(&path);
}

#[test]
fn interrupted_retarget_preserves_completed_segments_and_only_one_previous_tree() {
    let first = fixture();
    let next =
        fixture_with_segment_bytes(Some(SnapshotNamespace::PrivateNoteLog), b"next".to_vec());
    let path = package_path("retarget-restart");
    seeded(&first, &path);
    let initial = stored_bytes(&path);
    let mut writes = 0;
    assert!(
        retarget(&next, &path, &mut |_| {
            writes += 1;
            if writes == 3 {
                Err(std::io::Error::other("disk paused"))
            } else {
                Ok(())
            }
        })
        .is_err()
    );
    assert!(previous(&path).exists());
    // One replacement segment and bounded duplicate metadata, never a second full package.
    assert!(stored_bytes(&path) + stored_bytes(&previous(&path)) <= initial + 16 * 1024 * 1024);
    let mut reused = 0;
    let stage = incomplete(
        retarget(&next, &path, &mut |_| {
            reused += 1;
            Ok(())
        })
        .unwrap(),
    );
    assert_eq!(stage.remaining_segments(), 1);
    assert_eq!(reused, first.segments.len() - 3);
    assert!(!previous(&path).exists());
    drop(stage);
    remove_package(&path);
}

#[test]
fn an_untrusted_target_never_renames_or_discards_the_current_cache() {
    let first = fixture();
    let next =
        fixture_with_segment_bytes(Some(SnapshotNamespace::PrivateNoteLog), b"next".to_vec());
    let path = package_path("retarget-untrusted");
    seeded(&first, &path);
    let before = stored_bytes(&path);
    let wrong =
        TrustedFinalizedCheckpoint::for_test(Hash384([99; 48]), first.genesis.finalized_head());
    assert!(
        LocalMaskedBootstrapBundlePackageStaging::resume_or_begin_verified(
            &path,
            KEY,
            next.genesis,
            next.profile.into(),
            next.limits,
            wrong,
            next.metadata(),
            &mut |_| panic!("untrusted target cannot perform I/O")
        )
        .is_err()
    );
    assert_eq!(stored_bytes(&path), before);
    assert!(!previous(&path).exists());
    LocalMaskedBootstrapBundlePackage::load(
        &path,
        KEY,
        first.genesis,
        first.profile.into(),
        first.limits,
    )
    .unwrap();
    remove_package(&path);
}

#[test]
fn another_publication_finishes_an_interrupted_transition_before_reusing_its_bytes() {
    let first = fixture();
    let next =
        fixture_with_segment_bytes(Some(SnapshotNamespace::PrivateNoteLog), b"next".to_vec());
    let later =
        fixture_with_segment_bytes(Some(SnapshotNamespace::PrivateSpendLog), b"later".to_vec());
    let path = package_path("retarget-again");
    seeded(&first, &path);
    let mut writes = 0;
    assert!(
        retarget(&next, &path, &mut |_| {
            writes += 1;
            if writes == 2 {
                Err(std::io::Error::other("stopped"))
            } else {
                Ok(())
            }
        })
        .is_err()
    );
    let stage = incomplete(retarget(&later, &path, &mut |_| Ok(())).unwrap());
    assert!(!previous(&path).exists());
    assert!(!previous(&previous(&path)).exists());
    assert!(stage.remaining_segments() >= 1);
    drop(stage);
    remove_package(&path);
}

#[test]
fn a_corrupt_source_segment_is_not_reused_and_does_not_poison_other_progress() {
    let first = fixture();
    let next =
        fixture_with_segment_bytes(Some(SnapshotNamespace::PrivateNoteLog), b"next".to_vec());
    let path = package_path("retarget-corrupt");
    seeded(&first, &path);
    let namespace = SnapshotNamespace::PrivateRecordLog.as_byte();
    let source = path.join(format!("segments/{namespace:02x}-00000000.bin.masked"));
    let mut bytes = std::fs::read(&source).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    std::fs::write(source, bytes).unwrap();
    let stage = incomplete(retarget(&next, &path, &mut |_| Ok(())).unwrap());
    assert_eq!(
        stage.remaining_segments(),
        2,
        "corrupt payload is fetched again, never accepted by metadata alone"
    );
    drop(stage);
    remove_package(&path);
}

#[test]
fn a_foreign_previous_directory_is_never_deleted_or_overwritten() {
    let first = fixture();
    let next =
        fixture_with_segment_bytes(Some(SnapshotNamespace::PrivateNoteLog), b"next".to_vec());
    let path = package_path("retarget-foreign");
    seeded(&first, &path);
    let held = previous(&path);
    std::fs::create_dir(&held).unwrap();
    std::fs::write(held.join("operator-file"), b"keep").unwrap();
    assert!(retarget(&next, &path, &mut |_| Ok(())).is_err());
    assert_eq!(std::fs::read(held.join("operator-file")).unwrap(), b"keep");
    assert!(path.exists());
    remove_package(&path);
    remove_package(&held);
}
