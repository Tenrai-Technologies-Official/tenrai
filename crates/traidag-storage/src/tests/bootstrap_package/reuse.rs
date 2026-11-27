use super::*;
use crate::BootstrapBundlePackageWriter;

fn old_package(fixture: &Fixture, label: &str) -> (PathBuf, BootstrapBundlePackage) {
    let path = package_path(label);
    let package = BootstrapBundlePackage::write_new(
        &path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
        fixture.artifacts(),
    )
    .unwrap();
    (path, package)
}

fn descriptor(fixture: &Fixture) -> SegmentDescriptor {
    fixture
        .manifest
        .segments()
        .iter()
        .copied()
        .find(|descriptor| descriptor.namespace() == SnapshotNamespace::PrivateNoteLog)
        .unwrap()
}

#[test]
fn reused_recovery_files_survive_removal_of_the_earlier_package() {
    let fixture = fixture();
    let held = descriptor(&fixture);
    let (old_path, old) = old_package(&fixture, "private-recovery-reuse-old");
    let new_path = package_path("private-recovery-reuse-new");
    let mut writer = BootstrapBundlePackageWriter::begin(
        &new_path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
    )
    .unwrap();
    for segment in &fixture.segments {
        writer.write_segment_beside(segment, Some(&old)).unwrap();
    }
    let expected = old.load_segment(held).unwrap();
    let new = writer
        .finish(
            &fixture.manifest,
            &fixture.continuation,
            fixture.genesis.finalized_head(),
        )
        .unwrap();
    drop(old);
    remove_package(&old_path);
    assert_eq!(new.load_segment(held).unwrap(), expected);
    drop(new);
    let reopened = BootstrapBundlePackage::open(
        &new_path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
    )
    .unwrap();
    assert_eq!(reopened.load_segment(held).unwrap(), expected);
    remove_package(&new_path);
}

#[test]
fn unsupported_hard_links_fall_back_to_a_complete_copy() {
    let fixture = fixture();
    let held = descriptor(&fixture);
    let (old_path, old) = old_package(&fixture, "private-recovery-copy-old");
    let new_path = package_path("private-recovery-copy-new");
    let mut writer = BootstrapBundlePackageWriter::begin(
        &new_path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
    )
    .unwrap();
    for segment in &fixture.segments {
        writer
            .write_segment_beside_using(segment, Some(&old), |_, _| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "test filesystem",
                ))
            })
            .unwrap();
    }
    let expected = old.load_segment(held).unwrap();
    let new = writer
        .finish(
            &fixture.manifest,
            &fixture.continuation,
            fixture.genesis.finalized_head(),
        )
        .unwrap();
    remove_package(&old_path);
    assert_eq!(new.load_segment(held).unwrap(), expected);
    remove_package(&new_path);
}

#[test]
fn a_damaged_old_file_never_contaminates_the_new_snapshot() {
    let fixture = fixture();
    let held = descriptor(&fixture);
    let (old_path, old) = old_package(&fixture, "private-recovery-damaged-old");
    let file = old_path.join("segments").join(format!(
        "{:02x}-{:08x}.bin",
        held.namespace().as_byte(),
        held.index(),
    ));
    std::fs::write(&file, [0xff]).unwrap();
    let new_path = package_path("private-recovery-damaged-new");
    let mut writer = BootstrapBundlePackageWriter::begin(
        &new_path,
        fixture.genesis,
        fixture.profile.into(),
        fixture.limits,
    )
    .unwrap();
    for segment in &fixture.segments {
        writer.write_segment_beside(segment, Some(&old)).unwrap();
    }
    let new = writer
        .finish(
            &fixture.manifest,
            &fixture.continuation,
            fixture.genesis.finalized_head(),
        )
        .unwrap();
    let expected = fixture
        .segments
        .iter()
        .find(|segment| segment.namespace() == SnapshotNamespace::PrivateNoteLog)
        .unwrap();
    assert_eq!(new.load_segment(held).unwrap(), *expected);
    remove_package(&old_path);
    remove_package(&new_path);
}
