use super::*;
use crate::rocks::test_support::{remove_test_directory, test_directory};

#[test]
fn an_authenticated_completion_survives_missing_predecessor_metadata() {
    let root = test_directory("bootstrap-reuse-gc-partial");
    fs::create_dir_all(root.join(BOOTSTRAP_PACKAGE_SEGMENTS_DIRECTORY)).unwrap();
    fs::write(
        root.join(LOCAL_MASK_MODE_FILE),
        b"left after interrupted cleanup",
    )
    .unwrap();
    let key = LocalMaskKey::new([73; 32]);
    let marker = key.mask().frame(CONTEXT, COMPLETE).unwrap();
    write_new_file(&root, &root.join(MARKER), &marker).unwrap();
    assert!(resume_cleanup(&root, &key).unwrap());
    assert!(!root.exists());
}

#[test]
fn an_unverified_completion_never_authorizes_predecessor_deletion() {
    let root = test_directory("bootstrap-reuse-gc-wrong-key");
    fs::create_dir_all(&root).unwrap();
    let key = LocalMaskKey::new([73; 32]);
    let marker = key.mask().frame(CONTEXT, COMPLETE).unwrap();
    write_new_file(&root, &root.join(MARKER), &marker).unwrap();
    fs::write(root.join(LOCAL_MASK_MODE_FILE), b"keep").unwrap();
    assert!(resume_cleanup(&root, &LocalMaskKey::new([74; 32])).is_err());
    assert_eq!(fs::read(root.join(LOCAL_MASK_MODE_FILE)).unwrap(), b"keep");
    remove_test_directory(root);
}

#[test]
fn a_crash_during_completion_write_keeps_owned_metadata_resumable() {
    let root = test_directory("bootstrap-reuse-gc-temporary");
    fs::create_dir_all(&root).unwrap();
    let key = LocalMaskKey::new([73; 32]);
    let mut owner = LOCAL_MASK_OWNER_MAGIC.to_vec();
    owner.push(LOCAL_MASK_OWNER_VERSION);
    let owner = key.mask().frame(LOCAL_MASK_OWNER_CONTEXT, &owner).unwrap();
    write_new_file(&root, &root.join(LOCAL_MASK_OWNER_FILE), &owner).unwrap();
    fs::write(root.join(TEMPORARY), b"partial completion frame").unwrap();
    fs::write(root.join(LOCAL_MASK_MODE_FILE), b"keep old metadata").unwrap();
    assert!(!resume_cleanup(&root, &key).unwrap());
    assert!(!root.join(TEMPORARY).exists());
    assert_eq!(
        fs::read(root.join(LOCAL_MASK_MODE_FILE)).unwrap(),
        b"keep old metadata"
    );
    remove_test_directory(root);
}

#[test]
fn a_crash_between_final_unlink_and_directory_removal_leaves_only_an_empty_directory() {
    let root = test_directory("bootstrap-reuse-gc-empty");
    fs::create_dir_all(&root).unwrap();
    assert!(resume_cleanup(&root, &LocalMaskKey::new([73; 32])).unwrap());
    assert!(!root.exists());
}
