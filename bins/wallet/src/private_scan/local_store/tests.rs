use super::*;
use std::time::{SystemTime, UNIX_EPOCH};

fn test_root() -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "tenrai-private-pages-test-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ));
    fs::create_dir(&root).unwrap();
    root
}

fn remove_test_root(root: PathBuf) {
    let canonical = fs::canonicalize(&root).unwrap();
    let temp = fs::canonicalize(std::env::temp_dir()).unwrap();
    assert!(canonical.starts_with(&temp) && canonical != temp);
    assert!(
        root.file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("tenrai-private-pages-test-")
    );
    fs::remove_dir_all(canonical).unwrap();
}

#[test]
fn scratch_is_account_locked_private_bounded_and_cleaned_on_restart() {
    let root = test_root();
    let path = root.join("state.scan.local");
    let generation = Hash384([7; 48]);
    let page = Tsp2LocalScanPage {
        order: Tsp2LocalScanOrder::Nullifier,
        pass: 0,
        index: 0,
    };
    let mut store = LocalStore::open(&path).unwrap();
    assert!(
        LocalStore::open(&path).is_err(),
        "another owner cannot remove active scratch"
    );
    store.write(generation, page, &[9; 64]).unwrap();
    assert_eq!(store.read(generation, page).unwrap(), [9; 64]);
    assert!(
        store
            .write(
                generation,
                page,
                &vec![0; TSP2_LOCAL_SCAN_MAX_SEALED_PAGE + 1]
            )
            .is_err()
    );
    let file = tenrai_platform::open_private_read_file(
        &store.generation(generation).join("1-0").join("0"),
    )
    .unwrap();
    tenrai_platform::validate_private_file(&file).unwrap();
    drop(file);

    let interrupted = path.join(format!("{}.publish", "a".repeat(96)));
    fs::create_dir(&interrupted).unwrap();
    store.retain(None).unwrap();
    drop(store);
    assert!(!path.join(hex::encode(generation.as_bytes())).exists());
    assert!(!interrupted.exists());
    let store = LocalStore::open(&path).unwrap();
    assert!(store.read(generation, page).is_err());
    drop(store);
    remove_test_root(root);
}

#[test]
fn completed_sort_passes_release_only_obsolete_generation_pages() {
    let root = test_root();
    let path = root.join("state.scan.local");
    let store = LocalStore::open(&path).unwrap();
    let generation = Hash384([8; 48]);
    let page = |pass| Tsp2LocalScanPage {
        order: Tsp2LocalScanOrder::Nullifier,
        pass,
        index: 0,
    };
    store.write(generation, page(0), &[9; 64]).unwrap();
    store.write(generation, page(1), &[9; 64]).unwrap();
    store.write(generation, page(2), &[9; 64]).unwrap();
    assert!(!store.generation(generation).join("1-0").exists());
    assert!(store.generation(generation).join("1-1").exists());
    store
        .write(
            generation,
            Tsp2LocalScanPage {
                order: Tsp2LocalScanOrder::Leaf,
                pass: 1,
                index: 0,
            },
            &[9; 64],
        )
        .unwrap();
    assert!(!store.generation(generation).join("1-1").exists());
    assert!(!store.generation(generation).join("1-2").exists());
    assert!(store.generation(generation).join("2-1").exists());
    drop(store);
    remove_test_root(root);
}

#[cfg(unix)]
#[test]
fn a_generation_symlink_cannot_remove_other_data() {
    let root = test_root();
    let outside = root.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("preserve"), b"preserve").unwrap();
    let path = root.join("state.scan.local");
    fs::create_dir(&path).unwrap();
    std::os::unix::fs::symlink(&outside, path.join(hex::encode([7; 48]))).unwrap();
    let mut store = LocalStore::open(&path).unwrap();
    assert!(store.retain(None).is_err());
    drop(store);
    assert_eq!(fs::read(outside.join("preserve")).unwrap(), b"preserve");
    remove_test_root(root);
}

#[test]
fn checkpoint_generation_survives_close_and_last_page_rewrite() {
    let root = test_root();
    let path = root.join("state.scan.local");
    let generation = Hash384([4; 48]);
    let stale = Hash384([5; 48]);
    let page = Tsp2LocalScanPage {
        order: Tsp2LocalScanOrder::Nullifier,
        pass: 0,
        index: 0,
    };
    {
        let mut store = LocalStore::open(&path).unwrap();
        store.write(generation, page, &[8; 64]).unwrap();
        store.write(stale, page, &[7; 64]).unwrap();
        // The manifest has committed before this retention decision.
        store.retain(Some(generation)).unwrap();
        assert!(!store.generation(stale).exists());
    }
    let mut store = LocalStore::open(&path).unwrap();
    assert_eq!(store.read(generation, page).unwrap(), [8; 64]);
    store.retain(Some(generation)).unwrap();
    // An old checkpoint may replay an acknowledged page with a fresh AEAD nonce.
    store.write(generation, page, &[9; 64]).unwrap();
    assert_eq!(store.read(generation, page).unwrap(), [9; 64]);
    store.retain(None).unwrap();
    assert!(!store.generation(generation).exists());
    drop(store);
    remove_test_root(root);
}

#[test]
fn early_manifest_open_failure_does_not_authorize_scratch_deletion() {
    let root = test_root();
    let path = root.join("state.scan.local");
    let generation = Hash384([6; 48]);
    let page = Tsp2LocalScanPage {
        order: Tsp2LocalScanOrder::Nullifier,
        pass: 0,
        index: 0,
    };
    {
        let store = LocalStore::open(&path).unwrap();
        store.write(generation, page, &[8; 64]).unwrap();
        // Simulate an error before the owner could authenticate its stored manifest.
    }
    let mut store = LocalStore::open(&path).unwrap();
    assert_eq!(store.read(generation, page).unwrap(), [8; 64]);
    store.retain(None).unwrap();
    drop(store);
    remove_test_root(root);
}
