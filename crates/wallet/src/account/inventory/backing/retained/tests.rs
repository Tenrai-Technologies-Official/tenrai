use super::*;
use rand_core::RngCore;
use tenrai_primitives::Hash384;
struct Base(PathBuf);
impl Base {
    fn new() -> Self {
        let parent = std::env::var_os("TENRAI_TEST_CWD")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let mut nonce = [0; 16];
        OsRng.try_fill_bytes(&mut nonce).unwrap();
        let path = parent.join(format!("retained-ownership-{}", hex::encode(nonce)));
        tenrai_platform::create_private_directory(&path).unwrap();
        Self(fs::canonicalize(path).unwrap())
    }
}
impl Drop for Base {
    fn drop(&mut self) {
        let root = self.0.join(RETAINED_NAMESPACE);
        let session = root.join(Hash384([27; 48]).to_hex());
        for name in [OWNER, DATABASE, "coins.sqlite-journal"] {
            let _ = fs::remove_file(session.join(name));
        }
        let _ = fs::remove_dir(session);
        let _ = fs::remove_file(root.join(MAINTENANCE));
        let _ = fs::remove_dir(root);
        let _ = fs::remove_dir(&self.0);
    }
}
#[test]
fn stable_private_cache_survives_drop_and_is_never_a_disposable_collector_name() {
    let base = Base::new();
    let scope = Hash384([27; 48]);
    let cache = OwnedCache::retained_in(&base.0, scope).unwrap();
    let path = cache.database().to_path_buf();
    let directory = cache.directory().to_path_buf();
    assert!(!cleanup::valid_name(directory.file_name().unwrap()));
    tenrai_platform::validate_private_directory(&directory).unwrap();
    let file = tenrai_platform::open_private_read_file(&path).unwrap();
    tenrai_platform::validate_private_file(&file).unwrap();
    drop(file);
    drop(cache);
    assert!(path.exists());
    let reopened = OwnedCache::retained_in(&base.0, scope).unwrap();
    assert_eq!(reopened.database(), path);
}
#[test]
fn unrelated_files_prevent_reset_and_are_never_deleted_on_drop() {
    let base = Base::new();
    let scope = Hash384([27; 48]);
    let cache = OwnedCache::retained_in(&base.0, scope).unwrap();
    let foreign = cache.directory().join("unrelated-data");
    fs::write(&foreign, b"keep").unwrap();
    assert!(cache.reset_retained().is_err());
    drop(cache);
    assert_eq!(fs::read(&foreign).unwrap(), b"keep");
    assert!(OwnedCache::retained_in(&base.0, scope).is_err());
    fs::remove_file(foreign).unwrap();
}
#[test]
fn a_hard_link_never_allows_a_foreign_private_file_to_become_the_sqlite_database() {
    let base = Base::new();
    let scope = Hash384([27; 48]);
    let cache = OwnedCache::retained_in(&base.0, scope).unwrap();
    let path = cache.database().to_path_buf();
    drop(cache);
    let foreign = base.0.join("private-vault-data");
    let mut file = tenrai_platform::create_private_file(&foreign).unwrap();
    file.write_all(b"never modify this").unwrap();
    drop(file);
    fs::remove_file(&path).unwrap();
    fs::hard_link(&foreign, &path).unwrap();
    assert!(OwnedCache::retained_in(&base.0, scope).is_err());
    assert_eq!(fs::read(&foreign).unwrap(), b"never modify this");
    fs::remove_file(path).unwrap();
    fs::remove_file(foreign).unwrap();
}
#[test]
fn a_recognized_interrupted_creator_can_recover_only_its_own_partial_marker_without_a_database() {
    let base = Base::new();
    let scope = Hash384([27; 48]);
    let cache = OwnedCache::retained_in(&base.0, scope).unwrap();
    let directory = cache.directory().to_path_buf();
    drop(cache);
    fs::remove_file(directory.join(DATABASE)).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(directory.join(OWNER))
        .unwrap()
        .write_all(&RETAINED_MAGIC[..5])
        .unwrap();
    let recovered = OwnedCache::retained_in(&base.0, scope).unwrap();
    assert!(recovered.database().is_file());
}
#[cfg(unix)]
#[test]
fn existing_public_directory_permissions_are_rejected_without_insecure_repair() {
    use std::os::unix::fs::PermissionsExt;
    let base = Base::new();
    let scope = Hash384([27; 48]);
    let cache = OwnedCache::retained_in(&base.0, scope).unwrap();
    let directory = cache.directory().to_path_buf();
    drop(cache);
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(OwnedCache::retained_in(&base.0, scope).is_err());
    assert_eq!(
        fs::metadata(&directory).unwrap().permissions().mode() & 0o777,
        0o755
    );
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
}
