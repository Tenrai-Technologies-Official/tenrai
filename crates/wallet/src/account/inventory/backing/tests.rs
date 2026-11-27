use super::*;
use std::process::Command;

struct Base(PathBuf);
impl Base {
    fn new() -> Self {
        let parent = std::env::var_os("TENRAI_TEST_CWD")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let mut nonce = [0; 16];
        OsRng.try_fill_bytes(&mut nonce).unwrap();
        let parent = fs::canonicalize(parent).unwrap();
        let path = parent.join(format!("public-cache-test-{}", hex::encode(nonce)));
        tenrai_platform::create_private_directory(&path).unwrap();
        Self(fs::canonicalize(path).unwrap())
    }
}
impl Drop for Base {
    fn drop(&mut self) {
        let root = self.0.join(NAMESPACE);
        if root.exists() {
            let _ = fs::remove_file(root.join(MAINTENANCE));
            let _ = fs::remove_dir(&root);
        }
        let _ = fs::remove_dir(&self.0);
    }
}

#[test]
fn explicit_backing_is_sqlites_actual_file_and_closes_before_collection() {
    let base = Base::new();
    let backing = OwnedCache::create_in(&base.0).unwrap();
    let database = backing.database().to_path_buf();
    let session = backing.directory().to_path_buf();
    let connection = rusqlite::Connection::open(&database).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE actual(value BLOB);INSERT INTO actual VALUES(zeroblob(1048576));",
        )
        .unwrap();
    let name: String = connection
        .query_row(
            "SELECT file FROM pragma_database_list WHERE name='main'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        fs::canonicalize(name).unwrap(),
        fs::canonicalize(&database).unwrap()
    );
    assert!(fs::metadata(&database).unwrap().len() >= 1 << 20);
    assert_eq!(
        fs::canonicalize(database.parent().unwrap()).unwrap(),
        session
    );
    tenrai_platform::validate_private_directory(&session).unwrap();
    let file = tenrai_platform::open_private_read_file(&database).unwrap();
    tenrai_platform::validate_private_file(&file).unwrap();
    drop(file);
    drop(connection);
    drop(backing);
    assert!(
        !session.exists(),
        "closed SQLite file and owner handle must both permit deletion"
    );
}

#[test]
fn collection_preserves_an_active_cache_and_cleans_only_its_closed_peer() {
    let base = Base::new();
    let first = OwnedCache::create_in(&base.0).unwrap();
    let first_path = first.directory().to_path_buf();
    let second = OwnedCache::create_in(&base.0).unwrap();
    let second_path = second.directory().to_path_buf();
    assert!(first_path.exists());
    drop(second);
    assert!(!second_path.exists());
    let _maintenance = maintenance(&first.root).unwrap();
    cleanup::collect(&first.root).unwrap();
    assert!(first_path.exists());
    drop(_maintenance);
    drop(first);
    assert!(!first_path.exists());
}

#[test]
fn foreign_children_or_outside_paths_never_authorize_cache_deletion() {
    let base = Base::new();
    let backing = OwnedCache::create_in(&base.0).unwrap();
    let session = backing.directory().to_path_buf();
    let root = backing.root.clone();
    let foreign = session.join("keep-user-data");
    fs::write(&foreign, b"unrelated").unwrap();
    drop(backing);
    assert_eq!(fs::read(&foreign).unwrap(), b"unrelated");
    let maintenance = maintenance(&root).unwrap();
    assert!(cleanup::remove_session(&root, &base.0).is_err());
    assert!(cleanup::remove_session(&root, &session).is_err());
    fs::remove_file(&foreign).unwrap();
    cleanup::remove_session(&root, &session).unwrap();
    drop(maintenance);
}

#[test]
fn cache_crash_child() {
    let Some(path) = std::env::var_os("TENRAI_PUBLIC_CACHE_CRASH_CHILD") else {
        return;
    };
    let backing = OwnedCache::create_in(Path::new(&path)).unwrap();
    let connection = rusqlite::Connection::open(backing.database()).unwrap();
    connection
        .execute_batch("CREATE TABLE durable(value);INSERT INTO durable VALUES(7);")
        .unwrap();
    // Exercise recovery without running the fixture destructors.
    std::process::exit(0);
}

#[test]
fn a_real_terminated_process_leaves_an_identifiable_collectible_cache() {
    let base = Base::new();
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "account::inventory::backing::tests::cache_crash_child",
            "--nocapture",
        ])
        .env("TENRAI_PUBLIC_CACHE_CRASH_CHILD", &base.0)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let root = base.0.join(NAMESPACE);
    let leftovers: Vec<_> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.file_name().is_some_and(cleanup::valid_name))
        .collect();
    assert_eq!(leftovers.len(), 1);
    let orphan = &leftovers[0];
    assert!(fs::metadata(orphan.join(DATABASE)).unwrap().len() > 0);
    let live = OwnedCache::create_in(&base.0).unwrap();
    assert!(!orphan.exists());
    assert!(live.directory().exists());
    drop(live);
}

#[cfg(unix)]
#[test]
fn a_link_inside_a_marked_orphan_is_preserved_without_touching_its_target() {
    let base = Base::new();
    let backing = OwnedCache::create_in(&base.0).unwrap();
    let session = backing.directory().to_path_buf();
    let root = backing.root.clone();
    let target = base.0.join("external-data");
    fs::write(&target, b"preserve").unwrap();
    fs::remove_file(backing.database()).unwrap();
    std::os::unix::fs::symlink(&target, backing.database()).unwrap();
    drop(backing);
    let maintenance = maintenance(&root).unwrap();
    assert!(cleanup::remove_session(&root, &session).is_err());
    assert_eq!(fs::read(&target).unwrap(), b"preserve");
    fs::remove_file(session.join(DATABASE)).unwrap();
    cleanup::remove_session(&root, &session).unwrap();
    fs::remove_file(target).unwrap();
    drop(maintenance);
}

#[test]
fn distinct_simultaneous_wallet_caches_wait_for_short_shared_maintenance() {
    let base = Base::new();
    let start = std::sync::Arc::new(std::sync::Barrier::new(8));
    let mut threads = Vec::new();
    for _ in 0..8 {
        let parent = base.0.clone();
        let start = std::sync::Arc::clone(&start);
        threads.push(std::thread::spawn(move || {
            start.wait();
            for _ in 0..3 {
                let backing = OwnedCache::create_in(&parent).unwrap();
                assert!(backing.database().is_file());
                drop(backing);
            }
        }));
    }
    for thread in threads {
        thread.join().unwrap();
    }
    let root = base.0.join(NAMESPACE);
    let _maintenance = maintenance(&root).unwrap();
    cleanup::collect(&root).unwrap();
    assert!(
        !fs::read_dir(&root)
            .unwrap()
            .any(|entry| cleanup::valid_name(&entry.unwrap().file_name()))
    );
}
#[test]
fn foreign_entry_prefix_cannot_cause_unbounded_cache_growth_or_authorize_deletion() {
    let base = Base::new();
    let root = managed_root(&base.0).unwrap();
    for index in 0..1024 {
        let file = root.join(format!("foreign-data-{index}"));
        let mut handle = tenrai_platform::create_private_file(&file).unwrap();
        handle.write_all(b"keep").unwrap();
    }
    assert_eq!(
        OwnedCache::create_in(&base.0).err().unwrap().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(fs::read(root.join("foreign-data-0")).unwrap(), b"keep");
    assert_eq!(fs::read(root.join("foreign-data-1023")).unwrap(), b"keep");
    for index in 0..1024 {
        fs::remove_file(root.join(format!("foreign-data-{index}"))).unwrap();
    }
    let backing = OwnedCache::create_in(&base.0).unwrap();
    drop(backing);
}
