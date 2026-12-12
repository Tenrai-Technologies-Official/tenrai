use super::*;

fn folder(name: &str) -> std::path::PathBuf {
    let folder = std::env::temp_dir().join(format!("background-io-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    folder
}

#[test]
fn off_keeps_the_cache_without_touching_the_folder() {
    let missing = Path::new("a folder that does not exist").join("traidag.rocks");
    for direct_by_default in [true, false] {
        assert_eq!(
            writes_for(BackgroundIo::Buffered, direct_by_default, &missing),
            BackgroundWrites::Buffered
        );
    }
    assert_eq!(
        writes_for(BackgroundIo::Auto, false, &missing),
        BackgroundWrites::Buffered
    );
}

#[test]
fn a_file_system_that_refuses_direct_writes_falls_back_to_the_cache() {
    let missing = Path::new("a folder that does not exist").join("traidag.rocks");
    assert_eq!(
        writes_for(BackgroundIo::Direct, false, &missing),
        BackgroundWrites::Refused
    );
    assert_eq!(
        writes_for(BackgroundIo::Auto, true, &missing),
        BackgroundWrites::Refused
    );
}

#[test]
fn a_new_store_is_probed_through_its_parent_and_its_folder_stays_absent() {
    let parent = folder("fresh");
    let store = parent.join("traidag.rocks");
    let expected = if tenrai_platform::unbuffered_writes_in(&parent) {
        BackgroundWrites::Direct
    } else {
        BackgroundWrites::Refused
    };
    assert_eq!(writes_for(BackgroundIo::Direct, false, &store), expected);
    assert_eq!(writes_for(BackgroundIo::Auto, true, &store), expected);
    assert!(!store.exists());
    assert_eq!(std::fs::read_dir(&parent).unwrap().count(), 0);
    std::fs::remove_dir(&parent).unwrap();
}

#[test]
fn an_existing_store_is_probed_in_its_own_folder_and_keeps_only_its_files() {
    let store = folder("existing");
    std::fs::write(store.join("CURRENT"), b"MANIFEST-000001\n").unwrap();
    let expected = if tenrai_platform::unbuffered_writes_in(&store) {
        BackgroundWrites::Direct
    } else {
        BackgroundWrites::Refused
    };
    assert_eq!(writes_for(BackgroundIo::Direct, false, &store), expected);
    let names: Vec<_> = std::fs::read_dir(&store)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(names, ["CURRENT"]);
    std::fs::remove_dir_all(&store).unwrap();
}

#[cfg(windows)]
#[test]
fn ntfs_takes_direct_flush_and_compaction_writes() {
    let parent = folder("ntfs");
    assert_eq!(
        writes_for(BackgroundIo::Direct, false, &parent.join("traidag.rocks")),
        BackgroundWrites::Direct
    );
    std::fs::remove_dir(&parent).unwrap();
}
