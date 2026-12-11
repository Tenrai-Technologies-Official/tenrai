use super::TraiDagStore;
use crate::rocks::install_tests::identity;
use crate::rocks::test_support::{remove_test_directory, test_directory};

#[test]
fn every_column_family_with_blobs_reads_old_blob_files_in_large_steps_when_compacting() {
    let path = test_directory("blob-compaction-readahead");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    drop(store);
    let newest = std::fs::read_dir(&path)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|file| {
            file.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("OPTIONS-") && !name.ends_with(".dbtmp"))
        })
        .max()
        .unwrap();
    let options = std::fs::read_to_string(newest).unwrap();
    let mut with_blobs = 0;
    for family in options.split("[CFOptions ").skip(1) {
        let section = family.split("[TableOptions").next().unwrap();
        if section.contains("enable_blob_files=true") {
            with_blobs += 1;
            assert!(
                section.contains("blob_compaction_readahead_size=65536"),
                "{}",
                family.lines().next().unwrap()
            );
        }
    }
    assert!(
        with_blobs >= 1,
        "the state nodes keep their values in blob files"
    );
    remove_test_directory(path);
}
