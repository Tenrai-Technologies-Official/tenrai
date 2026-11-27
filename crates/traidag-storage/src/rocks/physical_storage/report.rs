use super::*;
use std::io::Write;

const PROPERTIES: [&str; 18] = [
    "rocksdb.estimate-num-keys",
    "rocksdb.estimate-live-data-size",
    "rocksdb.live-sst-files-size",
    "rocksdb.total-sst-files-size",
    "rocksdb.num-blob-files",
    "rocksdb.live-blob-file-size",
    "rocksdb.live-blob-file-garbage-size",
    "rocksdb.total-blob-file-size",
    "rocksdb.size-all-mem-tables",
    "rocksdb.num-running-compactions",
    "rocksdb.num-running-flushes",
    "rocksdb.estimate-pending-compaction-bytes",
    "rocksdb.num-files-at-level0",
    "rocksdb.num-files-at-level1",
    "rocksdb.num-files-at-level2",
    "rocksdb.num-files-at-level4",
    "rocksdb.num-files-at-level5",
    "rocksdb.num-files-at-level6",
];

fn database_counter(property: &str) -> bool {
    matches!(
        property,
        "rocksdb.num-running-compactions" | "rocksdb.num-running-flushes"
    )
}

fn complete_total(values: impl IntoIterator<Item = Option<u64>>) -> Option<u64> {
    let mut total = 0_u64;
    for value in values {
        total = total
            .checked_add(value?)
            .expect("physical measurement property total exceeds u64");
    }
    Some(total)
}

fn database_property(store: &TraiDagStore, property: &str) -> Option<u64> {
    // GetIntProperty without a CF reads DefaultColumnFamily, except for properties whose
    // handlers explicitly return a DB-wide counter. Sum CF-local values, including default.
    if database_counter(property) {
        store.db.property_int_value(property).unwrap()
    } else {
        assert!(PROPERTIES.contains(&property));
        complete_total(schema::COLUMN_FAMILY_NAMES.into_iter().map(|name| {
            let column = store.cf(name).unwrap();
            store.db.property_int_value_cf(&column, property).unwrap()
        }))
    }
}

pub(super) fn pending_background(store: &TraiDagStore) -> u64 {
    complete_total(
        [
            "rocksdb.num-running-compactions",
            "rocksdb.num-running-flushes",
        ]
        .map(|name| database_property(store, name)),
    )
    .expect("running background job counters must be supported")
}

pub(super) fn sample(store: &TraiDagStore, path: &Path, phase: &str) {
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path.join("properties.tsv"))
        .unwrap();
    for property in [
        "rocksdb.num-running-compactions",
        "rocksdb.num-running-flushes",
        "rocksdb.total-sst-files-size",
        "rocksdb.total-blob-file-size",
        "rocksdb.size-all-mem-tables",
    ] {
        let value = database_property(store, property);
        writeln!(
            file,
            "{phase}\tGLOBAL\t{property}\t{}",
            value.map_or_else(|| "unsupported".to_owned(), |value| value.to_string())
        )
        .unwrap();
    }
    for name in schema::COLUMN_FAMILY_NAMES {
        let column = store.cf(name).unwrap();
        for property in PROPERTIES {
            let value = store.db.property_int_value_cf(&column, property).unwrap();
            // Missing properties are recorded distinctly, never silently treated as zero.
            writeln!(
                file,
                "{phase}\t{name}\t{property}\t{}",
                value.map_or_else(|| "unsupported".to_owned(), |value| value.to_string())
            )
            .unwrap();
        }
    }
    let mut inventory = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path.join("files.tsv"))
        .unwrap();
    for entry in std::fs::read_dir(path.join("rocks")).unwrap() {
        let entry = entry.unwrap();
        let details = entry.file_type().unwrap();
        assert!(
            !details.is_symlink(),
            "owned Rocks directory contains no symlinks"
        );
        if details.is_file() {
            let file_name = entry.file_name().to_string_lossy().into_owned();
            let kind = match entry.path().extension().and_then(|value| value.to_str()) {
                Some("sst") => "sst",
                Some("blob") => "blob",
                Some("log") => "wal-or-log",
                _ => "metadata",
            };
            writeln!(
                inventory,
                "{phase}\t{kind}\t{file_name}\t{}",
                entry.metadata().unwrap().len()
            )
            .unwrap();
        }
    }
    eprintln!(
        "storage-physical phase={phase} pid={} directory={}",
        std::process::id(),
        path.display()
    );
}

#[path = "report_tests.rs"]
mod tests;

pub(super) fn logical_column(store: &TraiDagStore, path: &Path, column: &'static str, phase: &str) {
    let handle = store.cf(column).unwrap();
    let mut reads = rocksdb::ReadOptions::default();
    reads.fill_cache(false);
    let (mut keys, mut logical, mut stored) = (0_u64, 0_u64, 0_u64);
    for entry in store
        .db
        .iterator_cf_opt(&handle, reads, rocksdb::IteratorMode::Start)
    {
        let (key, value) = entry.unwrap();
        keys += 1;
        stored += (key.len() + value.len()) as u64;
        let unmasked = store
            .unmask_value(column, &key, Some(value.to_vec()))
            .unwrap()
            .unwrap();
        logical += (key.len() + unmasked.len()) as u64;
    }
    metadata(path, &format!("{phase}.{column}.keys"), keys);
    metadata(
        path,
        &format!("{phase}.{column}.logical-key-value-bytes"),
        logical,
    );
    metadata(
        path,
        &format!("{phase}.{column}.stored-key-value-bytes"),
        stored,
    );
}
