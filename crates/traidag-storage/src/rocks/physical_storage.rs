//! Finite physical-storage measurements, not consensus/TPS qualification.
//! Uses production codecs, masked writers, trie installs and cleanup helpers. The accelerated
//! history buckets and structurally canonical placeholder signatures do not validate a chain.

use super::{TraiDagStore, schema};
use rocksdb::WriteBatch;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tenrai_primitives::{Hash384, SpendLock, sha384_domain_hash};

mod report;
mod state;
mod work;

const OWNERSHIP: &[u8] = b"tenrai-storage-physical-owned-v1\n";
const DOMAIN: &[u8] = b"TENRAI_PHYSICAL_STORAGE_SAMPLE_V1";

fn identity() -> crate::StoreIdentity {
    crate::StoreIdentity::new(id(1, 0), id(2, 0), id(3, 0)).unwrap()
}

fn id(kind: u8, index: u64) -> Hash384 {
    sha384_domain_hash(DOMAIN, &[&[kind], &index.to_be_bytes()])
}

fn output_lock(index: u64) -> SpendLock {
    let digest = id(4, index);
    SpendLock::key_mldsa65(digest.as_bytes()[..40].try_into().unwrap()).unwrap()
}

fn count(name: &str, default: usize, minimum: usize, maximum: usize) -> usize {
    let value = std::env::var(name).map_or(default, |text| {
        text.parse().expect("integer sample dimension")
    });
    assert!(
        (minimum..=maximum).contains(&value),
        "{name} outside finite measurement bounds"
    );
    value
}

fn directory(label: &str) -> PathBuf {
    let root = PathBuf::from(
        std::env::var_os("TENRAI_STORAGE_PHYSICAL_ROOT")
            .expect("explicit fresh owned measurement root is required"),
    );
    assert!(root.is_absolute());
    let root = root.canonicalize().unwrap();
    assert_eq!(
        std::fs::read(root.join(".tenrai-storage-physical-owner")).unwrap(),
        OWNERSHIP
    );
    let generated = super::test_support::test_directory(label);
    let path = root.join(generated.file_name().unwrap());
    assert!(
        !path.exists(),
        "only a fresh unique child is owned by this measurement"
    );
    std::fs::create_dir(&path).unwrap();
    std::fs::write(path.join("process.pid"), std::process::id().to_string()).unwrap();
    path
}

fn open(path: &Path) -> TraiDagStore {
    for name in [
        "TENRAI_STATE_NODE_L0_TRIGGER",
        "TENRAI_STATE_NODE_WRITE_BUFFER_MIB",
        "TENRAI_STATE_NODE_BLOB_GC_AGE_PERCENT",
        "TENRAI_STATE_NODE_BLOB_GC_FORCE_PERCENT",
        "TENRAI_STATE_NODE_BLOB_CACHE",
        "TENRAI_STATE_NODE_INLINE",
        "TENRAI_BLOCK_CACHE_MIB",
        "TENRAI_STATE_NODE_CACHE_MIB",
        "TENRAI_STATE_NODE_SHALLOW_MIB",
        "TENRAI_STATE_EXPIRY_OFF",
        "TENRAI_STATE_EXPIRY_RATE",
        "TENRAI_ROCKS_UNBUFFERED_BACKGROUND",
    ] {
        assert!(
            std::env::var_os(name).is_none(),
            "production-default measurement refuses {name}"
        );
    }
    // Synthetic fixture key; no operator/node key is loaded by a measurement.
    TraiDagStore::open_masked(path.join("rocks"), identity(), [29; 32]).unwrap()
}

fn flush(store: &TraiDagStore) {
    // This only publishes memtables. It does not force any compaction or change the GC policy.
    for name in schema::COLUMN_FAMILY_NAMES {
        store.db.flush_cf(&store.cf(name).unwrap()).unwrap();
    }
    store.db.flush_wal(true).unwrap();
}

fn settle(store: &TraiDagStore, path: &Path, phase: &str) {
    report::sample(store, path, &format!("{phase}-before-flush"));
    flush(store);
    report::sample(store, path, &format!("{phase}-flushed"));
    // The idle sample observes automatic compaction only.
    // Obsolete bytes may still await the periodic compaction pass.
    let maximum =
        Duration::from_secs(count("TENRAI_STORAGE_PHYSICAL_IDLE_SECONDS", 10, 1, 60) as u64);
    let started = Instant::now();
    let mut quiet = 0;
    while started.elapsed() < maximum {
        std::thread::sleep(Duration::from_millis(250));
        quiet = if report::pending_background(store) == 0 {
            quiet + 1
        } else {
            0
        };
        if quiet >= 8 {
            break;
        }
    }
    report::sample(store, path, &format!("{phase}-bounded-idle"));
}

fn metadata(path: &Path, key: &str, value: impl std::fmt::Display) {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path.join("dimensions.tsv"))
        .unwrap();
    writeln!(file, "{key}\t{value}").unwrap();
}
