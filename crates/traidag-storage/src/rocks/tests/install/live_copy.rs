use super::schema;
use rocksdb::{DB, IteratorMode, Options, WriteBatch, WriteOptions};
use std::path::Path;
use std::time::Instant;

const BATCH_BYTES: usize = 32 * 1024 * 1024;

/// Copy live rows from `TENRAI_COPY_FROM` into `TENRAI_COPY_TO` for storage measurements.
/// Open the source read-only. `TENRAI_COPY_SKIP` accepts comma-separated column names.
#[test]
#[ignore = "copies a store for a measurement on another disk; see the doc comment"]
fn copy_live_store() {
    let from = std::env::var("TENRAI_COPY_FROM").expect("TENRAI_COPY_FROM names the source store");
    let to = std::env::var("TENRAI_COPY_TO").expect("TENRAI_COPY_TO names the new store");
    let skipped = std::env::var("TENRAI_COPY_SKIP").unwrap_or_default();
    let skipped = skipped
        .split(',')
        .filter(|name| !name.is_empty())
        .collect::<Vec<_>>();
    let names = DB::list_cf(&Options::default(), &from).unwrap();
    assert!(
        names
            .iter()
            .all(|name| name == "default" || schema::COLUMN_FAMILY_NAMES.contains(&name.as_str())),
        "the source holds a column this store does not know"
    );
    let source = DB::open_cf_for_read_only(&Options::default(), &from, &names, false).unwrap();
    let target = DB::open_cf_descriptors(
        &schema::options(true, Path::new(&to)).0,
        &to,
        schema::descriptors(),
    )
    .unwrap();
    let mut write = WriteOptions::default();
    write.disable_wal(true);
    let started = Instant::now();
    let mut total = 0_u64;
    for name in names.iter().filter(|name| name.as_str() != "default") {
        if skipped.contains(&name.as_str()) {
            println!("{name}: left empty");
            continue;
        }
        let (read, written) = (
            source.cf_handle(name).unwrap(),
            target.cf_handle(name).unwrap(),
        );
        let mut batch = WriteBatch::default();
        let (mut keys, mut bytes) = (0_u64, 0_u64);
        for entry in source.iterator_cf(&read, IteratorMode::Start) {
            let (key, value) = entry.unwrap();
            keys += 1;
            bytes += (key.len() + value.len()) as u64;
            batch.put_cf(&written, &key, &value);
            if batch.size_in_bytes() >= BATCH_BYTES {
                target
                    .write_opt(std::mem::take(&mut batch), &write)
                    .unwrap();
            }
        }
        target.write_opt(batch, &write).unwrap();
        target.flush_cf(&written).unwrap();
        total += bytes;
        println!(
            "{name}: {keys} keys, {:.2} GiB, after {:.0} s",
            bytes as f64 / f64::from(1 << 30),
            started.elapsed().as_secs_f64()
        );
    }
    println!(
        "copied {:.2} GiB in {:.0} s",
        total as f64 / f64::from(1 << 30),
        started.elapsed().as_secs_f64()
    );
}
