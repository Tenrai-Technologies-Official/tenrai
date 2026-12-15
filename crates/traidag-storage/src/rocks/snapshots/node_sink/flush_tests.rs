use super::*;
use crate::rocks::{
    schema,
    test_support::{remove_test_directory, test_directory},
};
use std::time::{Duration, Instant};

#[test]
fn live_flush_finishes_while_snapshot_flush_is_rate_limited() {
    let path = test_directory("live-flush");
    let (options, _) = schema::options(true, &path);
    let release = schema::CF_STATE_RELEASE;
    let live = DB::open_cf_descriptors(
        &options,
        &path,
        [ColumnFamilyDescriptor::new(
            release,
            schema::column_family_options(release),
        )],
    )
    .unwrap();
    let sink = RocksSnapshotStateNodeSink::create(
        test_directory("snapshot-flush"),
        RocksSnapshotStateNodeSinkLimits::default().writing_at_most(4 << 20),
    )
    .unwrap();
    let walked = sink.cf(CF_WALKED_NODES).unwrap();
    let state = live.cf_handle(release).unwrap();
    live.put_cf(&state, b"key", b"value").unwrap();

    let mut flush = rocksdb::FlushOptions::default();
    flush.set_wait(false);
    sink.db.put_cf(&walked, b"node", vec![1; 8 << 20]).unwrap();
    sink.db.flush_cf_opt(&walked, &flush).unwrap();
    let flushing = || {
        sink.db
            .property_int_value("rocksdb.num-running-flushes")
            .unwrap()
            == Some(1)
    };
    let start = Instant::now();
    while !flushing() {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "snapshot flush did not start"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    live.flush_cf(&state).unwrap();
    let overlapped = flushing();

    sink.db.flush_cf(&walked).unwrap();
    drop(walked);
    sink.close_and_remove().unwrap();
    drop(state);
    drop(live);
    remove_test_directory(path);
    assert!(overlapped, "live flush waited for the snapshot flush");
}
