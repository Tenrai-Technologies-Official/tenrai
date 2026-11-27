use super::*;

/// Measure state reads with cold and warm node caches, then plan expiry.
/// Open the store at `TENRAI_SCALE_DIR` read-only so runs can reuse the same state.
#[test]
#[ignore = "measurement on the store of scale_grow; see the module"]
pub(super) fn scale_paths() {
    let dir = scale_dir();
    let fixture = fixture();
    let opened = Instant::now();
    let chain = ChainStore::open(dir.join(STORE), &fixture.manifest).unwrap();
    let store = chain.store();
    let (genesis, rules) = (chain.genesis(), chain.rules());
    let setting = |name: &str, default: u64| {
        std::env::var(name)
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(default)
    };
    let spends = setting("TENRAI_SCALE_SPENDS", 1_250) as usize;
    let creates = setting("TENRAI_SCALE_CREATES", 10_000) as usize;
    let seed = setting("TENRAI_SCALE_PATH_SEED", 1);
    let threads = setting("TENRAI_SCALE_PATH_THREADS", 16) as usize;
    let head = chain.finalized_head().unwrap();
    println!(
        "height {}, opened in {:.1} s; {spends} spends and {creates} creates, seed {seed}",
        head.height(),
        opened.elapsed().as_secs_f64()
    );
    print_layout("layout", store);
    let sampled = Instant::now();
    let cut = store
        .measured_cut_for_measurement(genesis, rules, spends, creates, seed)
        .unwrap();
    println!(
        "cut sampled in {:.1} s: {} distinct spends, {} creates",
        sampled.elapsed().as_secs_f64(),
        cut.spends.len(),
        cut.creates.len()
    );
    // A node that has run for a while holds the levels the node cache keeps apart.
    if std::env::var_os("TENRAI_SCALE_WARM_SHALLOW").is_some() {
        let warming = Instant::now();
        let read = store
            .warm_shallow_nodes_for_measurement(genesis, rules, threads)
            .unwrap();
        println!(
            "shallow levels read in {:.1} s: {read} nodes",
            warming.elapsed().as_secs_f64()
        );
    }
    for pass in ["cold", "warm"] {
        let reads = store.state_node_reads_for_measurement();
        let counters = rocks_counters(store);
        let steps = store
            .measure_cut_for_measurement(genesis, rules, &cut, threads)
            .unwrap();
        let after = store.state_node_reads_for_measurement();
        let counted = rocks_counters(store);
        let delta = |name: &str| {
            let (count, _) = counted.get(name).copied().unwrap_or_default();
            let (before, _) = counters.get(name).copied().unwrap_or_default();
            count - before
        };
        let node_reads = (after.cache_hits + after.cache_misses)
            .saturating_sub(reads.cache_hits + reads.cache_misses);
        let hits = after.cache_hits.saturating_sub(reads.cache_hits);
        let stored = after.store_reads.saturating_sub(reads.store_reads);
        let nanos = after
            .store_read_nanos
            .saturating_sub(reads.store_read_nanos);
        let ms = |step: tenrai_traidag_storage::MeasuredStep| step.elapsed.as_millis();
        println!(
            "{pass}: paths {} ms on {threads} threads, batch {} ms ({} new nodes), released {} ms ({}), \
             changes {} ms ({}), check {} ms, on 8 threads {} ms; \
             node reads {node_reads}, {:.1} % from the node cache, {stored} from RocksDB at {} us each; \
             rocksdb data misses {}, index misses {}, filter misses {}, blob misses {}, \
             table bytes read {:.1} MB, blob bytes read {:.1} MB",
            ms(steps.paths),
            ms(steps.batch),
            steps.batch.count,
            ms(steps.released),
            steps.released.count,
            ms(steps.changes),
            steps.changes.count,
            ms(steps.check),
            ms(steps.check_parallel),
            hits as f64 * 100.0 / node_reads.max(1) as f64,
            nanos / stored.max(1) / 1_000,
            delta("rocksdb.block.cache.data.miss"),
            delta("rocksdb.block.cache.index.miss"),
            delta("rocksdb.block.cache.filter.miss"),
            delta("rocksdb.blobdb.cache.miss"),
            (delta("rocksdb.non.last.level.read.bytes") + delta("rocksdb.last.level.read.bytes"))
                / 1e6,
            delta("rocksdb.blobdb.blob.file.bytes.read") / 1e6,
        );
    }
    match store.measure_expiry_for_measurement().unwrap() {
        Some(expiry) => println!(
            "expiry of height {}: {} nodes, {} taken back; one batch {} ms, in parts {} ms, \
             again one batch {} ms, in parts {} ms",
            expiry.height,
            expiry.nodes,
            expiry.taken_back,
            expiry.one_batch.as_millis(),
            expiry.in_parts.as_millis(),
            expiry.one_batch_again.as_millis(),
            expiry.in_parts_again.as_millis(),
        ),
        None => println!("expiry: no release waits"),
    }
}

/// Rewrites the state nodes of the store at `TENRAI_SCALE_DIR`, a copy of the large state, into
/// the layout `TENRAI_SCALE_LAYOUT` names (`blobs` unless set, or `inline`), so `scale_paths` can
/// measure the same state laid out compactly. Never run it on the large state itself.
#[test]
#[ignore = "rewrites the store of scale_grow; see the module"]
pub(super) fn scale_compact() {
    let dir = scale_dir();
    let fixture = fixture();
    let layout = match std::env::var("TENRAI_SCALE_LAYOUT").as_deref() {
        Ok("inline") => tenrai_traidag_storage::StateNodeLayout::Inline,
        Ok("blobs") | Err(_) => tenrai_traidag_storage::StateNodeLayout::Blobs,
        Ok(other) => panic!("no layout {other}; blobs or inline"),
    };
    let chain = ChainStore::open(dir.join(STORE), &fixture.manifest).unwrap();
    let store = chain.store();
    print_layout("before", store);
    let started = Instant::now();
    store.compact_state_nodes_for_measurement(layout).unwrap();
    println!(
        "compacted into {layout:?} in {:.0} s",
        started.elapsed().as_secs_f64()
    );
    print_layout("after", store);
}

fn print_layout(when: &str, store: &tenrai_traidag_storage::TraiDagStore) {
    let layout = store
        .state_node_layout_for_measurement()
        .into_iter()
        .map(|(name, value)| format!("{} {value}", name.trim_start_matches("rocksdb.")))
        .collect::<Vec<_>>();
    println!("{when}: {}", layout.join(", "));
}

/// Random lookups of walked snapshot nodes, as the anchor rebuild of a starting node makes them:
/// a lookup the block cache misses reads one table block. Every run writes the same nodes into a
/// sink of its own in `TENRAI_SCALE_DIR` and looks up the same ones; the block size, direct reads
/// and RocksDB's counters come from its environment (`TENRAI_SNAPSHOT_WALKED_BLOCK_KIB`,
/// `TENRAI_SNAPSHOT_DIRECT_READS`, `TENRAI_ROCKS_STATISTICS`).
#[test]
#[ignore = "measurement in TENRAI_SCALE_DIR; see the module"]
pub(super) fn scale_walked_lookups() {
    use tenrai_traidag::SnapshotStateNodeSink;
    use tenrai_traidag::patricia::NodeReader;

    let setting = |name: &str, default: u64| {
        std::env::var(name)
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(default)
    };
    let (count, lookups) = (
        setting("TENRAI_SCALE_LOOKUP_NODES", 8_000_000),
        setting("TENRAI_SCALE_LOOKUPS", 500_000),
    );
    let dir = scale_dir();
    let path = dir.join("walked-lookups");
    let _ = std::fs::remove_dir_all(&path);
    let id = |index: u64| {
        tenrai_primitives::sha384_domain_hash(b"walked lookups", &[&index.to_be_bytes()])
    };
    let started = Instant::now();
    let mut sink =
        RocksSnapshotStateNodeSink::create(&path, RocksSnapshotStateNodeSinkLimits::default())
            .unwrap();
    for index in 0..count {
        let value = id(!index);
        let bytes = [value.as_bytes(), value.as_bytes(), &value.as_bytes()[..32]].concat();
        sink.insert_walked_node(id(index), &bytes).unwrap();
    }
    let written = started.elapsed();
    sink.begin_closure_check().unwrap();
    let merged = started.elapsed() - written;
    let on_disk = gib(directory_bytes(&path));
    // Distribute the same ordered lookups across the nodes on each run.
    let pass = || {
        let pass_started = Instant::now();
        for lookup in 0..lookups {
            let index = lookup.wrapping_mul(2_654_435_761) % count;
            assert!(NodeReader::read_node(&sink, id(index)).unwrap().is_some());
        }
        pass_started.elapsed()
    };
    let (first, second) = (pass(), pass());
    let each = |took: Duration| took.as_secs_f64() * 1e6 / lookups as f64;
    report(
        &dir,
        "walked lookups",
        started,
        &[format!(
            "{count} nodes written in {:.1} s and merged in {:.1} s, {on_disk:.2} GiB on disk; \
             {lookups} lookups: {:.1} s ({:.1} us each), again {:.1} s ({:.1} us each)",
            written.as_secs_f64(),
            merged.as_secs_f64(),
            first.as_secs_f64(),
            each(first),
            second.as_secs_f64(),
            each(second),
        )],
    );
    super::grow_and_export::print_sink_counters(&sink);
    drop(sink);
    let _ = std::fs::remove_dir_all(&path);
}
