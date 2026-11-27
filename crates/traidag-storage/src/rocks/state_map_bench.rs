use super::{TraiDagStore, schema};
use rocksdb::WriteBatch;
use std::time::{Duration, Instant};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use tenrai_traidag::daa::OperatingWorkProfile;
use tenrai_traidag::patricia::maps::{STAKE_STATE_MAP, UTXO_MAP};
use tenrai_traidag::patricia::{Key, MapValue, OverlayLimits, StateMap, WalkLimits};

const BENCH_DOMAIN: &[u8] = b"TRAI_STATE_MAP_BENCH";

#[derive(Clone, Copy)]
struct Shape {
    label: &'static str,
    profile: OperatingWorkProfile,
}

const SHAPES: [Shape; 2] = [
    Shape {
        label: "mainnet",
        profile: OperatingWorkProfile::release(),
    },
    Shape {
        label: "testnet100",
        profile: OperatingWorkProfile::testnet_100(),
    },
];

impl Shape {
    fn cut_millis(self) -> u64 {
        u64::from(self.profile.rate().target_cut_interval_millis())
    }

    fn writes_per_cut(self) -> usize {
        let expected = self
            .profile
            .expected_transactions_per_cut()
            .expect("benchmark profile must define transaction capacity");
        assert_eq!(expected.denominator(), 1);
        usize::try_from(expected.numerator())
            .expect("benchmark transaction count fits usize")
            .checked_mul(2)
            .expect("benchmark write count fits usize")
    }

    fn target_transactions_per_second(self) -> u64 {
        self.profile
            .target_transactions_per_second()
            .expect("benchmark profile must define transaction capacity")
    }
}

fn bench_directory(label: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "tenrai-state-map-bench-{label}-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

fn bench_store(label: &str) -> (std::path::PathBuf, TraiDagStore) {
    let path = bench_directory(label);
    let genesis = tenrai_traidag::GenesisDescriptor::new(
        super::epoch_snapshot_tests::bench_profile(),
        Hash384([5; 48]),
        Hash384([6; 48]),
        Hash384([7; 48]),
    )
    .unwrap();
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    (path, store)
}

fn key(index: u64) -> Key {
    *sha384_domain_hash(BENCH_DOMAIN, &[&index.to_be_bytes()]).as_bytes()
}

fn commit(store: &TraiDagStore, update: &tenrai_traidag::patricia::StateUpdate) {
    let mut batch = WriteBatch::default();
    let column = store.cf(schema::CF_STATE_NODE).unwrap();
    for (id, bytes) in update.nodes() {
        batch.put_cf(&column, id.as_bytes(), bytes);
    }
    store.write_sync(batch).unwrap();
}

fn populate(
    store: &TraiDagStore,
    map: StateMap,
    count: u64,
    per_batch: u64,
    width: usize,
) -> StateMap {
    let mut map = map;
    let mut index = 0;
    while index < count {
        let reader = store.state_node_reader();
        let mut overlay = map
            .overlay_with_limits(
                &reader,
                OverlayLimits {
                    max_nodes: 4_000_000,
                    max_changes: 1_000_000,
                },
            )
            .unwrap();
        for offset in 0..per_batch.min(count - index) {
            overlay
                .insert(
                    key(index + offset),
                    MapValue::new(vec![(index + offset) as u8; width], 1_000),
                )
                .unwrap();
        }
        let update = overlay.finish().unwrap();
        map = map.apply(&update).unwrap();
        commit(store, &update);
        index += per_batch;
    }
    map
}

#[test]
#[ignore = "local RocksDB state-map benchmark"]
fn utxo_map_cut_budget_against_rocksdb() {
    for population in [10_000_u64, 100_000] {
        let (path, store) = bench_store("utxo");
        let started = Instant::now();
        let map = populate(&store, StateMap::new(UTXO_MAP), population, 2_500, 118);
        let fill = started.elapsed();
        eprintln!(
            "\nUTXO population {population}: filled in {:.1?} ({:.0} us/record)",
            fill,
            fill.as_secs_f64() * 1e6 / population as f64
        );

        for shape in SHAPES {
            let writes_per_cut = shape.writes_per_cut();
            let reader = store.state_node_reader();
            let mut overlay = map.overlay(&reader);
            let started = Instant::now();
            for offset in 0..writes_per_cut as u64 {
                overlay
                    .put(key(population + offset), MapValue::new(vec![7; 118], 1_000))
                    .unwrap();
            }
            let staged = overlay.node_count();
            let update = overlay.finish().unwrap();
            let build = started.elapsed();

            let started = Instant::now();
            commit(&store, &update);
            let write = started.elapsed();

            let budget = Duration::from_millis(shape.cut_millis());
            let used = build + write;
            eprintln!(
                "  {} {} BPS / {} TPS / {} ms | {:5} writes | build {:>8.1?} | commit {:>8.1?} | {:>5.1}% of the {:.2?} cut budget | {staged} staged nodes, {} written",
                shape.label,
                shape.profile.rate().work_blocks_per_second(),
                shape.target_transactions_per_second(),
                shape.cut_millis(),
                writes_per_cut,
                build,
                write,
                used.as_secs_f64() / budget.as_secs_f64() * 100.0,
                budget,
                update.node_count()
            );
        }

        drop(store);
        let _ = std::fs::remove_dir_all(path);
    }
}

#[test]
#[ignore = "local RocksDB stake-release scan benchmark"]
fn stake_release_scan_against_rocksdb() {
    for population in [0_u64, 1, 1_000, 10_000, 65_536] {
        let (path, store) = bench_store("stake");
        let map = populate(
            &store,
            StateMap::new(STAKE_STATE_MAP),
            population,
            4_096,
            238,
        );

        let reader = store.state_node_reader();
        let started = Instant::now();
        let mut seen = 0_usize;
        if population > 0 {
            map.visit_leaves(&reader, WalkLimits::new(4_000_000, 4_000_000), |_, _| {
                seen += 1;
                Ok::<(), ()>(())
            })
            .unwrap();
        }
        let walk = started.elapsed();
        assert_eq!(seen as u64, population);

        eprintln!(
            "stake population {population:>6}: full walk {:>10.1?} ({:.1} us/position)",
            walk,
            if population == 0 {
                0.0
            } else {
                walk.as_secs_f64() * 1e6 / population as f64
            }
        );

        drop(store);
        let _ = std::fs::remove_dir_all(path);
    }
}

#[test]
#[ignore = "local RocksDB single-record read and proof cost"]
fn read_and_proof_cost_against_rocksdb() {
    let population = 65_536_u64;
    let (path, store) = bench_store("read");
    let map = populate(&store, StateMap::new(UTXO_MAP), population, 4_096, 118);

    let reader = store.state_node_reader();
    let started = Instant::now();
    for index in 0..1_000_u64 {
        assert!(
            map.get(&reader, key(index * 61 % population))
                .unwrap()
                .is_some()
        );
    }
    let reads = started.elapsed();

    let mut bytes = 0_usize;
    let started = Instant::now();
    for index in 0..1_000_u64 {
        let target = key(index * 61 % population);
        let proof = map.prove(&reader, target).unwrap();
        bytes += proof.encoded_len();
        let expected = [(index * 61 % population) as u8; 118];
        map.verify(target, Some(&expected), &proof).unwrap();
    }
    let proofs = started.elapsed();

    eprintln!(
        "population {population}: read {:.0} us/record | prove+verify {:.0} us/record | proof {} bytes avg",
        reads.as_secs_f64() * 1e6 / 1_000.0,
        proofs.as_secs_f64() * 1e6 / 1_000.0,
        bytes / 1_000
    );

    drop(store);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
#[ignore = "local RocksDB pending-exit servicing benchmark"]
fn pending_exit_servicing_against_rocksdb() {
    use tenrai_traidag::ordered_index::{OrderedIndex, OrderedIndexOverlayLimits};
    use tenrai_traidag::pos::{PENDING_EXIT_INDEX_DOMAIN, PendingExit, PendingExitQueue};

    let cut_millis = u64::from(
        OperatingWorkProfile::testnet_100()
            .rate()
            .target_cut_interval_millis(),
    );
    let cut_budget = Duration::from_millis(cut_millis);

    fn exit(index: u32) -> PendingExit {
        let mut bytes = [0_u8; 48];
        bytes[44..].copy_from_slice(&index.to_be_bytes());
        bytes[43] = 0x9c;
        PendingExit::new(u64::from(index) / 64, Hash384(bytes))
    }

    fn commit_index(
        store: &TraiDagStore,
        update: &tenrai_traidag::ordered_index::OrderedIndexUpdate,
    ) {
        let mut batch = WriteBatch::default();
        let column = store.cf(schema::CF_STATE_NODE).unwrap();
        for (id, bytes) in update.nodes() {
            batch.put_cf(&column, id.as_bytes(), bytes);
        }
        store.write_sync(batch).unwrap();
    }

    for population in [1_024_u32, 16_384, 65_536] {
        let (path, store) = bench_store("pending-exit");
        let mut queue = PendingExitQueue::empty();

        let started = Instant::now();
        let mut index = 0;
        while index < population {
            let reader = store.state_node_reader();
            let mut overlay = queue
                .overlay(&reader, OrderedIndexOverlayLimits::default())
                .unwrap();
            for offset in 0..512.min(population - index) {
                overlay.enqueue(exit(index + offset)).unwrap();
            }
            let update = overlay.finish().unwrap();
            queue = queue.apply(&update).unwrap();
            commit_index(&store, &update);
            index += 512;
        }
        let fill = started.elapsed();

        let reader = store.state_node_reader();
        let started = Instant::now();
        for _ in 0..64 {
            assert!(queue.head(&reader).unwrap().is_some());
        }
        let head_read = started.elapsed() / 64;

        let started = Instant::now();
        let idle = queue.eligible_prefix(&reader, 0, 1).unwrap();
        let idle_check = started.elapsed();
        assert_eq!(idle.len(), 1);

        eprintln!("\npending exits {population}: filled in {fill:.1?}");
        eprintln!("  queue head read       {head_read:>10.1?}");
        eprintln!("  idle eligibility check{idle_check:>10.1?}");

        for budget in [64_usize, 256, 512, 1_024] {
            let reader = store.state_node_reader();
            let started = Instant::now();
            let eligible = queue.eligible_prefix(&reader, u64::MAX, budget).unwrap();
            let scan = started.elapsed();

            let started = Instant::now();
            let mut overlay = queue
                .overlay(&reader, OrderedIndexOverlayLimits::default())
                .unwrap();
            let mut staged = 0;
            for entry in &eligible {
                if overlay.dequeue(*entry).is_err() {
                    break;
                }
                staged += 1;
            }
            let update = overlay.finish().unwrap();
            let build = started.elapsed();

            let started = Instant::now();
            commit_index(&store, &update);
            let commit = started.elapsed();

            let total = scan + build + commit;
            eprintln!(
                "  budget {budget:>5} | scan {scan:>9.1?} | dequeue build {build:>9.1?} \
                 | commit {commit:>9.1?} | total {total:>9.1?} | {:>5.1}% of a {cut_millis} ms cut          | {staged} staged, {} nodes",
                total.as_secs_f64() / cut_budget.as_secs_f64() * 100.0,
                update.node_count()
            );
        }

        let _ = OrderedIndex::new(tenrai_traidag::ordered_index::OrderedIndexConfig::new(
            PENDING_EXIT_INDEX_DOMAIN,
            56,
            0,
        ));
        drop(store);
        let _ = std::fs::remove_dir_all(path);
    }
}

/// What one lookup of a hashed key costs once the filters and indexes of a table no longer fit in
/// the block cache, as whole blocks per table and as small partitions. The real ratio is reached
/// at a few hundred million state nodes, so this takes a smaller table and a smaller cache.
#[test]
#[ignore = "measurement; writes about 2 GiB to TENRAI_BENCH_DIR"]
fn lookups_when_table_metadata_outgrows_the_cache() {
    use rocksdb::{BlockBasedIndexType, BlockBasedOptions, Cache, DB, Options, WriteOptions};

    const KEYS: u64 = 16_000_000;
    const LOOKUPS: u64 = 400_000;
    const CACHE_BYTES: usize = 8 * 1024 * 1024;

    let key_of = |number: u64| sha384_domain_hash(BENCH_DOMAIN, &[&number.to_be_bytes()]);
    let dir = std::path::PathBuf::from(std::env::var_os("TENRAI_BENCH_DIR").unwrap());
    for partitioned in [false, true] {
        let path = dir.join(format!("lookups-{partitioned}"));
        let _ = std::fs::remove_dir_all(&path);
        let cache = Cache::new_lru_cache(CACHE_BYTES);
        let mut blocks = BlockBasedOptions::default();
        blocks.set_block_cache(&cache);
        blocks.set_cache_index_and_filter_blocks(true);
        blocks.set_pin_l0_filter_and_index_blocks_in_cache(true);
        blocks.set_bloom_filter(10.0, false);
        if partitioned {
            blocks.set_index_type(BlockBasedIndexType::TwoLevelIndexSearch);
            blocks.set_partition_filters(true);
            blocks.set_pin_top_level_index_and_filter(true);
        }
        let mut options = Options::default();
        options.create_if_missing(true);
        options.set_block_based_table_factory(&blocks);
        options.set_compression_type(rocksdb::DBCompressionType::None);
        let db = DB::open(&options, &path).unwrap();
        let mut writes = WriteOptions::default();
        writes.disable_wal(true);
        let mut batch = WriteBatch::default();
        for number in 0..KEYS {
            // A blob reference is about this long.
            batch.put(key_of(number).as_bytes(), [7_u8; 20]);
            if number % 4_096 == 0 {
                db.write_opt(std::mem::take(&mut batch), &writes).unwrap();
            }
        }
        db.write_opt(batch, &writes).unwrap();
        db.flush().unwrap();
        db.compact_range::<&[u8], &[u8]>(None, None);

        let started = Instant::now();
        for number in 0..LOOKUPS {
            let wanted = number.wrapping_mul(0x9e37_79b9_7f4a_7c15) % KEYS;
            assert!(db.get_pinned(key_of(wanted).as_bytes()).unwrap().is_some());
        }
        let found = started.elapsed();
        let started = Instant::now();
        for number in 0..LOOKUPS {
            assert!(
                db.get_pinned(key_of(KEYS + number).as_bytes())
                    .unwrap()
                    .is_none()
            );
        }
        let missing = started.elapsed();
        println!(
            "partitioned {partitioned}: {} tables of {:.2} GiB; {:.0} lookups a second of keys it holds, {:.0} of keys it does not",
            db.property_int_value("rocksdb.num-files-at-level6")
                .unwrap()
                .unwrap_or(0),
            db.property_int_value("rocksdb.total-sst-files-size")
                .unwrap()
                .unwrap_or(0) as f64
                / 1_073_741_824.0,
            LOOKUPS as f64 / found.as_secs_f64(),
            LOOKUPS as f64 / missing.as_secs_f64(),
        );
        drop(db);
        std::fs::remove_dir_all(&path).unwrap();
    }
}
