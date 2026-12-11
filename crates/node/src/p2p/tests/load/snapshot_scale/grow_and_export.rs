use super::*;
use crate::chain::engine::EngineLock;

#[test]
#[ignore = "measurement that grows a large chain; see the module"]
pub(super) fn scale_grow() {
    trace();
    let started = Instant::now();
    let dir = scale_dir();
    std::fs::create_dir_all(&dir).unwrap();
    let target: u64 = std::env::var("TENRAI_SCALE_UTXOS")
        .expect("TENRAI_SCALE_UTXOS names the outputs to reach")
        .parse()
        .unwrap();
    tenrai_auth::remember_verified_signatures(
        tenrai_primitives::params::node::VERIFIED_SIGNATURE_ENTRIES,
    )
    .unwrap();
    let fixture = fixture();
    let path = dir.join(STORE);
    let mut node = engine(&path, &fixture);
    prepare_signer(&node);
    // Registration needs 96 cuts of state; a node keeps more only for slower readers.
    node.keep_state_history_cuts(0);
    let mut grower = Grower::open(&dir, fixture, &node);
    if node.chain().finalized_head().unwrap().height() == 0 {
        start_chain(&mut node, &grower.deposit, &grower.fixture);
    }
    let dataset_millis = use_full_verifier(&mut node, 8);
    println!(
        "from height {} with {} outputs, dataset in {dataset_millis} ms",
        node.chain().finalized_head().unwrap().height(),
        grower.created,
    );

    let mut cuts = 0_u64;
    let mut window = Instant::now();
    let mut phases = [Duration::ZERO; 4];
    let mut measured = Window::open(&node);
    let (mut frames_for, mut entered_for, mut transferred_for) = (0_u64, 0_u64, 0_u64);
    loop {
        let head = node.chain().finalized_head().unwrap().height();
        let next_end = next_snapshot_bridge_anchor_height(node.chain().rules(), head).unwrap();
        // Test a fresh node with a receiver EXIT above the epoch boundary
        // and a historical TRANSFER whose notes were already spent.
        // If the receiver already exited, replenish it with an ENTER for the sender
        // and a TRANSFER of two notes.
        let at_the_end = grower.created + (next_end - head) * grower.outputs_per_cut();
        let to_go = next_end - head;
        if at_the_end >= target && to_go <= BELOW_THE_END + 4 && frames_for != next_end {
            let (sender_notes, receiver_notes) = statement_notes(&node);
            if receiver_notes > 0 && to_go <= BELOW_THE_END {
                // The EXIT of this epoch runs above its end, and the fresh nodes look for it.
                let _ = std::fs::remove_file(dir.join(EXIT_DIGEST));
                std::fs::write(dir.join(EXIT_FRAME), proven_exit(&node)).unwrap();
                std::fs::write(dir.join(DOUBLE_FRAME), proven_transfer_of(&node, [0, 1])).unwrap();
                frames_for = next_end;
            } else if receiver_notes == 0 && sender_notes >= 2 && transferred_for != next_end {
                node.admit_private_transfer(&proven_transfer(&node))
                    .unwrap();
                transferred_for = next_end;
            } else if receiver_notes == 0 && sender_notes < 2 && entered_for != next_end {
                let coin = grower
                    .take_ready_coin(head, held_by(&node))
                    .expect("a coin is ready");
                let owner = &grower.fixture.spenders[coin.owner].seed;
                let enter = proven_enter_of(&node, coin.outpoint, owner, coin.amount);
                node.admit_private_enter(&enter).unwrap();
                entered_for = next_end;
            }
        }
        let phase = Instant::now();
        grower.admit_round(&mut node);
        phases[0] += phase.elapsed();
        let phase = Instant::now();
        let placed = mine_cut(&mut node);
        phases[1] += phase.elapsed();
        let outcome = node.advance_detailed().unwrap();
        phases[2] += outcome.timing.build;
        phases[3] += outcome.timing.install;
        measured.builds.push(outcome.timing.build);
        measured.installs.push(outcome.timing.install);
        let head = outcome.head.height();
        grower.placed(placed);
        grower.save(&dir);
        cuts += 1;

        if head == next_end {
            store_bridge(node.chain(), head);
            if grower.created >= target {
                break;
            }
        }
        if dir.join(STOP_GROWING).exists() {
            std::fs::remove_file(dir.join(STOP_GROWING)).unwrap();
            break;
        }
        if cuts.is_multiple_of(32) {
            let per_cut = |phase: Duration| phase.as_secs_f64() * 1000.0 / 32.0;
            println!(
                "height {head}: about {} outputs, {:.0} ms a cut (admit {:.0}, mine {:.0}, build {:.0}, install {:.0}), store {:.1} GiB, {} refused",
                grower.created,
                per_cut(window.elapsed()),
                per_cut(phases[0]),
                per_cut(phases[1]),
                per_cut(phases[2]),
                per_cut(phases[3]),
                gib(directory_bytes(&path)),
                grower.refused,
            );
            measured.close(&node);
            window = Instant::now();
            phases = [Duration::ZERO; 4];
        }
        if cuts.is_multiple_of(COLUMNS_EVERY_CUTS) {
            println!("columns at {head}: {}", column_table(&node));
        }
    }
    let head = node.chain().finalized_head().unwrap().height();
    let columns = column_table(&node);
    for property in ["rocksdb.stats", "rocksdb.options-statistics"] {
        if let Some(text) = node.chain().store().rocks_property(property) {
            println!("{property}:\n{text}");
        }
    }
    // What each larger column family compacted and wrote, level by level.
    let store = node.chain().store();
    for (name, bytes) in store.column_sizes_for_measurement().unwrap() {
        if bytes >= 16 << 20
            && let Some(text) =
                store.rocks_column_property(name, "rocksdb.cfstats-no-file-histogram")
        {
            println!("rocksdb.cfstats of {name}:\n{text}");
        }
    }
    drop(node);
    report(
        &dir,
        "grow",
        started,
        &[
            format!(
                "{cuts} cuts to height {head}: {} payments, about {} outputs, {} refused, {} saved coins never made",
                grower.paid, grower.created, grower.refused, grower.never_made,
            ),
            format!("store {:.2} GiB; {columns}", gib(directory_bytes(&path))),
        ],
    );
}

/// RocksDB counters a cut is measured by, as `rocksdb.options-statistics` names them.
const ROCKS_TICKERS: [(&str, &str); 19] = [
    ("data hits", "rocksdb.block.cache.data.hit"),
    ("data misses", "rocksdb.block.cache.data.miss"),
    ("index hits", "rocksdb.block.cache.index.hit"),
    ("index misses", "rocksdb.block.cache.index.miss"),
    ("filter hits", "rocksdb.block.cache.filter.hit"),
    ("filter misses", "rocksdb.block.cache.filter.miss"),
    ("blob hits", "rocksdb.blobdb.cache.hit"),
    ("blob misses", "rocksdb.blobdb.cache.miss"),
    ("bloom useful", "rocksdb.bloom.filter.useful"),
    ("keys read", "rocksdb.number.keys.read"),
    ("multiget keys", "rocksdb.number.multiget.keys.read"),
    ("table bytes read", "rocksdb.non.last.level.read.bytes"),
    ("last level bytes read", "rocksdb.last.level.read.bytes"),
    ("blob bytes read", "rocksdb.blobdb.blob.file.bytes.read"),
    ("flush bytes", "rocksdb.flush.write.bytes"),
    ("compaction bytes read", "rocksdb.compact.read.bytes"),
    ("compaction bytes written", "rocksdb.compact.write.bytes"),
    ("wal bytes", "rocksdb.wal.bytes"),
    ("stall us", "rocksdb.stall.micros"),
];
const ROCKS_TIMES: [(&str, &str); 8] = [
    ("get", "rocksdb.db.get.micros"),
    ("multiget", "rocksdb.db.multiget.micros"),
    ("table read", "rocksdb.sst.read.micros"),
    ("blob read", "rocksdb.blobdb.blob.file.read.micros"),
    ("write", "rocksdb.db.write.micros"),
    ("wal sync", "rocksdb.wal.file.sync.micros"),
    ("compaction", "rocksdb.compaction.times.micros"),
    ("flush", "rocksdb.db.flush.micros"),
];

/// Read counts and timings for one reporting interval.
pub(super) struct Window {
    reads: tenrai_traidag_storage::StateNodeReads,
    rocks: BTreeMap<String, (f64, f64)>,
    builds: Vec<Duration>,
    installs: Vec<Duration>,
}

impl Window {
    pub(super) fn open(node: &CutEngine) -> Self {
        Self {
            reads: node.chain().store().state_node_reads_for_measurement(),
            rocks: rocks_counters(node.chain().store()),
            builds: Vec::new(),
            installs: Vec::new(),
        }
    }

    /// A cut of a serve, which times its cuts itself.
    pub(super) fn note_cut(&mut self, took: Duration) {
        self.builds.push(took);
    }

    pub(super) fn close(&mut self, node: &CutEngine) {
        let store = node.chain().store();
        let reads = store.state_node_reads_for_measurement();
        let cuts = self.builds.len().max(1) as f64;
        let hits = reads.cache_hits - self.reads.cache_hits;
        let misses = reads.cache_misses - self.reads.cache_misses;
        let stored = reads.store_reads - self.reads.store_reads;
        let nanos = reads.store_read_nanos - self.reads.store_read_nanos;
        let seconds = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |now| now.as_secs());
        println!(
            "  at {seconds}: state node reads {:.0} a cut, {:.1} % from the node cache, {:.0} from RocksDB \
             at {:.0} us each ({:.0} ms a cut); build {}, install {}",
            (hits + misses) as f64 / cuts,
            100.0 * hits as f64 / (hits + misses).max(1) as f64,
            stored as f64 / cuts,
            nanos as f64 / 1000.0 / stored.max(1) as f64,
            nanos as f64 / 1e6 / cuts,
            spread_ms(&mut self.builds),
            spread_ms(&mut self.installs),
        );
        let rocks = rocks_counters(store);
        if !rocks.is_empty() {
            let count = |name: &str| {
                rocks.get(name).map_or(0.0, |value| value.0)
                    - self.rocks.get(name).map_or(0.0, |value| value.0)
            };
            let sum = |name: &str| {
                rocks.get(name).map_or(0.0, |value| value.1)
                    - self.rocks.get(name).map_or(0.0, |value| value.1)
            };
            let tickers = ROCKS_TICKERS
                .iter()
                .map(|(label, name)| format!("{label} {:.0}", count(name) / cuts))
                .collect::<Vec<_>>();
            let times = ROCKS_TIMES
                .iter()
                .map(|(label, name)| {
                    let operations = count(name);
                    format!(
                        "{label} {:.0} x {:.0} us",
                        operations / cuts,
                        sum(name) / operations.max(1.0)
                    )
                })
                .collect::<Vec<_>>();
            println!("  rocksdb a cut: {}", tickers.join(", "));
            println!("  rocksdb times a cut: {}", times.join(", "));
        }
        self.reads = reads;
        self.rocks = rocks;
        self.builds.clear();
        self.installs.clear();
    }
}

/// What a snapshot sink's RocksDB read, when it kept its counters.
pub(super) fn print_sink_counters(sink: &RocksSnapshotStateNodeSink) {
    let Some(text) = sink.rocks_statistics() else {
        return;
    };
    let counters = counters_of(&text);
    let count = |name: &str| counters.get(name).map_or(0.0, |value| value.0);
    let tickers = ROCKS_TICKERS
        .iter()
        .map(|(label, name)| format!("{label} {:.0}", count(name)))
        .collect::<Vec<_>>();
    println!("  sink rocksdb: {}", tickers.join(", "));
    let times = ROCKS_TIMES
        .iter()
        .map(|(label, name)| {
            let (operations, sum) = counters.get(*name).copied().unwrap_or_default();
            format!(
                "{label} {operations:.0} x {:.0} us",
                sum / operations.max(1.0)
            )
        })
        .collect::<Vec<_>>();
    println!("  sink rocksdb times: {}", times.join(", "));
}

/// Median, 95th and 99th percentile and maximum, in ms.
pub(super) fn spread_ms(values: &mut [Duration]) -> String {
    if values.is_empty() {
        return "-".to_string();
    }
    values.sort();
    let pick =
        |share: f64| values[((values.len() - 1) as f64 * share).round() as usize].as_millis();
    format!(
        "p50 {} p95 {} p99 {} max {} ms",
        pick(0.5),
        pick(0.95),
        pick(0.99),
        values[values.len() - 1].as_millis()
    )
}

/// What each column family holds on disk, largest first, in MiB.
fn column_table(node: &CutEngine) -> String {
    columns_of(node.chain())
}

#[test]
#[ignore = "measurement on the store of scale_grow; see the module"]
pub(super) fn scale_export() {
    trace();
    let started = Instant::now();
    let dir = scale_dir();
    let fixture = fixture();
    let path = dir.join(STORE);
    let chain = ChainStore::open(&path, &fixture.manifest).unwrap();
    let head = chain.finalized_head().unwrap();
    let packages = packages_dir(&dir);
    let written = export_snapshot_package(&chain, head, &packages, &|| false)
        .unwrap()
        .expect("the package of a new head");
    let export_seconds = started.elapsed().as_secs_f64();
    let package = BootstrapBundlePackage::open(
        &written,
        chain.genesis(),
        chain.rules(),
        bootstrap_package_limits().unwrap(),
    )
    .unwrap();
    assert!(package.is_checked_for(head));
    let mut lines = vec![
        format!(
            "height {}, export {export_seconds:.1} s, package {:.3} GiB: {} segments, manifest {} B, continuation {} B",
            head.height(),
            gib(package.total_bytes()),
            package.manifest().segments().len(),
            package.manifest_bytes().len(),
            package.continuation_bytes().len(),
        ),
        format!("store {:.2} GiB", gib(directory_bytes(&path))),
    ];
    report(&dir, "export", started, &lines);
    lines.clear();

    // Count package frames after timing the export.
    let (mut frames, mut by_tag) = (0_u64, [0_u64; 4]);
    for descriptor in package.manifest().segments() {
        let namespace = descriptor.namespace();
        if namespace != SnapshotNamespace::StateNodes && !namespace.carries_walked_nodes() {
            continue;
        }
        let segment = package.load_segment(*descriptor).unwrap();
        visit_segment_frames(namespace, segment.bytes(), |_, _, value| {
            frames += 1;
            by_tag[usize::from(value[0]).min(3)] += 1;
            Ok::<(), std::convert::Infallible>(())
        })
        .unwrap();
    }
    lines.push(format!(
        "{frames} state nodes, by first byte {by_tag:?}; continuation {} records",
        package.continuation().records().len()
    ));
    report(&dir, "export, its contents", started, &lines);
}

/// What a node that answers by address does first on a restored store: one walk of all outputs.
#[test]
#[ignore = "measurement on the store of scale_grow; see the module"]
pub(super) fn scale_seed() {
    trace();
    let dir = scale_dir();
    let fixture = fixture();
    let path = dir.join(STORE);
    let node = NodeHost::new(Arc::new(EngineLock::new(engine(&path, &fixture))));
    let chain = node.chain_store().unwrap();
    chain.store().reset_lock_index().unwrap();
    let started = Instant::now();
    let head = crate::api::indexer::seed(&node, &chain).unwrap();
    report(
        &dir,
        "address index",
        started,
        &[format!(
            "seeded at height {} in {:.1} s",
            head.height,
            started.elapsed().as_secs_f64()
        )],
    );
    chain.store().reset_lock_index().unwrap();
}

/// The newest package in `packages`, its head read from the store it was written from, and the
/// committees a client learns on the bridge path from genesis to that head.
pub(super) fn newest_package(
    dir: &Path,
    fixture: &FundedGenesis,
) -> (PathBuf, FinalizedHead, Vec<ActiveCommittee>) {
    let mut written: Vec<PathBuf> = std::fs::read_dir(packages_dir(dir))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    written.sort();
    let newest = written.pop().expect("scale_export wrote a package");
    let height: u64 = newest
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .trim_start_matches("height-")
        .parse()
        .unwrap();
    // The store keeps the certified cut after releasing its state.
    // Use it to check packages of earlier epoch ends too.
    let chain = ChainStore::open(dir.join(STORE), &fixture.manifest).unwrap();
    let candidate = chain
        .store()
        .historical_candidate_at(chain.genesis(), chain.rules(), height)
        .unwrap()
        .expect("the store finalized that height");
    let head = FinalizedHead::from_candidate(candidate);
    (newest, head, bridge_committees(&chain, head))
}

/// The committees that finalized the epoch ends from genesis to `head`, proven by the bridges the
/// store keeps, as a client walks them before it checks a package. A package of a later day
/// carries cuts of earlier days, the sources of its stake snapshots, which only they sign.
fn bridge_committees(chain: &ChainStore, head: FinalizedHead) -> Vec<ActiveCommittee> {
    let (genesis, rules) = (chain.genesis(), chain.rules());
    let limits = CertifiedSnapshotBridgeLimits::standard();
    let mut source = crate::chain::snapshot_bridge_tests::genesis_anchor(chain);
    let path = chain
        .store()
        .load_rooted_certified_snapshot_bridge_path_from_anchor(genesis, rules, source, limits)
        .unwrap();
    let mut committees = Vec::new();
    for stored in path
        .iter()
        .take_while(|stored| stored.target().head().height() <= head.height())
    {
        let (next, proven) = stored
            .bridge()
            .verify_committees_from_anchor(rules, genesis, source, limits)
            .unwrap();
        source = next;
        committees.extend(proven);
    }
    assert_eq!(
        source.head(),
        head,
        "the stored bridges reach the package's head"
    );
    committees
}

#[test]
#[ignore = "measurement on the package of scale_export; see the module"]
pub(super) fn scale_verify() {
    trace();
    let dir = scale_dir();
    let fixture = fixture();
    let (path, head, committees) = newest_package(&dir, &fixture);
    let (rules, genesis) = fixture.manifest.build().unwrap();
    let descriptor = genesis.descriptor();
    let started = Instant::now();
    let package = BootstrapBundlePackage::open(
        &path,
        descriptor,
        rules,
        bootstrap_package_limits().unwrap(),
    )
    .unwrap();
    let opened = started.elapsed();
    let nodes = dir.join(VERIFY_NODES);
    if nodes.exists() {
        std::fs::remove_dir_all(&nodes).unwrap();
    }
    let sink =
        RocksSnapshotStateNodeSink::create(&nodes, RocksSnapshotStateNodeSinkLimits::default())
            .unwrap();
    let checkpoint = TrustedFinalizedCheckpoint::for_test(descriptor.genesis_id(), head);
    let verified = package
        .verify_into_sink(
            checkpoint,
            &committees,
            snapshot_semantic_limits().unwrap(),
            sink,
        )
        .unwrap();
    assert_eq!(verified.head(), head);
    let parts = verified.into_parts();
    let (count, bytes) = (
        parts.state_nodes.node_count().unwrap(),
        parts.state_nodes.node_bytes().unwrap(),
    );
    print_sink_counters(&parts.state_nodes);
    drop(parts);
    let on_disk = directory_bytes(&nodes);
    report(
        &dir,
        "verify",
        started,
        &[format!(
            "height {}, opened in {:.2} s, {count} state nodes of {:.3} GiB, on disk {:.2} GiB",
            head.height(),
            opened.as_secs_f64(),
            gib(bytes),
            gib(on_disk),
        )],
    );
    std::fs::remove_dir_all(&nodes).unwrap();
}

/// A change to one segment, as a provider that also writes a manifest to fit it could make it.
pub(super) struct Tamper {
    pub(super) name: &'static str,
    pub(super) namespace: SnapshotNamespace,
    /// Which segment of the namespace, counted from its end when negative.
    pub(super) segment: i64,
    pub(super) change: fn(&mut Vec<SnapshotFrame>),
    pub(super) refusal: &'static str,
}

pub(super) fn frames_of(segment: &SnapshotSegment) -> Vec<SnapshotFrame> {
    let mut frames = Vec::new();
    visit_segment_frames(segment.namespace(), segment.bytes(), |kind, key, value| {
        frames.push(SnapshotFrame::new(kind, key, value.to_vec()).unwrap());
        Ok::<(), std::convert::Infallible>(())
    })
    .unwrap();
    frames
}

/// The bytes of frames in the order given, whatever the rules for their namespace say.
pub(super) fn bytes_of(frames: &[SnapshotFrame]) -> Vec<u8> {
    frames.iter().flat_map(|frame| frame.encode()).collect()
}

pub(super) const TAMPERS: &[Tamper] = &[
    Tamper {
        name: "a byte of a record changed",
        namespace: SnapshotNamespace::PrivateRecordLog,
        segment: 0,
        change: |frames| {
            let frame = frames[frames.len() / 2].clone();
            let mut value = frame.value().to_vec();
            *value.last_mut().unwrap() ^= 1;
            let middle = frames.len() / 2;
            frames[middle] = SnapshotFrame::new(frame.kind(), frame.key(), value).unwrap();
        },
        refusal: "not the log its state commits",
    },
    Tamper {
        name: "a record left out",
        namespace: SnapshotNamespace::PrivateRecordLog,
        segment: 0,
        change: |frames| {
            let middle = frames.len() / 2;
            frames.remove(middle);
        },
        refusal: "not the log its state commits",
    },
    Tamper {
        name: "two records swapped",
        namespace: SnapshotNamespace::PrivateRecordLog,
        segment: 0,
        change: |frames| {
            let middle = frames.len() / 2;
            frames.swap(middle, middle + 1);
        },
        // The records of a segment run in key order, so the swap is refused on arrival.
        refusal: "not canonically ordered",
    },
    Tamper {
        name: "the last record left out",
        namespace: SnapshotNamespace::PrivateRecordLog,
        segment: -1,
        change: |frames| {
            frames.pop();
        },
        refusal: "not the log its state commits",
    },
    Tamper {
        name: "a byte of an output changed",
        namespace: SnapshotNamespace::Utxo,
        segment: 1,
        change: |frames| {
            let middle = frames.len() / 2;
            let frame = frames[middle].clone();
            let mut value = frame.value().to_vec();
            *value.last_mut().unwrap() ^= 1;
            frames[middle] = SnapshotFrame::new(frame.kind(), frame.key(), value).unwrap();
        },
        refusal: "fails its checks",
    },
    Tamper {
        name: "a node with the bytes of another",
        namespace: SnapshotNamespace::Utxo,
        segment: 1,
        change: |frames| {
            let (first, second) = (frames[100].clone(), frames[101].clone());
            frames[100] =
                SnapshotFrame::new(first.kind(), first.key(), second.value().to_vec()).unwrap();
        },
        refusal: "fails its checks",
    },
    Tamper {
        name: "two nodes swapped",
        namespace: SnapshotNamespace::Utxo,
        segment: 1,
        change: |frames| frames.swap(100, 101),
        refusal: "in the order of its walk",
    },
    Tamper {
        name: "a node left out",
        namespace: SnapshotNamespace::Utxo,
        segment: 1,
        change: |frames| {
            frames.remove(100);
        },
        refusal: "in the order of its walk",
    },
    Tamper {
        name: "a node sent twice",
        namespace: SnapshotNamespace::Utxo,
        segment: 1,
        change: |frames| {
            let again = frames[100].clone();
            frames.insert(100, again);
        },
        refusal: "in the order of its walk",
    },
    Tamper {
        name: "a frame of another kind",
        namespace: SnapshotNamespace::Utxo,
        segment: 1,
        change: |frames| {
            let frame = frames[100].clone();
            frames[100] = SnapshotFrame::new(
                SnapshotFrameKind::DirectValue,
                frame.key(),
                frame.value().to_vec(),
            )
            .unwrap();
        },
        refusal: "received frame kind",
    },
    Tamper {
        name: "the outputs do not start at their root",
        namespace: SnapshotNamespace::Utxo,
        segment: 0,
        change: |frames| {
            frames.remove(0);
        },
        refusal: "in the order of its walk",
    },
    Tamper {
        name: "a registered key left out",
        namespace: SnapshotNamespace::KeyRegistry,
        segment: 0,
        change: |frames| {
            let last = frames.len() - 1;
            frames.remove(last);
        },
        refusal: "in the order of its walk",
    },
    Tamper {
        name: "a nullifier left out",
        namespace: SnapshotNamespace::PrivateNullifiers,
        segment: 0,
        change: |frames| {
            let last = frames.len() - 1;
            frames.remove(last);
        },
        refusal: "in the order of its walk",
    },
    Tamper {
        name: "the last node of the outputs left out",
        namespace: SnapshotNamespace::Utxo,
        segment: -1,
        change: |frames| {
            frames.pop();
        },
        refusal: "in the order of its walk",
    },
    Tamper {
        name: "a node after the last output",
        namespace: SnapshotNamespace::Utxo,
        segment: -1,
        change: |frames| {
            let again = frames.last().unwrap().clone();
            frames.push(again);
        },
        refusal: "in the order of its walk",
    },
    Tamper {
        name: "the last block status left out",
        namespace: SnapshotNamespace::BlockStatus,
        segment: -1,
        change: |frames| {
            frames.pop();
        },
        refusal: "in the order of its walk",
    },
    Tamper {
        name: "a node the state does not hold among the sorted ones",
        namespace: SnapshotNamespace::StateNodes,
        segment: 0,
        change: |frames| {
            let frame = frames[0].clone();
            let mut key = *frame.key().as_bytes();
            key[47] ^= 1;
            let extra =
                SnapshotFrame::new(frame.kind(), Hash384(key), frame.value().to_vec()).unwrap();
            frames.push(extra);
            frames.sort_by_key(|frame| frame.key());
        },
        refusal: "",
    },
    Tamper {
        name: "a sorted node left out",
        namespace: SnapshotNamespace::StateNodes,
        segment: 0,
        change: |frames| {
            frames.remove(0);
        },
        refusal: "",
    },
    Tamper {
        name: "sorted nodes out of order",
        namespace: SnapshotNamespace::StateNodes,
        segment: 0,
        change: |frames| frames.swap(0, 1),
        // Within one segment the order of its frames is checked on arrival, before the order
        // across segments.
        refusal: "not canonically ordered",
    },
    Tamper {
        name: "an anchor change left out",
        namespace: SnapshotNamespace::AnchorChanges,
        segment: 0,
        change: |frames| {
            let middle = frames.len() / 2;
            frames.remove(middle);
        },
        refusal: "is not the one its certified cut commits",
    },
    Tamper {
        name: "an anchor change sent twice",
        namespace: SnapshotNamespace::AnchorChanges,
        segment: 0,
        change: |frames| {
            let middle = frames.len() / 2;
            let again = frames[middle].clone();
            frames.insert(middle, again);
        },
        refusal: "do not run down by height",
    },
    Tamper {
        name: "two anchor changes swapped",
        namespace: SnapshotNamespace::AnchorChanges,
        segment: 0,
        change: |frames| {
            let middle = frames.len() / 2;
            frames.swap(middle, middle + 1);
        },
        refusal: "",
    },
    Tamper {
        name: "a byte of an anchor change changed",
        namespace: SnapshotNamespace::AnchorChanges,
        segment: 0,
        change: |frames| {
            let middle = frames.len() / 2;
            let frame = frames[middle].clone();
            let mut value = frame.value().to_vec();
            *value.last_mut().unwrap() ^= 1;
            frames[middle] = SnapshotFrame::new(frame.kind(), frame.key(), value).unwrap();
        },
        refusal: "",
    },
    Tamper {
        name: "the changes of the oldest anchor left out",
        namespace: SnapshotNamespace::AnchorChanges,
        segment: -1,
        change: |frames| {
            frames.pop();
        },
        refusal: "is not the one its certified cut commits",
    },
];
