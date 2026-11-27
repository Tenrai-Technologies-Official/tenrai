use super::*;
use crate::chain::engine::EngineLock;
use crate::p2p::swarm_socket_tests::{Transport, listen_addr};

#[path = "joining_node.rs"]
mod joining_node;
use joining_node::start;

/// Every change must be refused by the checks a client runs, on the whole large package.
#[test]
#[ignore = "measurement on the package of scale_export; see the module"]
pub(super) fn scale_tamper() {
    trace();
    let dir = scale_dir();
    let fixture = fixture();
    let (path, head, committees) = newest_package(&dir, &fixture);
    let (rules, genesis) = fixture.manifest.build().unwrap();
    let descriptor = genesis.descriptor();
    let package = BootstrapBundlePackage::open(
        &path,
        descriptor,
        rules,
        bootstrap_package_limits().unwrap(),
    )
    .unwrap();
    let checkpoint = TrustedFinalizedCheckpoint::for_test(descriptor.genesis_id(), head);
    let limits = snapshot_semantic_limits().unwrap();
    let nodes = dir.join(VERIFY_NODES);
    let mut lines = Vec::new();
    for tamper in TAMPERS {
        let started = Instant::now();
        if nodes.exists() {
            std::fs::remove_dir_all(&nodes).unwrap();
        }
        let of_namespace: Vec<_> = package
            .manifest()
            .segments()
            .iter()
            .filter(|segment| segment.namespace() == tamper.namespace)
            .copied()
            .collect();
        let position = if tamper.segment < 0 {
            of_namespace.len() as i64 + tamper.segment
        } else {
            tamper.segment.min(of_namespace.len() as i64 - 1)
        };
        let target = of_namespace[position as usize];

        let original = package.load_segment(target).unwrap();
        let mut frames = frames_of(&original);
        (tamper.change)(&mut frames);
        // An inserted frame in a full segment displaces the final frame.
        let changed = loop {
            match SnapshotSegment::new(target.namespace(), target.index(), bytes_of(&frames)) {
                Ok(changed) => break changed,
                Err(SnapshotSegmentError::TooLarge) if frames.len() > 1 => {
                    frames.pop();
                }
                Err(error) => panic!("{}: {error}", tamper.name),
            }
        };
        let descriptors: Vec<_> = package
            .manifest()
            .segments()
            .iter()
            .map(|segment| {
                if *segment != target {
                    return *segment;
                }
                SegmentDescriptor::new(
                    segment.namespace(),
                    segment.index(),
                    segment.namespace_root(),
                    changed.commitment(),
                    u32::try_from(changed.bytes().len()).unwrap(),
                )
                .unwrap()
            })
            .collect();
        let state = package.manifest().state();
        let manifest = StateSnapshotManifest::new(
            descriptor,
            package.manifest().anchor_cut_id(),
            state,
            descriptors,
        )
        .unwrap();

        let sink =
            RocksSnapshotStateNodeSink::create(&nodes, RocksSnapshotStateNodeSinkLimits::default())
                .unwrap();
        let mut verifier = Some(
            BootstrapRecoveryStreamVerifier::new(
                descriptor,
                checkpoint,
                &committees,
                rules,
                &manifest,
                package.continuation(),
                limits,
                sink,
            )
            .unwrap(),
        );
        let mut refusal = None;
        for segment in manifest.segments() {
            let loaded = if *segment == manifest.segments()[segment_index(&manifest, target)] {
                changed.clone()
            } else {
                package.load_segment(*segment).unwrap()
            };
            match verifier.take().unwrap().accept_segment(&loaded) {
                Ok(next) => verifier = Some(next),
                Err(error) => {
                    refusal = Some(error.to_string());
                    break;
                }
            }
        }
        let refusal = match refusal {
            Some(refusal) => refusal,
            None => match verifier.take().unwrap().finish() {
                Ok(verified) => {
                    verified
                        .into_parts()
                        .state_nodes
                        .close_and_remove()
                        .unwrap();
                    panic!("{} was accepted", tamper.name)
                }
                Err(error) => error.to_string(),
            },
        };
        assert!(
            refusal.contains(tamper.refusal),
            "{}: refused for another reason: {refusal}",
            tamper.name
        );
        println!(
            "{}: refused after {:.1} s: {refusal}",
            tamper.name,
            started.elapsed().as_secs_f64()
        );
        lines.push(format!(
            "{}: refused after {:.1} s: {refusal}",
            tamper.name,
            started.elapsed().as_secs_f64()
        ));
    }
    if nodes.exists() {
        std::fs::remove_dir_all(&nodes).unwrap();
    }
    report(&dir, "tamper", Instant::now(), &lines);
}

/// Where the segment with the descriptor's namespace and index stands in a rebuilt manifest.
fn segment_index(manifest: &StateSnapshotManifest, target: SegmentDescriptor) -> usize {
    manifest
        .segments()
        .iter()
        .position(|segment| {
            segment.namespace() == target.namespace() && segment.index() == target.index()
        })
        .expect("the manifest holds the changed segment")
}

/// The provider's address, one loopback port.
pub(super) fn provider_address() -> Multiaddr {
    let port: u16 = std::env::var("TENRAI_SCALE_PORT")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(39_801);
    format!("/ip4/127.0.0.1/tcp/{port}").parse().unwrap()
}

/// The node runs on a thread with the stack tenraid gives its own.
pub(super) fn on_a_node_stack(run: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(run)
        .unwrap()
        .join()
        .unwrap();
}

/// A serve whose directory names its start head stops before it makes anything when its store
/// opened anywhere else, such as a fresh store in place of a missing copy. A run that sets
/// TENRAI_SCALE_START_HEAD_REQUIRED stops just as early when its directory names none.
fn opened_at_the_start_head(dir: &Path, node: &CutEngine) {
    let expected = match std::fs::read_to_string(dir.join(START_HEAD)) {
        Ok(expected) => expected,
        Err(error) => {
            assert!(
                std::env::var_os("TENRAI_SCALE_START_HEAD_REQUIRED").is_none(),
                "this run requires {START_HEAD}: {error}"
            );
            return;
        }
    };
    let head = node.chain().finalized_head().unwrap();
    let opened = format!(
        "{} {} {}",
        head.height(),
        head.cut_id().to_hex(),
        head.state_root().to_hex()
    );
    assert_eq!(opened, expected.trim(), "the store opened at another head");
    println!("opened at the start head {}", head.height());
}

fn append_head(dir: &Path, head: FinalizedHead) {
    let mut heads = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join(HEADS))
        .unwrap();
    writeln!(
        heads,
        "{} {} {}",
        head.height(),
        head.cut_id().to_hex(),
        head.state_root().to_hex()
    )
    .unwrap();
}

/// Serves the store as a provider does and goes on at the mainnet pace under full load until a
/// fresh node has followed. It writes a package at each epoch end like any provider.
#[test]
#[ignore = "measurement on the store of scale_grow; see the module"]
pub(super) fn scale_serve() {
    trace();
    on_a_node_stack(serve);
}

pub(super) fn serve() {
    let started = Instant::now();
    let dir = scale_dir();
    let fixture = fixture();
    let (_, genesis) = fixture.manifest.build().unwrap();
    test_roots::trust(genesis.descriptor().genesis_id());
    tenrai_auth::remember_verified_signatures(
        tenrai_primitives::params::node::VERIFIED_SIGNATURE_ENTRIES,
    )
    .unwrap();
    let path = dir.join(STORE);
    let mut node = engine(&path, &fixture);
    opened_at_the_start_head(&dir, &node);
    prepare_signer(&node);
    use_full_verifier(&mut node, 4);
    let grower = Grower::open(&dir, fixture, &node);
    let shared = Arc::new(EngineLock::new(node));
    let host = NodeHost::new(Arc::clone(&shared));
    let _ = std::fs::remove_file(dir.join(STOP_SERVING));
    let _ = std::fs::remove_file(dir.join(FINAL_HEAD));
    let _ = std::fs::remove_file(dir.join(HEADS));
    let produced = runtime().block_on(async {
        let listen = provider_address();
        let mut settings = config(vec![listen.clone()], Vec::new(), "bootstrap", false);
        settings.serve_snapshot_packages(packages_dir(&dir));
        let (serving, store) = (host.clone(), path.clone());
        let swarm = tokio::spawn(async move {
            let _ = run_public_swarm(serving, store, settings).await;
        });
        listening(&listen).await;
        std::fs::write(dir.join(SERVING), listen.to_string()).unwrap();
        println!(
            "serving at {listen} after {:.1} s",
            started.elapsed().as_secs_f64()
        );
        let reads = super::api_reads::start(&dir, &host);

        // The EXIT proven below the last epoch end runs once, while its anchor is recent.
        if !dir.join(EXIT_DIGEST).exists() {
            let exit = std::fs::read(dir.join(EXIT_FRAME)).unwrap();
            let digest = shared.read().unwrap().admit_private_exit(&exit).unwrap();
            std::fs::write(dir.join(EXIT_DIGEST), digest.to_hex()).unwrap();
        }

        let mut produced = 0_u64;
        let mut slowest = Duration::ZERO;
        // Measure cut processing separately from workload generation.
        let (mut productions, mut wholes) = (Vec::new(), Vec::new());
        // Track signing, nonce search, private registrations and node admission separately.
        let mut parts: [Vec<Duration>; 6] = Default::default();
        // Report node cache and RocksDB reads every 16 cuts.
        let mut measured = super::grow_and_export::Window::open(&shared.read().unwrap());
        // TENRAI_SCALE_PIPELINED prepares the next load through node admission
        // while the preceding cut runs. The default prepares one cut at a time.
        let pipelined = std::env::var_os("TENRAI_SCALE_PIPELINED").is_some();
        let beside = |mut grower: Grower, shared: Arc<EngineLock<CutEngine>>| {
            let host = host.clone();
            tokio::task::spawn_blocking(move || {
                let loading = Instant::now();
                super::super::MINING.with(|mining| mining.set([Duration::ZERO; 3]));
                grower.admit_round_beside(&shared, &host);
                let placed = mine_cut_beside(&shared, &host, grower.rounds, &mut grower.blocks);
                grower.placed(placed);
                let mined = super::super::MINING.with(std::cell::Cell::get);
                (grower, mined, loading.elapsed())
            })
        };
        let mut loads = Vec::new();
        let prefixes = Arc::new(crate::chain::finality::PrefixWorker::start());
        let mut created;
        let mut idle = Some(grower);
        let mut pending = None;
        if pipelined {
            pending = idle.take().map(|grower| beside(grower, Arc::clone(&shared)));
        }
        while !dir.join(STOP_SERVING).exists() {
            let cut_started = Instant::now();
            let producer = host.clone();
            let (cut, production, round, mined) = if let Some(load) = pending.take() {
                // Prepare the next workload while the node finalizes this cut.
                let (grower, mined, loaded) = load.await.unwrap();
                loads.push(loaded);
                let round = grower.round;
                created = grower.created;
                pending = Some(beside(grower, Arc::clone(&shared)));
                let (ahead, prefixes) = (Arc::clone(&shared), Arc::clone(&prefixes));
                let (cut, production) = tokio::task::spawn_blocking(move || {
                    let producing = Instant::now();
                    let head = producer.produce().expect("the provider produces");
                    let took = producing.elapsed();
                    run_prefix_ahead(&ahead, &prefixes);
                    (head, took)
                })
                .await
                .unwrap();
                (cut, production, round, mined)
            } else {
                let mut moved = idle.take().expect("the grower waits between cuts");
                let shared = Arc::clone(&shared);
                let (moved, cut, production, mined) = tokio::task::spawn_blocking(move || {
                    super::super::MINING.with(|mining| mining.set([Duration::ZERO; 3]));
                    moved.admit_round(&mut shared.write().unwrap());
                    let placed = mine_cut(&mut shared.write().unwrap());
                    moved.placed(placed);
                    let mined = super::super::MINING.with(std::cell::Cell::get);
                    let producing = Instant::now();
                    let head = producer.produce().expect("the provider produces");
                    (moved, head, producing.elapsed(), mined)
                })
                .await
                .unwrap();
                let round = moved.round;
                created = moved.created;
                idle = Some(moved);
                (cut, production, round, mined)
            };
            productions.push(production);
            measured.note_cut(production);
            for (part, spent) in parts.iter_mut().zip(round.iter().chain(&mined)) {
                part.push(*spent);
            }
            produced += 1;
            append_head(&dir, cut);
            let chain = host.chain_store().unwrap();
            if cut.height()
                == next_snapshot_bridge_anchor_height(chain.rules(), cut.height() - 1).unwrap()
            {
                store_bridge(&chain, cut.height());
            }
            let took = cut_started.elapsed();
            slowest = slowest.max(took);
            wholes.push(took);
            if produced.is_multiple_of(16) {
                println!(
                    "height {}: {:.2} s this cut, the node {:.2} s of it, slowest {:.2} s, about {} outputs",
                    cut.height(),
                    took.as_secs_f64(),
                    production.as_secs_f64(),
                    slowest.as_secs_f64(),
                    created,
                );
                measured.close(&shared.read().unwrap());
            }
            tokio::time::sleep(CUT_PACE.saturating_sub(took)).await;
        }
        if let Some(reads) = reads {
            let dir = dir.clone();
            tokio::task::spawn_blocking(move || reads.finish(&dir)).await.unwrap();
        }
        let grower = match pending {
            Some(load) => load.await.unwrap().0,
            None => idle.take().expect("the grower waits between cuts"),
        };
        if pipelined {
            println!(
                "pipelined: the load made beside each cut {}",
                super::grow_and_export::spread_ms(&mut loads)
            );
            println!("{}", grower.load_report().join("\n"));
        }

        println!(
            "{produced} cuts: the node {}, the whole cut {}",
            super::grow_and_export::spread_ms(&mut productions),
            super::grow_and_export::spread_ms(&mut wholes)
        );
        print_harness_parts(&mut parts);

        // Finalize all payments before recording the expected state.
        for _ in 0..3 * SPEND_GAP_CUTS {
            let (shared, host) = (Arc::clone(&shared), host.clone());
            let cut = tokio::task::spawn_blocking(move || {
                mine_cut(&mut shared.write().unwrap());
                host.produce().expect("the provider produces")
            })
            .await
            .unwrap();
            append_head(&dir, cut);
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let head = host.head().unwrap();
        assert_eq!(
            shared.read().unwrap().mempool().len(),
            0,
            "every payment ran"
        );
        grower.write_expected(&dir);
        grower.save(&dir);
        grower.check_miners(&dir, &host, head.height());
        std::fs::write(
            dir.join(FINAL_HEAD),
            format!(
                "{} {} {}",
                head.height(),
                head.cut_id().to_hex(),
                head.state_root().to_hex()
            ),
        )
        .unwrap();
        println!("final head {}", head.height());
        while dir.join(STOP_SERVING).exists() {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        stop(swarm).await;
        produced
    });
    drop((host, shared));
    report(
        &dir,
        "serve",
        started,
        &[format!(
            "{produced} cuts under load, store {:.2} GiB",
            gib(directory_bytes(&path))
        )],
    );
}

/// A fresh node starts from the provider's newest package the way a mainnet node starts by itself,
/// follows the provider under load and ends on its exact head and state.
#[test]
#[ignore = "measurement against scale_serve; see the module"]
pub(super) fn scale_start() {
    trace();
    on_a_node_stack(start);
}
