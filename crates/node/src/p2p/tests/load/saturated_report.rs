use super::saturated::{Corpus, Prepared, SEATS, prepare_cached, served_image};
use super::saturated_run::{CADENCE, Outcome, drive, nodes, nodes_from, percentile, serve, start};
use crate::p2p::metrics::MessageClass;
use crate::p2p::swarm::RELAY_FANOUT_ALL;
use std::time::Duration;

const NODES: usize = 4;
/// Wall clock for four full nodes on one test box, not a performance target.
const ACCEPTANCE_BUDGET: Duration = Duration::from_secs(180);

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(4)
        .build()
        .expect("a runtime")
}

/// Two uplinks per node, so a cut can arrive twice.
fn mesh(count: usize) -> Vec<Vec<usize>> {
    (0..count)
        .map(|index| match index {
            0 => Vec::new(),
            1 => vec![0],
            _ => vec![index - 1, index - 2],
        })
        .collect()
}

fn line(count: usize) -> Vec<Vec<usize>> {
    (0..count)
        .map(|index| {
            if index == 0 {
                Vec::new()
            } else {
                vec![index - 1]
            }
        })
        .collect()
}

fn report(title: &str, outcome: &Outcome, ingress: &[u64], egress: &[u64], amplification: &[f64]) {
    let mut propagation = outcome.propagation.clone();
    propagation.sort_unstable();
    let seconds = outcome.elapsed.as_secs_f64();

    println!("\n{title}");
    println!("{:<22} {:>12}", "cuts", outcome.cuts);
    println!(
        "{:<22} {:>12.1} /s",
        "successful payments",
        outcome.payments as f64 / seconds
    );
    println!(
        "{:<22} {:>12.1} /s",
        "accepted work",
        outcome.work as f64 / seconds
    );
    println!("{:<22} {:>12.1} s", "elapsed", seconds);
    println!(
        "{:<22} {:>12}",
        "heads",
        outcome
            .heads
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(" ")
    );
    println!("{:<22} {:>12}", "cuts no peer reached", outcome.late);

    println!(
        "\n{:<22} {:>10} {:>10} {:>10}",
        "propagation us", "p50", "p95", "p99"
    );
    println!(
        "{:<22} {:>10} {:>10} {:>10}",
        "to every follower",
        percentile(&propagation, 50),
        percentile(&propagation, 95),
        percentile(&propagation, 99),
    );

    let mut produce = outcome.produce_millis.clone();
    produce.sort_unstable();
    println!(
        "{:<22} {:>10} {:>10} {:>10}",
        "produce ms",
        percentile(&produce, 50),
        percentile(&produce, 95),
        percentile(&produce, 99),
    );

    println!(
        "\n{:<8} {:>14} {:>14} {:>14}",
        "node", "ingress", "egress", "cut echo"
    );
    for index in 0..ingress.len() {
        println!(
            "{:<8} {:>14} {:>14} {:>14.2}",
            format!("node{index}"),
            ingress[index],
            egress[index],
            amplification[index],
        );
    }

    println!(
        "\nRSS delta {} B, CPU {} ms, handles {}",
        outcome.stats.rss_bytes, outcome.stats.cpu_millis, outcome.stats.handles
    );
}

fn run(title: &str, shape: Corpus, signers: usize, cadence: Duration) {
    run_nodes(title, shape, signers, cadence, NODES)
}

fn run_nodes(title: &str, shape: Corpus, signers: usize, cadence: Duration, count: usize) {
    let _guard = crate::p2p::swarm_socket_tests::exclusive();
    crate::p2p::swarm_socket_tests::trace();
    let prepared = prepare_cached(shape);
    run_prepared(
        title,
        &prepared,
        signers,
        cadence,
        Topology {
            count,
            links: line(count),
            fanout: RELAY_FANOUT_ALL,
            require_head: true,
        },
    );
    let _ = std::fs::remove_dir_all(&prepared.image);
}

struct Topology {
    count: usize,
    links: Vec<Vec<usize>>,
    fanout: usize,
    require_head: bool,
}

fn run_prepared(
    title: &str,
    prepared: &Prepared,
    signers: usize,
    cadence: Duration,
    topology: Topology,
) -> (f64, usize) {
    let Topology {
        count,
        links,
        fanout,
        require_head,
    } = topology;
    println!(
        "\nprepared: {} payments, {} work, prefill {} ms, signing {} ms, mining {} ms, image {} MiB",
        prepared.payments,
        prepared.batches.iter().map(|b| b.work.len()).sum::<usize>(),
        prepared.prefill_millis,
        prepared.sign_millis,
        prepared.mine_millis,
        prepared.image_bytes / (1024 * 1024),
    );

    let runtime = runtime();
    let (outcome, ingress, egress, amplification, paths) = runtime.block_on(async {
        let nodes = nodes(prepared, count, signers);
        start(&nodes, &links, fanout);
        tokio::time::sleep(Duration::from_secs(3)).await;

        let outcome = drive(&nodes, prepared, cadence).await;
        let ingress: Vec<u64> = nodes.iter().map(|n| n.metrics.ingress_bytes()).collect();
        let egress: Vec<u64> = nodes.iter().map(|n| n.metrics.egress_bytes()).collect();
        let amplification: Vec<f64> = nodes
            .iter()
            .map(|n| n.metrics.cuts().amplification())
            .collect();
        let paths: Vec<_> = nodes.iter().map(|n| n.path.clone()).collect();
        (outcome, ingress, egress, amplification, paths)
    });
    runtime.shutdown_timeout(Duration::from_secs(5));

    report(title, &outcome, &ingress, &egress, &amplification);
    for path in paths {
        let _ = std::fs::remove_dir_all(path);
    }
    let head = outcome.heads[0];
    let behind = outcome.heads.iter().filter(|other| **other != head).count();
    if require_head {
        assert_eq!(
            behind, 0,
            "every node must end at the same head: {:?}",
            outcome.heads
        );
    }
    let echo: f64 = amplification[1..].iter().sum::<f64>() / (amplification.len() - 1) as f64;
    let mut propagation = outcome.propagation.clone();
    propagation.sort_unstable();
    println!(
        "fanout {} -> echo {:.2}, p95 {} us, ingress {}",
        fanout,
        echo,
        percentile(&propagation, 95),
        ingress[1..].iter().sum::<u64>(),
    );
    (echo, behind)
}

#[test]
#[ignore = "measurement; run with --release --ignored --test-threads=1"]
fn saturated_testnet100() {
    run(
        "testnet100, 100 Work/s, 1000 payments/s, 43 of 64 signers, four nodes",
        Corpus::saturated(),
        43,
        CADENCE,
    );
}

#[test]
#[ignore = "measurement; run with --release --ignored --test-threads=1"]
fn saturated_testnet100_pair() {
    run_nodes(
        "testnet100, 100 Work/s, 1000 payments/s, 43 of 64 signers, two nodes",
        Corpus::saturated(),
        43,
        CADENCE,
        2,
    );
}

#[test]
#[ignore = "measurement; run with --release --ignored --test-threads=1"]
fn maximum_certificate_regression() {
    let mut shape = Corpus::medium();
    shape.cuts = 12;
    run(
        "testnet100, maximum certificate, 64 of 64 signers",
        shape,
        SEATS,
        CADENCE,
    );
}

#[test]
#[ignore = "measurement; run with --release --ignored --test-threads=1"]
fn saturated_medium() {
    run("medium", Corpus::medium(), 43, CADENCE);
}

#[test]
#[ignore = "measurement; run with --release --ignored --test-threads=1"]
fn saturated_smoke() {
    let mut shape = Corpus::small();
    shape.cuts = 4;
    run("smoke", shape, 43, Duration::from_millis(600));
}

const SWEEP_NODES: usize = 8;

#[test]
#[ignore = "measurement; run with --release --ignored --test-threads=1"]
fn relay_fanout_sweep() {
    let _guard = crate::p2p::swarm_socket_tests::exclusive();
    crate::p2p::swarm_socket_tests::trace();

    let mut shape = Corpus::medium();
    shape.cuts = 12;
    shape.blocks_per_cut = 16;
    let prepared = prepare_cached(shape);

    let mut results = Vec::new();
    for fanout in [4_usize, 6, 8, RELAY_FANOUT_ALL] {
        let label = if fanout == RELAY_FANOUT_ALL {
            "all".to_string()
        } else {
            fanout.to_string()
        };
        let (echo, behind) = run_prepared(
            &format!("fanout {label}"),
            &prepared,
            43,
            CADENCE,
            Topology {
                count: SWEEP_NODES,
                links: mesh(SWEEP_NODES),
                fanout,
                require_head: false,
            },
        );
        results.push((label, echo, behind));
    }

    println!(
        "
{:<8} {:>10} {:>14}",
        "fanout", "cut echo", "nodes behind"
    );
    for (label, echo, behind) in &results {
        println!("{label:<8} {echo:>10.2} {behind:>14}");
    }
    let _ = std::fs::remove_dir_all(&prepared.image);
}

#[test]
#[ignore = "measurement; run with --release --ignored --test-threads=1"]
fn multi_peer_serving() {
    let _guard = crate::p2p::swarm_socket_tests::exclusive();
    crate::p2p::swarm_socket_tests::trace();

    let shape = Corpus::saturated();
    let prepared = prepare_cached(shape);
    let served = served_image(&prepared, shape);
    let target = prepared
        .batches
        .last()
        .expect("a corpus")
        .registration_height;

    // Check the server can answer from disk before blaming the network.
    {
        let chain = crate::chain::bootstrap::ChainStore::open(&served, &prepared.fixture.manifest)
            .expect("the served image opens");
        let node = crate::chain::engine::CutEngine::new(chain, Vec::new()).expect("it starts");
        let head = node.chain().finalized_head().unwrap().height();
        let range = node.cuts_from(head - 3, 4).expect("a range from disk");
        println!("server head {head}, serves {} cuts from disk", range.len());
        let named: Vec<_> = range
            .iter()
            .flat_map(|cut| cut.registrations.iter().copied())
            .collect();
        let held = named
            .iter()
            .filter(|id| node.retained_work(**id).unwrap().is_some())
            .count();
        println!("of {} bodies those cuts name, it holds {held}", named.len());
    }

    crate::p2p::swarm::trace::reset();
    let runtime = runtime();
    let (outcome, ingress, paths, peers, agreement) = runtime.block_on(async {
        let nodes = nodes_from(&prepared, NODES, 0, Some(&served));
        // All three dial the server, so none waits on another to catch up.
        let links: Vec<Vec<usize>> = (0..NODES)
            .map(|index| if index == 0 { Vec::new() } else { vec![0] })
            .collect();
        start(&nodes, &links, RELAY_FANOUT_ALL);
        tokio::time::sleep(Duration::from_secs(3)).await;
        let outcome = serve(&nodes, target, ACCEPTANCE_BUDGET).await;
        let ingress: Vec<u64> = nodes.iter().map(|n| n.metrics.ingress_bytes()).collect();
        let paths: Vec<_> = nodes.iter().map(|n| n.path.clone()).collect();
        let peers: Vec<_> = nodes.iter().map(|n| n.peer.peer_id).collect();
        // However far a follower got, it holds there the cut the server finalized at that height.
        let agreement: Vec<bool> = nodes[1..]
            .iter()
            .map(|node| {
                let head = node.host.head().expect("a follower's finalized head");
                let served = nodes[0]
                    .host
                    .cuts_from(head.height(), 1)
                    .expect("the server's cut at that height");
                served.first().is_some_and(|cut| {
                    cut.candidate.id() == head.cut_id()
                        && cut.candidate.commitment().post_state_root() == head.state_root()
                })
            })
            .collect();
        (outcome, ingress, paths, peers, agreement)
    });
    runtime.shutdown_timeout(Duration::from_secs(5));

    let seconds = outcome.elapsed.as_secs_f64();
    let total: u64 = ingress[1..].iter().sum();
    println!(
        "
one producer, three followers, nothing being built"
    );
    println!("target {target}, heads {:?}, {seconds:.1} s", outcome.heads);
    for (index, bytes) in ingress.iter().enumerate().skip(1) {
        println!(
            "node{index} took in {} MiB at {:.2} MB/s",
            bytes / (1024 * 1024),
            *bytes as f64 / seconds / 1_000_000.0
        );
    }
    println!(
        "served {:.2} MB/s, three followers at the full rate need 10.8",
        total as f64 / seconds / 1_000_000.0
    );

    for (index, peer) in peers.iter().enumerate() {
        println!(
            "
node{index} last transitions (head {}):",
            outcome.heads[index]
        );
        for line in crate::p2p::swarm::trace::verdicts(*peer) {
            println!("  {line}");
        }
        println!("  ...");
        for line in crate::p2p::swarm::trace::longest_pause(*peer) {
            println!("  {line}");
        }
    }

    for path in paths {
        let _ = std::fs::remove_dir_all(path);
    }
    let _ = std::fs::remove_dir_all(&prepared.image);
    println!("followers holding the server's cut and state root at their head: {agreement:?}");
    assert!(
        agreement.iter().all(|same| *same),
        "a follower holds another cut or state root than the server: {agreement:?}"
    );
    assert!(
        outcome.heads.iter().all(|head| *head == target),
        "every follower must reach the served head: {:?}",
        outcome.heads
    );
}

#[test]
fn every_message_class_is_named() {
    assert!(MessageClass::ALL.len() > 5);
}

fn measured_outbound(host: &crate::p2p::host::NodeHost) -> (usize, usize) {
    let status = host.network_status();
    let authenticated = status.peers.iter().filter(|peer| peer.authenticated);
    let total = authenticated.clone().count();
    let outbound = authenticated
        .filter(|peer| peer.outbound == Some(true))
        .count();
    (total, outbound)
}

/// A localhost workload measurement, not independent shipping processes or a WAN model.
fn localhost_fifty_work(role: &'static str, peers: usize) {
    let _guard = crate::p2p::swarm_socket_tests::exclusive();
    crate::p2p::swarm_socket_tests::trace();
    let payments: usize = 24 * 125 * 10;
    let shape = Corpus {
        network: tenrai_traidag::Network::Testnet,
        // The existing two prefill rounds each fan an input out eight ways.
        spenders: payments.div_ceil(8 * 8),
        cuts: 24,
        blocks_per_cut: 125,
        per_body: 10,
    };
    let prepared = prepare_cached(shape);
    let profile = prepared
        .fixture
        .manifest
        .build()
        .expect("the synthetic testnet manifest builds")
        .0
        .genesis();
    let operating = profile.operating_work();
    let rate = operating.rate();
    assert_eq!(rate.work_blocks_per_second(), 50);
    assert_eq!(rate.target_cut_interval_millis(), 2_500);
    assert_eq!(operating.registration_block_cap(), 250);
    assert_eq!(operating.execution_block_cap(), 256);
    assert_eq!(
        profile.committee_limits().max_active_validators,
        SEATS as u32
    );
    assert_eq!(prepared.members.len(), SEATS);
    assert_eq!(
        profile.execution_rules().tenq_profile(),
        tenrai_traidag::TenQProfile::Production2GiB,
    );
    let cadence = Duration::from_millis(u64::from(rate.target_cut_interval_millis()));
    println!("synthetic Testnet profile: production2GiB TenQ,64 fixture seats, one shared dataset");
    println!(
        "prepared outside timing: prefill {} ms, signing {} ms, mining {} ms, image {} MiB",
        prepared.prefill_millis,
        prepared.sign_millis,
        prepared.mine_millis,
        prepared.image_bytes / (1024 * 1024),
    );

    let runtime = runtime();
    let paths = runtime.block_on(async {
        let nodes = nodes(&prepared, peers + 1, SEATS);
        let expected: Vec<String> = nodes[1..].iter().map(|node| node.peer.peer_id.to_string()).collect();
        let mut tasks = Vec::new();
        // Give dial hints only to the center.
        // Disable discovery to preserve the test's star topology.
        // Use bootstrap role on listeners without dial sources.
        for index in (0..nodes.len()).rev() {
            let node = &nodes[index];
            let seeds = if index == 0 {
                nodes[1..].iter().map(|other| other.peer.clone()).collect()
            } else {
                Vec::new()
            };
            let mut settings = crate::p2p::swarm_socket_tests::config(
                vec![node.listen.clone()],
                seeds,
                if index == 0 { role } else { "bootstrap" },
                false,
            );
            if index == 0 {
                settings
                    .configure_capacity(role, None, Some(u32::try_from(peers).unwrap()))
                    .expect("the requested standard8/bootstrap12 cap is supported");
            }
            let host = node.host.clone();
            let path = node.path.clone();
            tasks.push((index, tokio::spawn(async move {
                crate::p2p::swarm::run_public_swarm(host, path, settings).await
            })));
        }
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                for (index, task) in &mut tasks {
                    if task.is_finished() {
                        panic!("node{index} swarm stopped during startup: {:?}", task.await);
                    }
                }
                let status = nodes[0].host.network_status();
                if measured_outbound(&nodes[0].host) == (peers, peers)
                    && status.peers.iter().filter(|peer| peer.authenticated)
                        .all(|peer| expected.contains(&peer.peer_id))
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or_else(|error| {
            let observed: Vec<_> = nodes.iter().enumerate().map(|(index, node)| {
                (index, node.host.network_status().swarm_running, measured_outbound(&node.host))
            }).collect();
            panic!("{role} center expected {peers} authenticated outbound peers: {error}; per-node (index, running, (authenticated, outbound)) {observed:?}");
        });

        let center = nodes[0].host.clone();
        let (stop, mut stopped) = tokio::sync::oneshot::channel::<()>();
        let sampler = tokio::spawn(async move {
            let (mut minimum, mut maximum) = ((usize::MAX, usize::MAX), (0_usize, 0_usize));
            let mut unexpected = false;
            let mut samples = 0_usize;
            let mut tick = tokio::time::interval(Duration::from_millis(100));
            loop {
                tokio::select! {
                    _ = tick.tick() => {
                        let counts = measured_outbound(&center);
                        minimum = (minimum.0.min(counts.0), minimum.1.min(counts.1));
                        maximum = (maximum.0.max(counts.0), maximum.1.max(counts.1));
                        unexpected |= center.network_status().peers.iter().any(|peer| {
                            peer.authenticated && !expected.contains(&peer.peer_id)
                        });
                        samples += 1;
                    }
                    _ = &mut stopped => break,
                }
            }
            (minimum, maximum, samples, unexpected)
        });
        let before: Vec<_> = nodes.iter().map(|node| (
            node.metrics.ingress_bytes(), node.metrics.egress_bytes(), node.metrics.work(), node.metrics.cuts(),
        )).collect();
        let outcome = drive(&nodes, &prepared, cadence).await;
        let _ = stop.send(());
        let (minimum, maximum, samples, unexpected) = sampler.await.expect("the peer sampler finishes");
        let accepted = nodes[0].metrics.work().unique - before[0].2.unique;
        let target = prepared.batches.last().expect("a measured corpus").registration_height;
        let head = nodes[0].host.head().expect("the producer's actual head");
        println!(
            "localhost {role}: nominal 50 Work/s, actual unique accepted {accepted} / {:.3} s = {:.3} Work/s; submitted payments {}",
            outcome.elapsed.as_secs_f64(), accepted as f64 / outcome.elapsed.as_secs_f64(), outcome.payments,
        );
        println!(
            "center (authenticated total, outbound) min {minimum:?}, max {maximum:?}, samples {samples}; driver late counter {}",
            outcome.late,
        );
        println!("bytes/echo/recorded peaks below include the driver's final 20s drain budget; accepted-rate denominator excludes that drain");
        for (index, node) in nodes.iter().enumerate() {
            let actual = node.host.head().expect("each actual finalized head");
            let work = node.metrics.work();
            let cuts = node.metrics.cuts();
            let echo = crate::p2p::metrics::ObjectTotals {
                unique: cuts.unique - before[index].3.unique,
                duplicate: cuts.duplicate - before[index].3.duplicate,
            }.amplification();
            let pressure = node.metrics.pressure();
            println!(
                "node{index}: height {} cut {:?} root {:?}; rx {} tx {} work_unique {} work_duplicates {} cut_echo {:.3} peak_pending_cuts {} peak_queued_work {} final_queued_work {}",
                actual.height(), actual.cut_id(), actual.state_root(),
                node.metrics.ingress_bytes() - before[index].0, node.metrics.egress_bytes() - before[index].1,
                work.unique - before[index].2.unique, work.duplicate - before[index].2.duplicate, echo,
                pressure.peak_pending_cuts, pressure.peak_queued_work, pressure.queued_work,
            );
            assert_eq!(actual, head, "every peer must hold the same full finalized head and state root");
        }
        assert_eq!(head.height(), target, "the actual head reaches the measured final cut");
        assert_eq!(accepted, (shape.cuts * shape.blocks_per_cut) as u64, "all offered Work is uniquely accepted");
        assert_eq!(outcome.work as u64, accepted, "successful submissions are unique, not Known replies");
        assert!(samples > 0 && !unexpected, "sample only the intended authenticated peers");
        assert_eq!(minimum, (peers, peers), "the requested peers remain established in samples");
        assert_eq!(maximum, (peers, peers), "no extra peers contaminate the measurement");
        for (_, task) in tasks {
            task.abort();
            let _ = task.await;
        }
        nodes.iter().map(|node| node.path.clone()).collect::<Vec<_>>()
    });
    runtime.shutdown_timeout(Duration::from_secs(5));
    for path in paths {
        let _ = std::fs::remove_dir_all(path);
    }
    let _ = std::fs::remove_dir_all(&prepared.image);
}

#[test]
#[ignore = "localhost measurement; run with --release --ignored --test-threads=1"]
fn localhost_fifty_work_standard_eight_outbound() {
    localhost_fifty_work("standard", 8);
}

#[test]
#[ignore = "localhost measurement; run with --release --ignored --test-threads=1"]
fn localhost_fifty_work_bootstrap_twelve_outbound() {
    localhost_fifty_work("bootstrap", 12);
}
