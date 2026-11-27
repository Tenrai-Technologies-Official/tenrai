use crate::p2p::fingerprint_tests::{Fingerprint, differences, fingerprint};
use crate::p2p::saturated::{Corpus, Prepared, SEATS, prepare_cached};
use crate::p2p::saturated_run::{Node, drive_batches, nodes, start_one};
use std::path::PathBuf;
use std::time::Duration;
use tenrai_traidag::Network;

const CADENCE: Duration = Duration::from_millis(900);
const NODES: usize = 4;
const CONVERGE: Duration = Duration::from_secs(60);

fn staggered_links() -> Vec<Vec<usize>> {
    vec![Vec::new(), vec![0], vec![1], vec![2]]
}

async fn converged(nodes: &[Node], height: u64) -> bool {
    let deadline = std::time::Instant::now() + CONVERGE;
    loop {
        let heads: Vec<u64> = nodes
            .iter()
            .map(|node| node.host.head().map(|head| head.height()).unwrap_or(0))
            .collect();
        if heads.iter().all(|head| *head == height) {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

struct Run {
    paths: Vec<PathBuf>,
    height: u64,
    converged: bool,
    behind: Vec<u64>,
}

fn produce_with_a_restart(prepared: &Prepared) -> Run {
    let links = staggered_links();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(4)
        .build()
        .expect("a runtime");
    // The corpus was generated with every fixture seat. Its availability
    // certificate is part of each cut ID, so replay must use the same signers.
    let nodes = nodes(prepared, NODES, SEATS);
    let paths: Vec<PathBuf> = nodes.iter().map(|node| node.path.clone()).collect();

    let outcome = runtime.block_on(async {
        let mut swarms: Vec<_> = (0..NODES)
            .map(|index| start_one(&nodes, &links, 2, index))
            .collect();
        tokio::time::sleep(Duration::from_secs(2)).await;

        let third = prepared.batches.len() / 3;
        drive_batches(&nodes, &prepared.batches[..third], CADENCE).await;

        let last = NODES - 1;
        let leaving = std::mem::replace(&mut swarms[last], tokio::spawn(async {}));
        leaving.abort();
        let _ = leaving.await;

        drive_batches(&nodes, &prepared.batches[third..third * 2], CADENCE).await;
        let behind: Vec<u64> = nodes
            .iter()
            .map(|node| node.host.head().map(|head| head.height()).unwrap_or(0))
            .collect();
        swarms[last] = start_one(&nodes, &links, 2, last);

        drive_batches(&nodes, &prepared.batches[third * 2..], CADENCE).await;
        let height = nodes[0].host.head().unwrap().height();
        let converged = converged(&nodes, height).await;
        (height, converged, behind)
    });
    runtime.shutdown_timeout(Duration::from_secs(5));
    drop(nodes);

    Run {
        paths,
        height: outcome.0,
        converged: outcome.1,
        behind: outcome.2,
    }
}

fn every_node_agrees(network: Network) {
    let _guard = crate::p2p::swarm_socket_tests::exclusive();
    let prepared = prepare_cached(Corpus::determinism(network));
    let run = produce_with_a_restart(&prepared);

    let taken: Vec<Fingerprint> = run
        .paths
        .iter()
        .map(|path| fingerprint(path, &prepared.fixture.manifest))
        .collect();
    for path in &run.paths {
        let _ = std::fs::remove_dir_all(path);
    }
    let _ = std::fs::remove_dir_all(&prepared.image);

    println!(
        "{}: heights at the rejoin {:?}, converged at {}",
        network.as_str(),
        run.behind,
        run.height
    );
    assert!(
        run.converged,
        "{} nodes did not converge on height {}",
        network.as_str(),
        run.height
    );
    assert!(
        run.height >= prepared.batches.len() as u64,
        "the producer installed only {} cuts",
        run.height
    );
    assert!(
        run.behind[NODES - 1] < run.behind[0],
        "the follower that left never fell behind, so nothing was resumed: {:?}",
        run.behind
    );
    for (index, other) in taken.iter().enumerate().skip(1) {
        let diverged = differences(&taken[0], other);
        assert!(
            diverged.is_empty(),
            "{} node{index} diverged from the producer at height {}:\n{}",
            network.as_str(),
            run.height,
            diverged.join("\n")
        );
    }
}

#[test]
#[ignore = "acceptance; run with --release --ignored --test-threads=1"]
fn every_node_agrees_on_the_mainnet_parameters() {
    // Mainnet opens only with its compiled genesis.
    // Development uses the same parameters with a separate genesis.
    every_node_agrees(Network::Development);
}

#[test]
#[ignore = "acceptance; run with --release --ignored --test-threads=1"]
fn every_node_agrees_on_testnet_100() {
    every_node_agrees(Network::Testnet100);
}
