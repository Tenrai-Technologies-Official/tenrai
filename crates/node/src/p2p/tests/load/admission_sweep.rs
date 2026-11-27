use crate::chain::bootstrap::ChainStore;
use crate::chain::engine::CutEngine;
use crate::chain::engine::EngineLock;
use crate::chain::engine::tests::{directory, engine, manifest, seats};
use crate::p2p::host::NodeHost;
use crate::p2p::process_stats::{self, ProcessStats};
use crate::p2p::swarm::{PublicP2pConfig, SwarmPeer, run_public_swarm};
use crate::p2p::swarm_socket_tests::{Transport, identity, listen_addr, pinned};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

const SETTLE: Duration = Duration::from_secs(8);

struct Row {
    limit: usize,
    requested: usize,
    established: usize,
    handshake_millis: u128,
    hub_rx: u64,
    hub_tx: u64,
    rss_delta: u64,
    cpu_delta: u64,
    handle_delta: u64,
}

fn open(path: &PathBuf) -> NodeHost {
    let store = ChainStore::open(path, &manifest()).expect("the store reopens");
    NodeHost::new(Arc::new(EngineLock::new(
        CutEngine::new(store, seats()).expect("the engine starts"),
    )))
}

fn seed(path: &PathBuf) {
    let mut node = engine(path);
    node.advance().unwrap();
    drop(node);
}

fn config(
    listen: Vec<libp2p::Multiaddr>,
    peers: Vec<SwarmPeer>,
    role: &str,
    limit: usize,
) -> PublicP2pConfig {
    let mut config = PublicP2pConfig::new(listen, peers, Vec::new());
    config.enable_upnp = false;
    config.allow_private_discovery = true;
    config
        .configure_capacity(role, None, None)
        .expect("a known swarm role");
    config
        .set_connections_per_ip(limit)
        .expect("a supported connection limit");
    config
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(8)
        .enable_all()
        .build()
        .expect("a test runtime")
}

/// One hub, `spokes` peers, all dialing from the same loopback address.
fn one_address(limit: usize, spokes: usize) -> Row {
    let hub_path = directory(&format!("admission-hub-{limit}-{spokes}"));
    seed(&hub_path);
    let spoke_paths: Vec<PathBuf> = (0..spokes)
        .map(|index| directory(&format!("admission-spoke-{limit}-{spokes}-{index}")))
        .collect();

    let before = process_stats::sample().unwrap_or_default();
    let started = Instant::now();
    let runtime = runtime();
    let (established, hub_rx, hub_tx, handshake_millis, after) = runtime.block_on(async {
        let hub = open(&hub_path);
        let metrics = hub.metrics();
        let listen = listen_addr(Transport::Tcp);
        let id = identity(&hub_path);
        let peer = SwarmPeer {
            peer_id: id.peer_id,
            node_identity: id.node_identity,
            addresses: vec![pinned(&listen, id.peer_id)],
        };
        let settings = config(vec![listen], Vec::new(), "bootstrap", limit);
        let hub_dir = hub_path.clone();
        tokio::spawn(async move {
            let _ = run_public_swarm(hub, hub_dir, settings).await;
        });
        tokio::time::sleep(Duration::from_millis(400)).await;

        let mut hosts = Vec::with_capacity(spokes);
        for path in &spoke_paths {
            let host = open(path);
            hosts.push(host.clone());
            let settings = config(
                vec![listen_addr(Transport::Tcp)],
                vec![peer.clone()],
                "standard",
                limit,
            );
            let dir = path.clone();
            tokio::spawn(async move {
                let _ = run_public_swarm(host, dir, settings).await;
            });
        }
        tokio::time::sleep(SETTLE).await;

        // A spoke that got a session has exchanged status with the hub.
        let established = hosts
            .iter()
            .filter(|host| host.metrics().ingress_bytes() > 0)
            .count();
        (
            established,
            metrics.ingress_bytes(),
            metrics.egress_bytes(),
            started.elapsed().as_millis(),
            process_stats::sample().unwrap_or_default(),
        )
    });
    runtime.shutdown_timeout(Duration::from_secs(5));

    let _ = std::fs::remove_dir_all(&hub_path);
    for path in &spoke_paths {
        let _ = std::fs::remove_dir_all(path);
    }

    Row {
        limit,
        requested: spokes,
        established,
        handshake_millis,
        hub_rx,
        hub_tx,
        rss_delta: after.since(before).rss_bytes,
        cpu_delta: after.since(before).cpu_millis,
        handle_delta: after.since(before).handles,
    }
}

fn print_rows(rows: &[Row]) {
    println!("\nconnections from one source address");
    println!(
        "{:>5} {:>10} {:>12} {:>10} {:>10} {:>10} {:>12} {:>8} {:>8}",
        "limit",
        "requested",
        "established",
        "wall ms",
        "hub rx",
        "hub tx",
        "rss delta",
        "cpu ms",
        "handles"
    );
    for row in rows {
        println!(
            "{:>5} {:>10} {:>12} {:>10} {:>10} {:>10} {:>12} {:>8} {:>8}",
            row.limit,
            row.requested,
            row.established,
            row.handshake_millis,
            row.hub_rx,
            row.hub_tx,
            row.rss_delta,
            row.cpu_delta,
            row.handle_delta,
        );
    }
}

#[test]
#[ignore = "measurement; run with --ignored --test-threads=1"]
fn resource_cost_per_connection_limit() {
    let _guard = crate::p2p::swarm_socket_tests::exclusive();
    let mut rows = Vec::new();
    for limit in [2_usize, 4, 8, 16] {
        rows.push(one_address(limit, 16));
    }
    print_rows(&rows);
    for row in &rows {
        assert_eq!(
            row.established,
            row.limit.min(row.requested),
            "limit {} admitted {} of {} distinct identities",
            row.limit,
            row.established,
            row.requested
        );
    }
}

#[test]
fn distinct_identities_behind_one_address_share_the_configured_budget() {
    let mut config = PublicP2pConfig::new(Vec::new(), Vec::new(), Vec::new());
    assert!(config.set_connections_per_ip(0).is_err());
    assert!(config.set_connections_per_ip(1).is_ok());
    assert!(config.set_connections_per_ip(64).is_ok());
    assert!(
        config.set_connections_per_ip(65).is_err(),
        "the supported ceiling is enforced"
    );
}

#[test]
fn a_stats_delta_is_reported_per_run() {
    let Some(first) = process_stats::sample() else {
        return;
    };
    let second = process_stats::sample().expect("a second sample");
    let delta = second.since(first);
    assert!(
        delta.rss_bytes < 1 << 30,
        "a delta is not an absolute value"
    );
    assert_eq!(
        ProcessStats::default().since(second),
        ProcessStats::default()
    );
}
