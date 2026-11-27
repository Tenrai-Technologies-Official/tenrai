use crate::chain::bootstrap::ChainStore;
use crate::chain::engine::CutEngine;
use crate::chain::engine::EngineLock;
use crate::chain::engine::tests::{directory, engine, manifest, mine_to, seats};
use crate::p2p::host::NodeHost;
use crate::p2p::metrics::{MessageClass, PressureSample, SwarmMetrics};
use crate::p2p::swarm::{SwarmPeer, run_public_swarm};
use libp2p::Multiaddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tenrai_traidag::FinalizedHead;

use crate::p2p::swarm_socket_tests::{Transport, config, identity, listen_addr_on, pinned};

const RUN: Duration = Duration::from_secs(50);
const SAMPLE: Duration = Duration::from_millis(100);

struct Node {
    host: NodeHost,
    metrics: Arc<SwarmMetrics>,
    path: PathBuf,
    peer: SwarmPeer,
    listen: Multiaddr,
}

struct NodeReport {
    label: String,
    height: u64,
    ingress: u64,
    egress: u64,
    peak_ingress: u64,
    peak_egress: u64,
    classes: Vec<(MessageClass, u64, u64)>,
    work_amplification: f64,
    cut_amplification: f64,
    pressure: PressureSample,
    deferred: u64,
    rejected: u64,
    disconnects: (u64, u64),
}

fn open(path: &PathBuf) -> NodeHost {
    let store = ChainStore::open(path, &manifest()).expect("the store reopens");
    NodeHost::new(Arc::new(EngineLock::new(
        CutEngine::new(store, seats()).expect("the engine starts"),
    )))
}

fn seed(path: &PathBuf, cuts: usize, mine_every: usize) -> FinalizedHead {
    let mut node = engine(path);
    for height in 0..cuts {
        if height > 0 && mine_every > 0 && height.is_multiple_of(mine_every) {
            mine_to(&mut node, u64::try_from(height).unwrap() + 1, [7; 40], 0);
        }
        node.advance().unwrap();
    }
    let head = node.chain().finalized_head().unwrap();
    drop(node);
    head
}

fn start(nodes: &[Node], links: &[Vec<usize>], transport: Transport) {
    for (index, node) in nodes.iter().enumerate() {
        let peers: Vec<SwarmPeer> = links[index]
            .iter()
            .map(|other| nodes[*other].peer.clone())
            .collect();
        let role = if peers.is_empty() {
            "bootstrap"
        } else {
            "standard"
        };
        let host = node.host.clone();
        let dir = node.path.clone();
        let listen = node.listen.clone();
        let _ = transport;
        tokio::spawn(async move {
            let _ = run_public_swarm(host, dir, config(vec![listen], peers, role, true)).await;
        });
    }
}

async fn drive(nodes: &[Node]) -> Vec<(u64, u64)> {
    let mut last: Vec<(u64, u64)> = nodes
        .iter()
        .map(|node| (node.metrics.ingress_bytes(), node.metrics.egress_bytes()))
        .collect();
    let mut peak = vec![(0_u64, 0_u64); nodes.len()];
    let deadline = Instant::now() + RUN;
    while Instant::now() < deadline {
        tokio::time::sleep(SAMPLE).await;
        for (index, node) in nodes.iter().enumerate() {
            let now = (node.metrics.ingress_bytes(), node.metrics.egress_bytes());
            let delta = (now.0 - last[index].0, now.1 - last[index].1);
            peak[index].0 = peak[index].0.max(delta.0);
            peak[index].1 = peak[index].1.max(delta.1);
            last[index] = now;
        }
    }
    peak
}

fn report(nodes: &[Node], peak: &[(u64, u64)], labels: &[&str]) -> Vec<NodeReport> {
    nodes
        .iter()
        .enumerate()
        .map(|(index, node)| {
            let classes = MessageClass::ALL
                .iter()
                .map(|class| {
                    let totals = node.metrics.class(*class);
                    (*class, totals.rx_bytes, totals.tx_bytes)
                })
                .filter(|(_, rx, tx)| *rx > 0 || *tx > 0)
                .collect();
            NodeReport {
                label: labels[index].to_string(),
                height: node.host.head().unwrap().height(),
                ingress: node.metrics.ingress_bytes(),
                egress: node.metrics.egress_bytes(),
                peak_ingress: peak[index].0,
                peak_egress: peak[index].1,
                classes,
                work_amplification: node.metrics.work().amplification(),
                cut_amplification: node.metrics.cuts().amplification(),
                pressure: node.metrics.pressure(),
                deferred: MessageClass::ALL
                    .iter()
                    .map(|class| node.metrics.deferred(*class))
                    .sum(),
                rejected: MessageClass::ALL
                    .iter()
                    .map(|class| node.metrics.rejected_busy(*class))
                    .sum(),
                disconnects: node.metrics.disconnects(),
            }
        })
        .collect()
}

fn print_reports(title: &str, reports: &[NodeReport]) {
    println!(
        "
{title}"
    );
    println!(
        "{:<10} {:>7} {:>12} {:>12} {:>12} {:>12} {:>6} {:>6}",
        "node", "height", "rx bytes", "tx bytes", "peak rx/s", "peak tx/s", "work", "cut"
    );
    for report in reports {
        println!(
            "{:<10} {:>7} {:>12} {:>12} {:>12} {:>12} {:>6.2} {:>6.2}",
            report.label,
            report.height,
            report.ingress,
            report.egress,
            report.peak_ingress * 10,
            report.peak_egress * 10,
            report.work_amplification,
            report.cut_amplification,
        );
    }
    println!(
        "
{:<8} {:>6} {:>8} {:>8} {:>7} {:>8} {:>8} {:>9} {:>6} {:>10}",
        "node",
        "sess",
        "pendcut",
        "peakcut",
        "queued",
        "inflight",
        "valid",
        "deferred",
        "busy",
        "disc/viol"
    );
    for report in reports {
        let pressure = report.pressure;
        println!(
            "{:<8} {:>6} {:>8} {:>8} {:>7} {:>8} {:>8} {:>9} {:>6} {:>10}",
            report.label,
            pressure.sessions,
            pressure.pending_cuts,
            pressure.peak_pending_cuts,
            pressure.queued_work,
            pressure.inflight_work,
            format!(
                "{}/{}",
                pressure.validation_active, pressure.validation_capacity
            ),
            report.deferred,
            report.rejected,
            format!("{}/{}", report.disconnects.0, report.disconnects.1),
        );
    }
    println!("\n{:<10} {:<20} {:>12} {:>12}", "node", "class", "rx", "tx");
    for report in reports {
        for (class, rx, tx) in &report.classes {
            println!(
                "{:<10} {:<20} {:>12} {:>12}",
                report.label,
                class.name(),
                rx,
                tx
            );
        }
    }
}

fn cleanup(nodes: Vec<Node>) {
    for node in nodes {
        drop(node.host);
        let _ = std::fs::remove_dir_all(&node.path);
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(8)
        .enable_all()
        .build()
        .expect("a test runtime")
}

fn measure(title: &str, count: usize, links: Vec<Vec<usize>>, transport: Transport, cuts: usize) {
    let _guard = crate::p2p::swarm_socket_tests::exclusive();
    crate::p2p::swarm_socket_tests::trace();
    let labels: Vec<String> = (0..count).map(|index| format!("node{index}")).collect();
    let label_refs: Vec<&str> = labels.iter().map(String::as_str).collect();

    let source = directory("load-source");
    let head = seed(&source, cuts, 3);

    // Node zero carries the history; everyone else starts empty.
    let paths: Vec<PathBuf> = labels.iter().map(|label| directory(label)).collect();
    copy_into(&source, &paths[0]);

    let runtime = runtime();
    let (reports, nodes) = runtime.block_on(async {
        let nodes: Vec<Node> = paths
            .iter()
            .enumerate()
            .map(|(index, path)| prepare_at(path.clone(), transport, index))
            .collect();
        start(&nodes, &links, transport);
        let peak = drive(&nodes).await;
        (report(&nodes, &peak, &label_refs), nodes)
    });
    runtime.shutdown_timeout(Duration::from_secs(5));

    print_reports(title, &reports);
    assert_eq!(
        reports[0].height,
        head.height(),
        "the seeded node keeps its head"
    );
    cleanup(nodes);
    let _ = std::fs::remove_dir_all(&source);
}

fn prepare_at(path: PathBuf, transport: Transport, index: usize) -> Node {
    let host = open(&path);
    let metrics = host.metrics();
    let _ = index;
    let listen = listen_addr_on(transport, "127.0.0.1");
    let id = identity(&path);
    Node {
        host,
        metrics,
        peer: SwarmPeer {
            peer_id: id.peer_id,
            node_identity: id.node_identity,
            addresses: vec![pinned(&listen, id.peer_id)],
        },
        listen,
        path,
    }
}

fn copy_into(from: &std::path::Path, to: &std::path::Path) {
    let _ = std::fs::remove_dir_all(to);
    crate::p2p::swarm_socket_tests::copy_store(from, to);
}

fn fanout(count: usize, peers: usize) -> Vec<Vec<usize>> {
    (0..count)
        .map(|index| {
            (1..=peers)
                .filter_map(|step| index.checked_sub(step))
                .collect()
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

fn star(count: usize) -> Vec<Vec<usize>> {
    (0..count)
        .map(|index| if index == 0 { Vec::new() } else { vec![0] })
        .collect()
}

#[test]
#[ignore = "measurement; run with --ignored --test-threads=1"]
fn two_nodes_over_tcp() {
    measure("2 nodes, line, TCP", 2, line(2), Transport::Tcp, 8);
}

#[test]
#[ignore = "measurement; run with --ignored --test-threads=1"]
fn two_nodes_over_quic() {
    measure("2 nodes, line, QUIC", 2, line(2), Transport::Quic, 8);
}

#[test]
#[ignore = "measurement; run with --ignored --test-threads=1"]
fn four_nodes_line() {
    measure("4 nodes, line, TCP", 4, line(4), Transport::Tcp, 8);
}

#[test]
#[ignore = "measurement; run with --ignored --test-threads=1"]
fn four_nodes_star() {
    measure("4 nodes, star, TCP", 4, star(4), Transport::Tcp, 8);
}

#[test]
#[ignore = "measurement; run with --ignored --test-threads=1"]
fn eight_nodes_line() {
    measure("8 nodes, line, TCP", 8, line(8), Transport::Tcp, 8);
}

#[test]
#[ignore = "measurement; run with --ignored --test-threads=1"]
fn sixteen_nodes_line() {
    measure("16 nodes, line, TCP", 16, line(16), Transport::Tcp, 8);
}

#[test]
#[ignore = "measurement; run with --ignored --test-threads=1"]
fn eight_nodes_fanout_two() {
    measure("8 nodes, fanout 2, TCP", 8, fanout(8, 2), Transport::Tcp, 8);
}

#[test]
#[ignore = "measurement; run with --ignored --test-threads=1"]
fn eight_nodes_fanout_four() {
    measure("8 nodes, fanout 4, TCP", 8, fanout(8, 4), Transport::Tcp, 8);
}

#[test]
#[ignore = "measurement; run with --ignored --test-threads=1"]
fn eight_nodes_star() {
    measure("8 nodes, star, TCP", 8, star(8), Transport::Tcp, 8);
}

#[test]
#[ignore = "measurement; run with --ignored --test-threads=1"]
fn sixteen_nodes_star() {
    measure("16 nodes, star, TCP", 16, star(16), Transport::Tcp, 8);
}
