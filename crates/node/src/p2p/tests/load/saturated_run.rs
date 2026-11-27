use super::load_fixture::seats_of;
use super::prefill::{build_dataset, directory, share_dataset};
use super::process_stats::{ProcessStats, sample};
use super::saturated::{Batch, Prepared, copy_tree};
use crate::chain::bootstrap::ChainStore;
use crate::chain::engine::EngineLock;
use crate::chain::engine::{CommitteeSeat, CutEngine};
use crate::p2p::host::NodeHost;
use crate::p2p::metrics::SwarmMetrics;
use crate::p2p::swarm::{SwarmPeer, run_public_swarm};
use crate::p2p::swarm_socket_tests::{Transport, config, identity, listen_addr_on, pinned};
use libp2p::Multiaddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tenrai_traidag::OperatingWorkProfile;

pub(crate) const CADENCE: Duration = Duration::from_millis(
    OperatingWorkProfile::testnet_100()
        .rate()
        .target_cut_interval_millis() as u64,
);
const POLL: Duration = Duration::from_millis(5);
const DRAIN: Duration = Duration::from_secs(20);

pub(crate) struct Node {
    pub(crate) host: NodeHost,
    pub(crate) metrics: Arc<SwarmMetrics>,
    pub(crate) path: PathBuf,
    pub(crate) peer: SwarmPeer,
    pub(crate) listen: Multiaddr,
}

pub(crate) struct Outcome {
    pub(crate) cuts: u64,
    pub(crate) payments: usize,
    pub(crate) work: usize,
    pub(crate) elapsed: Duration,
    pub(crate) heads: Vec<u64>,
    pub(crate) propagation: Vec<u128>,
    pub(crate) produce_millis: Vec<u128>,
    pub(crate) stats: ProcessStats,
    pub(crate) late: usize,
}

pub(crate) fn nodes(prepared: &Prepared, count: usize, signers: usize) -> Vec<Node> {
    nodes_from(prepared, count, signers, None)
}

pub(crate) fn nodes_from(
    prepared: &Prepared,
    count: usize,
    signers: usize,
    served: Option<&PathBuf>,
) -> Vec<Node> {
    let dataset = {
        let path = directory("saturated-seedcache");
        copy_tree(&prepared.image, &path);
        let chain = ChainStore::open(&path, &prepared.fixture.manifest).expect("the image opens");
        let mut node = CutEngine::new(chain, Vec::new()).expect("the engine starts");
        let threads = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(4);
        let (_, dataset) = build_dataset(&mut node, threads);
        drop(node);
        let _ = std::fs::remove_dir_all(&path);
        dataset
    };

    (0..count)
        .map(|index| {
            let path = directory(&format!("saturated-node{index}"));
            let source = match served {
                Some(served) if index == 0 => served,
                _ => &prepared.image,
            };
            copy_tree(source, &path);
            let chain =
                ChainStore::open(&path, &prepared.fixture.manifest).expect("the image opens");
            let seats: Vec<CommitteeSeat> = if index == 0 && served.is_none() {
                seats_of(&chain, &prepared.members)
                    .into_iter()
                    .take(signers)
                    .collect()
            } else {
                Vec::new()
            };
            let mut engine = CutEngine::new(chain, seats).expect("the engine starts");
            share_dataset(&mut engine, dataset.clone());

            let host = NodeHost::new(Arc::new(EngineLock::new(engine)));
            let identity = identity(&path);
            let listen = listen_addr_on(Transport::Tcp, &format!("127.0.0.{}", index + 1));
            Node {
                metrics: host.metrics(),
                peer: SwarmPeer {
                    peer_id: identity.peer_id,
                    node_identity: identity.node_identity,
                    addresses: vec![pinned(&listen, identity.peer_id)],
                },
                host,
                path,
                listen,
            }
        })
        .collect()
}

pub(crate) fn start(nodes: &[Node], links: &[Vec<usize>], fanout: usize) {
    for index in 0..nodes.len() {
        start_one(nodes, links, fanout, index);
    }
}

pub(crate) fn start_one(
    nodes: &[Node],
    links: &[Vec<usize>],
    fanout: usize,
    index: usize,
) -> tokio::task::JoinHandle<()> {
    let node = &nodes[index];
    let peers: Vec<SwarmPeer> = links[index]
        .iter()
        .map(|other| nodes[*other].peer.clone())
        .collect();
    let role = if peers.is_empty() {
        "bootstrap"
    } else {
        "standard"
    };
    let mut settings = config(vec![node.listen.clone()], peers, role, true);
    settings
        .set_relay_fanout(fanout)
        .expect("a supported relay fanout");
    let host = node.host.clone();
    let dir = node.path.clone();
    tokio::spawn(async move {
        let _ = run_public_swarm(host, dir, settings).await;
    })
}

/// A refused block is reported; a batch the node refuses whole does not fit this chain, so the
/// run would measure far less work than it claims and stops instead.
async fn feed(node: &Node, index: usize, batch: &Batch, over: Duration) -> usize {
    let per = over
        .checked_div(batch.work.len() as u32)
        .unwrap_or(Duration::ZERO);
    let mut accepted = 0_usize;
    let mut first_refusal = None;
    let started = Instant::now();
    for (offset, (header, body)) in batch.work.iter().enumerate() {
        match node.host.submit_live_work(header.clone(), body.clone()) {
            Ok(_) => accepted += 1,
            Err(error) => {
                first_refusal.get_or_insert_with(|| error.to_string());
            }
        }
        let due = started + per * (offset as u32 + 1);
        if let Some(wait) = due.checked_duration_since(Instant::now()) {
            tokio::time::sleep(wait).await;
        }
    }
    if let Some(reason) = first_refusal {
        let refused = batch.work.len() - accepted;
        println!(
            "batch {index}: {refused} of {} blocks refused, first: {reason}",
            batch.work.len()
        );
        assert!(
            accepted > 0,
            "every block of batch {index} was refused ({reason}): the corpus does not fit this chain"
        );
    }
    accepted
}

async fn await_followers(nodes: &[Node], height: u64, budget: Duration) -> Option<u128> {
    let started = Instant::now();
    while started.elapsed() < budget {
        let behind = nodes[1..]
            .iter()
            .filter(|node| node.host.head().map(|head| head.height()).ok() != Some(height))
            .count();
        if behind == 0 {
            return Some(started.elapsed().as_micros());
        }
        tokio::time::sleep(POLL).await;
    }
    None
}

pub(crate) async fn serve(nodes: &[Node], target: u64, budget: Duration) -> Outcome {
    let before = sample().unwrap_or_default();
    let started = Instant::now();
    let watch = async {
        let mut last: Vec<u64> = vec![0; nodes.len()];
        while started.elapsed() < budget {
            let now: Vec<u64> = nodes
                .iter()
                .map(|node| node.host.head().map(|head| head.height()).unwrap_or(0))
                .collect();
            if now != last {
                println!("{:>6.1}s heads {now:?}", started.elapsed().as_secs_f64());
                last = now;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    };
    let reached = tokio::select! {
        reached = await_followers(nodes, target, budget) => reached,
        () = watch => None,
    };
    Outcome {
        cuts: 0,
        payments: 0,
        work: 0,
        elapsed: started.elapsed(),
        heads: nodes
            .iter()
            .map(|node| node.host.head().map(|head| head.height()).unwrap_or(0))
            .collect(),
        propagation: reached.into_iter().collect(),
        produce_millis: Vec::new(),
        stats: sample().unwrap_or_default().since(before),
        late: 0,
    }
}

pub(crate) async fn drive(nodes: &[Node], prepared: &Prepared, cadence: Duration) -> Outcome {
    drive_batches(nodes, &prepared.batches, cadence).await
}

pub(crate) async fn drive_batches(nodes: &[Node], batches: &[Batch], cadence: Duration) -> Outcome {
    let before = sample().unwrap_or_default();
    let started = Instant::now();
    let mut propagation = Vec::new();
    let mut produce_millis = Vec::new();
    let mut payments = 0_usize;
    let mut work = 0_usize;
    let mut late = 0_usize;
    let mut cuts = 0_u64;

    for (index, batch) in batches.iter().enumerate() {
        let tick = started + cadence * (index as u32 + 1);
        work += feed(&nodes[0], index, batch, cadence.mul_f32(0.8)).await;

        let produced = Instant::now();
        // This fixture owns every committee seat. Use its real signed receipt
        // on non-development profiles, through the normal candidate installer.
        let head = {
            let shared = nodes[0].host.shared_engine();
            let mut engine = shared.write().expect("the fixture engine is healthy");
            engine
                .advance_seated_for_test()
                .expect("the committee certifies and installs a cut")
                .head
        };
        nodes[0]
            .host
            .announce_finalized_cut(head)
            .expect("the installed cut is announced after releasing the engine");
        produce_millis.push(produced.elapsed().as_millis());
        cuts += 1;
        payments += batch
            .work
            .iter()
            .map(|(_, body)| body.transactions().len())
            .sum::<usize>();

        if let Some(micros) = await_followers(nodes, head.height(), cadence).await {
            propagation.push(micros);
        } else {
            late += 1;
        }
        if let Some(wait) = tick.checked_duration_since(Instant::now()) {
            tokio::time::sleep(wait).await;
        }
    }

    let elapsed = started.elapsed();
    // Give the final cut the same delivery budget as the others.
    let head = nodes[0].host.head().map(|head| head.height()).unwrap_or(0);
    let drained = await_followers(nodes, head, DRAIN).await;
    if drained.is_some() && late > 0 {
        late -= 1;
    }
    let stats = sample().unwrap_or_default().since(before);
    Outcome {
        cuts,
        payments,
        work,
        elapsed,
        heads: nodes
            .iter()
            .map(|node| node.host.head().map(|head| head.height()).unwrap_or(0))
            .collect(),
        propagation,
        produce_millis,
        stats,
        late,
    }
}

pub(crate) fn percentile(sorted: &[u128], hundredths: usize) -> u128 {
    if sorted.is_empty() {
        return 0;
    }
    let at = (sorted.len() * hundredths / 100).min(sorted.len() - 1);
    sorted[at]
}
