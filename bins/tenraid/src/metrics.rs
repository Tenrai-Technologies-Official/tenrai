use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc, RwLock,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Instant,
};
use tenrai_metrics::{Exposition, Kind};
use tenrai_node::{
    CutStep, NodeEvent, NodeHost, ProposalGrace, SharedCutEngine, Submitted, TraiDagChainStore,
    sync_status,
};
use tokio::sync::broadcast::{Receiver, error::RecvError};

mod memory;
mod reads;

const SUBMISSIONS: &str = "tenrai_node_submissions_total";
const STEPS: &str = "tenrai_node_cut_step_seconds";
const GRACES: &str = "tenrai_node_proposal_graces_total";

/// Scrape data available without waiting for the engine lock. Read the head
/// from storage, cut counters from events and pool sizes with a try-lock.
struct NodeMetrics {
    node: NodeHost,
    engine: SharedCutEngine,
    chain: TraiDagChainStore,
    network: &'static str,
    started: Instant,
    cuts: AtomicU64,
    registered: AtomicU64,
    executed: AtomicU64,
    rewards: AtomicU64,
    memory: RwLock<Option<Arc<memory::Sample>>>,
}

pub(crate) async fn serve(
    bind: SocketAddr,
    node: NodeHost,
    engine: SharedCutEngine,
    chain: TraiDagChainStore,
    network: &'static str,
) -> io::Result<SocketAddr> {
    let events = engine
        .read()
        .ok()
        .and_then(|engine| engine.subscribe_events().ok())
        .map(|(_, receiver)| receiver);
    let metrics = Arc::new(NodeMetrics {
        node,
        engine,
        chain,
        network,
        started: Instant::now(),
        cuts: AtomicU64::new(0),
        registered: AtomicU64::new(0),
        executed: AtomicU64::new(0),
        rewards: AtomicU64::new(0),
        memory: RwLock::new(None),
    });
    let renderer = Arc::clone(&metrics);
    let address = tenrai_metrics::serve(bind, move || renderer.render()).await?;
    tokio::spawn(memory::collect(Arc::downgrade(&metrics)));
    if let Some(events) = events {
        tokio::spawn(count(metrics, events));
    }
    Ok(address)
}

async fn count(metrics: Arc<NodeMetrics>, mut events: Receiver<NodeEvent>) {
    loop {
        match events.recv().await {
            Ok(NodeEvent::CutFinalized(cut)) => {
                metrics.cuts.fetch_add(1, Relaxed);
                metrics
                    .registered
                    .fetch_add(u64::from(cut.registered_work), Relaxed);
                metrics
                    .executed
                    .fetch_add(u64::from(cut.executed_work), Relaxed);
                metrics.rewards.fetch_add(cut.rewards.len() as u64, Relaxed);
            }
            Ok(_) | Err(RecvError::Lagged(_)) => {}
            Err(RecvError::Closed) => return,
        }
    }
}

impl NodeMetrics {
    fn render(&self) -> String {
        let mut out = Exposition::new();
        out.family("tenrai_node_info", Kind::Gauge, "Node build and network")
            .sample(
                "tenrai_node_info",
                &[
                    ("version", env!("CARGO_PKG_VERSION")),
                    ("network", self.network),
                ],
                1_u64,
            )
            .gauge(
                "tenrai_node_uptime_seconds",
                "Seconds since the node started",
                self.started.elapsed().as_secs(),
            );
        if let Ok(head) = self.chain.finalized_head() {
            let sync = sync_status(&self.node, head.height());
            out.gauge(
                "tenrai_node_finalized_height",
                "Height of the newest finalized cut",
                head.height(),
            )
            .gauge(
                "tenrai_node_synced",
                "1 while the node is no further behind its peers than the sync tolerance",
                sync.synced,
            )
            .gauge("tenrai_node_peers", "Authenticated peers", sync.peers);
            if let Some(best) = sync.best_peer_height {
                out.gauge(
                    "tenrai_node_best_peer_height",
                    "Highest finalized height a peer reported",
                    best,
                );
            }
        }
        self.cuts(&mut out);
        self.pools(&mut out);
        self.network_traffic(&mut out);
        self.steps(&mut out);
        reads::render(&mut out, &self.chain);
        let memory = self.memory.read().ok().and_then(|sample| sample.clone());
        if let Some(memory) = memory {
            memory.render(&mut out);
        }
        out.finish()
    }

    fn cuts(&self, out: &mut Exposition) {
        out.counter(
            "tenrai_node_cuts_total",
            "Cuts finalized since the node started",
            self.cuts.load(Relaxed),
        )
        .counter(
            "tenrai_node_registered_blocks_total",
            "Work blocks registered by those cuts",
            self.registered.load(Relaxed),
        )
        .counter(
            "tenrai_node_executed_blocks_total",
            "Work blocks executed by those cuts",
            self.executed.load(Relaxed),
        )
        .counter(
            "tenrai_node_paid_rewards_total",
            "Block rewards those cuts paid",
            self.rewards.load(Relaxed),
        )
        .family(
            SUBMISSIONS,
            Kind::Counter,
            "Transactions and work blocks handed to this node's API, by the answer",
        );
        let (transactions, blocks) = self.node.submissions().totals();
        for (kind, counts) in [("transaction", transactions), ("block", blocks)] {
            submitted(out, kind, &counts);
        }
    }

    fn pools(&self, out: &mut Exposition) {
        let sizes = self
            .engine
            .try_read()
            .ok()
            .map(|engine| (engine.mempool().len(), engine.pool().len()));
        out.family(
            "tenrai_node_mempool_transactions",
            Kind::Gauge,
            "Transactions waiting in the mempool; left out while the engine is busy",
        );
        if let Some((mempool, _)) = sizes {
            out.sample("tenrai_node_mempool_transactions", &[], mempool);
        }
        out.family(
            "tenrai_node_work_pool_blocks",
            Kind::Gauge,
            "Work blocks held until a cut registers and executes them; left out while the engine is busy",
        );
        if let Some((_, pool)) = sizes {
            out.sample("tenrai_node_work_pool_blocks", &[], pool);
        }
    }

    fn network_traffic(&self, out: &mut Exposition) {
        let swarm = self.node.metrics();
        let pressure = swarm.pressure();
        out.counter(
            "tenrai_node_p2p_received_bytes_total",
            "Bytes received from peers",
            swarm.ingress_bytes(),
        )
        .counter(
            "tenrai_node_p2p_sent_bytes_total",
            "Bytes sent to peers",
            swarm.egress_bytes(),
        )
        .gauge(
            "tenrai_node_p2p_queued_cuts",
            "Cuts received from peers and not yet applied",
            pressure.pending_cuts,
        )
        .gauge(
            "tenrai_node_p2p_queued_blocks",
            "Work blocks from peers queued or being checked",
            pressure.queued_work + pressure.inflight_work,
        );
        let traffic = swarm
            .traffic()
            .map(|(class, totals)| (class.replace(' ', "_"), totals))
            .collect::<Vec<_>>();
        out.family(
            "tenrai_node_p2p_class_received_bytes_total",
            Kind::Counter,
            "Bytes received from peers, by message class",
        );
        for (class, totals) in &traffic {
            out.sample(
                "tenrai_node_p2p_class_received_bytes_total",
                &[("class", class.as_str())],
                totals.rx_bytes,
            );
        }
        out.family(
            "tenrai_node_p2p_class_sent_bytes_total",
            Kind::Counter,
            "Bytes sent to peers, by message class",
        );
        for (class, totals) in &traffic {
            out.sample(
                "tenrai_node_p2p_class_sent_bytes_total",
                &[("class", class.as_str())],
                totals.tx_bytes,
            );
        }
    }

    fn steps(&self, out: &mut Exposition) {
        let timings = self.node.cut_timings();
        out.family(
            STEPS,
            Kind::Histogram,
            "Seconds the steps of producing or following one cut took",
        );
        for step in CutStep::ALL {
            out.buckets(STEPS, &[("step", step.name())], timings.histogram(step));
        }
        out.family(
            GRACES,
            Kind::Counter,
            "Proposal waits that went on for their grace, and those whose proposal still did not come",
        );
        for grace in ProposalGrace::ALL {
            out.sample(GRACES, &[("end", grace.name())], timings.graces(grace));
        }
    }
}

fn submitted(out: &mut Exposition, kind: &str, counts: &Submitted) {
    for (result, value) in [
        ("accepted", counts.accepted),
        ("known", counts.known),
        ("rejected", counts.rejected),
    ] {
        out.sample(SUBMISSIONS, &[("kind", kind), ("result", result)], value);
    }
}

#[cfg(test)]
#[path = "tests/metrics.rs"]
mod tests;
