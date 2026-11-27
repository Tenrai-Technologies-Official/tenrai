use super::{
    BlockCounts, BlockRecord, BlockStatus, BridgeInfo, ShareCounts, State, Stats, Worker, slot,
};
use serde::Serialize;
use std::{
    collections::BTreeSet,
    sync::atomic::Ordering,
    time::{Instant, UNIX_EPOCH},
};
use tenrai_mining::stratum::Protocol;

#[derive(Clone, Debug, Serialize)]
pub(crate) struct Summary {
    pub(crate) version: &'static str,
    pub(crate) network: String,
    pub(crate) chain_id: String,
    pub(crate) uptime_seconds: u64,
    pub(crate) height: Option<u64>,
    pub(crate) network_hashrate: Option<f64>,
    pub(crate) network_difficulty: Option<f64>,
    pub(crate) hashrate: f64,
    pub(crate) hashrate_1h: f64,
    pub(crate) workers: usize,
    pub(crate) miners: usize,
    pub(crate) connections: u64,
    pub(crate) shares: ShareCounts,
    pub(crate) blocks: BlockCounts,
    pub(crate) last_block_seconds: Option<u64>,
    pub(crate) banned: usize,
    pub(crate) refused: u64,
    /// Only the protocols with a listener.
    pub(crate) protocols: Vec<ProtocolView>,
    pub(crate) stratum: BridgeInfo,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct ProtocolView {
    pub(crate) protocol: &'static str,
    pub(crate) connections: u64,
    pub(crate) shares: ShareCounts,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct WorkerView {
    pub(crate) worker: String,
    pub(crate) address: String,
    pub(crate) agent: String,
    pub(crate) protocol: &'static str,
    pub(crate) online: bool,
    pub(crate) connections: u32,
    pub(crate) hashrate: f64,
    pub(crate) hashrate_1h: f64,
    pub(crate) difficulty: f64,
    pub(crate) fixed_difficulty: bool,
    pub(crate) shares: ShareCounts,
    pub(crate) blocks: BlockCounts,
    pub(crate) last_share_seconds: Option<u64>,
    pub(crate) connected_seconds: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct MinerView {
    pub(crate) address: String,
    pub(crate) hashrate: f64,
    pub(crate) hashrate_1h: f64,
    pub(crate) blocks: BlockCounts,
    pub(crate) workers: Vec<WorkerView>,
    pub(crate) recent_blocks: Vec<BlockView>,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct BlockView {
    pub(crate) block_id: String,
    pub(crate) height: u64,
    pub(crate) address: String,
    pub(crate) worker: String,
    pub(crate) status: BlockStatus,
    pub(crate) reason: Option<String>,
    pub(crate) time: u64,
}

impl Stats {
    pub(crate) fn summary(&self, connections: u64, banned: usize) -> Summary {
        let now = Instant::now();
        let state = self.state.lock().ok();
        let empty = State::default();
        let state = state.as_deref().unwrap_or(&empty);
        let online = state
            .workers
            .values()
            .filter(|worker| worker.connections > 0);
        Summary {
            version: env!("CARGO_PKG_VERSION"),
            network: self.info.network.clone(),
            chain_id: self.info.chain_id.clone(),
            uptime_seconds: self.started.elapsed().as_secs(),
            height: state.network.height,
            network_hashrate: state.network.hashrate,
            network_difficulty: state.network.difficulty,
            hashrate: state
                .workers
                .values()
                .map(|worker| worker.short.rate(now))
                .sum(),
            hashrate_1h: state
                .workers
                .values()
                .map(|worker| worker.long.rate(now))
                .sum(),
            workers: online.clone().count(),
            miners: online
                .map(|worker| worker.address.as_str())
                .collect::<BTreeSet<_>>()
                .len(),
            connections,
            shares: state.shares,
            blocks: state.found,
            last_block_seconds: state.last_block.map(|at| now.duration_since(at).as_secs()),
            banned,
            refused: state.refused,
            protocols: Protocol::ALL
                .into_iter()
                .filter(|protocol| {
                    self.info
                        .listeners
                        .iter()
                        .any(|listener| listener.protocol == protocol.name())
                })
                .map(|protocol| ProtocolView {
                    protocol: protocol.name(),
                    connections: self.connections[slot(protocol)].load(Ordering::Relaxed),
                    shares: state.protocol_shares[slot(protocol)],
                })
                .collect(),
            stratum: self.info.clone(),
        }
    }

    /// Fastest first.
    pub(crate) fn workers(&self) -> Vec<WorkerView> {
        let now = Instant::now();
        let Ok(state) = self.state.lock() else {
            return Vec::new();
        };
        let mut workers: Vec<_> = state
            .workers
            .values()
            .map(|worker| worker.view(now))
            .collect();
        workers.sort_by(|a, b| b.hashrate.total_cmp(&a.hashrate));
        workers
    }

    pub(crate) fn miner(&self, address: &str) -> Option<MinerView> {
        let now = Instant::now();
        let state = self.state.lock().ok()?;
        let workers: Vec<_> = state
            .workers
            .values()
            .filter(|worker| worker.address == address)
            .map(|worker| worker.view(now))
            .collect();
        if workers.is_empty() {
            return None;
        }
        let mut blocks = BlockCounts::default();
        for worker in &workers {
            blocks.accepted += worker.blocks.accepted;
            blocks.stale += worker.blocks.stale;
            blocks.rejected += worker.blocks.rejected;
        }
        Some(MinerView {
            address: address.to_owned(),
            hashrate: workers.iter().map(|worker| worker.hashrate).sum(),
            hashrate_1h: workers.iter().map(|worker| worker.hashrate_1h).sum(),
            blocks,
            recent_blocks: state
                .blocks
                .iter()
                .filter(|record| record.found.address == address)
                .map(BlockRecord::view)
                .collect(),
            workers,
        })
    }

    /// Newest first.
    pub(crate) fn blocks(&self, limit: usize) -> Vec<BlockView> {
        self.state.lock().map_or_else(
            |_| Vec::new(),
            |state| {
                state
                    .blocks
                    .iter()
                    .take(limit)
                    .map(BlockRecord::view)
                    .collect()
            },
        )
    }
}

impl Worker {
    fn view(&self, now: Instant) -> WorkerView {
        WorkerView {
            worker: self.name.clone(),
            address: self.address.clone(),
            agent: self.agent.clone(),
            protocol: self.protocol.name(),
            online: self.connections > 0,
            connections: self.connections,
            hashrate: self.short.rate(now),
            hashrate_1h: self.long.rate(now),
            difficulty: self.difficulty,
            fixed_difficulty: self.fixed,
            shares: self.shares,
            blocks: self.blocks,
            last_share_seconds: self.last_share.map(|at| now.duration_since(at).as_secs()),
            connected_seconds: self.connected.map(|at| now.duration_since(at).as_secs()),
        }
    }
}

impl BlockRecord {
    fn view(&self) -> BlockView {
        BlockView {
            block_id: self.found.id.to_hex(),
            height: self.found.height,
            address: self.found.address.clone(),
            worker: self.found.worker.clone(),
            status: self.status,
            reason: self.reason.clone(),
            time: self
                .time
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_secs()),
        }
    }
}
