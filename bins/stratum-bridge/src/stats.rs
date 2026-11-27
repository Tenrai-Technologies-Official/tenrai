mod views;

pub(crate) use views::{BlockView, MinerView, ProtocolView, Summary, WorkerView};

use serde::Serialize;
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tenrai_mining::history::{History, HistoryView, Series};
use tenrai_mining::rate::RateWindow;
use tenrai_mining::stratum::{Protocol, ShareDifficulty};
use tenrai_primitives::Hash384;

const MINER_CHARTS: usize = 2_048;
const DAY_SECONDS: u64 = 86_400;
const RECENT_BLOCKS: usize = 100;
const SHORT_BUCKET: Duration = Duration::from_secs(10);
const SHORT_BUCKETS: u64 = 30;
const LONG_BUCKET: Duration = Duration::from_secs(60);
const LONG_BUCKETS: u64 = 60;
const OFFLINE_KEPT: Duration = Duration::from_secs(3_600);
const MAX_WORKERS: usize = 16_384;
const CHARTS: &[&str] = &["hashrate", "network_hashrate"];

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Share {
    Valid(ShareDifficulty),
    Invalid,
    Stale,
    Limited,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum BlockStatus {
    Accepted,
    Stale,
    Rejected,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub(crate) struct ShareCounts {
    pub(crate) valid: u64,
    pub(crate) invalid: u64,
    pub(crate) stale: u64,
    pub(crate) limited: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub(crate) struct BlockCounts {
    pub(crate) accepted: u64,
    pub(crate) stale: u64,
    pub(crate) rejected: u64,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct BridgeInfo {
    #[serde(skip)]
    pub(crate) network: String,
    #[serde(skip)]
    pub(crate) chain_id: String,
    pub(crate) listeners: Vec<ListenerInfo>,
    pub(crate) password: bool,
    pub(crate) tag: Option<String>,
    pub(crate) start_difficulty: f64,
    pub(crate) min_difficulty: f64,
    pub(crate) max_difficulty: Option<f64>,
    pub(crate) share_interval: u64,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub(crate) struct ListenerInfo {
    pub(crate) port: u16,
    pub(crate) tls: bool,
    pub(crate) protocol: &'static str,
    /// V1 over WebSocket, for web pages.
    pub(crate) web: bool,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct NetworkView {
    pub(crate) height: Option<u64>,
    pub(crate) difficulty: Option<f64>,
    pub(crate) hashrate: Option<f64>,
}

pub(crate) struct Stats {
    info: BridgeInfo,
    started: Instant,
    connections: [AtomicU64; 2],
    state: Mutex<State>,
    history: Mutex<History>,
    miners: Mutex<BTreeMap<String, Series>>,
}

#[derive(Default)]
struct State {
    workers: BTreeMap<String, Worker>,
    blocks: VecDeque<BlockRecord>,
    shares: ShareCounts,
    protocol_shares: [ShareCounts; 2],
    found: BlockCounts,
    last_block: Option<Instant>,
    network: NetworkView,
    refused: u64,
}

struct Worker {
    address: String,
    name: String,
    agent: String,
    protocol: Protocol,
    connections: u32,
    connected: Option<Instant>,
    difficulty: f64,
    fixed: bool,
    short: RateWindow,
    long: RateWindow,
    shares: ShareCounts,
    blocks: BlockCounts,
    last_share: Option<Instant>,
    last_seen: Instant,
}

#[derive(Clone, Debug)]
pub(crate) struct FoundBlock {
    pub(crate) login: String,
    pub(crate) address: String,
    pub(crate) worker: String,
    pub(crate) id: Hash384,
    pub(crate) height: u64,
}

struct BlockRecord {
    found: FoundBlock,
    status: BlockStatus,
    reason: Option<String>,
    time: SystemTime,
}

impl Stats {
    pub(crate) fn new(info: BridgeInfo) -> Self {
        Self {
            info,
            started: Instant::now(),
            connections: Default::default(),
            state: Mutex::new(State::default()),
            history: Mutex::new(History::new(CHARTS)),
            miners: Mutex::new(BTreeMap::new()),
        }
    }

    pub(crate) fn opened(&self, protocol: Protocol) {
        self.connections[slot(protocol)].fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn closed(&self, protocol: Protocol) {
        self.connections[slot(protocol)].fetch_sub(1, Ordering::Relaxed);
    }

    pub(crate) fn connected(
        &self,
        login: &str,
        address: &str,
        name: &str,
        agent: &str,
        protocol: Protocol,
    ) {
        let now = Instant::now();
        self.with_state(|state| {
            if !state.workers.contains_key(login) && state.workers.len() >= MAX_WORKERS {
                state.prune(now);
            }
            let worker = state
                .workers
                .entry(login.to_owned())
                .or_insert_with(|| Worker::new(address, name, now));
            if worker.connections == 0 && now.duration_since(worker.last_seen) > OFFLINE_KEPT {
                *worker = Worker::new(address, name, now);
            }
            worker.connections += 1;
            worker.connected.get_or_insert(now);
            agent.clone_into(&mut worker.agent);
            worker.protocol = protocol;
            worker.last_seen = now;
        });
    }

    pub(crate) fn disconnected(&self, login: &str) {
        let now = Instant::now();
        self.with_worker(login, |worker| {
            worker.connections = worker.connections.saturating_sub(1);
            if worker.connections == 0 {
                worker.connected = None;
            }
            worker.last_seen = now;
        });
    }

    pub(crate) fn share(&self, login: &str, protocol: Protocol, share: Share) {
        let now = Instant::now();
        self.with_state(|state| {
            let Some(worker) = state.workers.get_mut(login) else {
                return;
            };
            if let Share::Valid(difficulty) = &share {
                let work = difficulty.as_f64();
                worker.short.add(now, work);
                worker.long.add(now, work);
                worker.last_share = Some(now);
            }
            worker.shares.count(&share);
            worker.last_seen = now;
            state.shares.count(&share);
            state.protocol_shares[slot(protocol)].count(&share);
        });
    }

    pub(crate) fn difficulty(&self, login: &str, difficulty: &ShareDifficulty, fixed: bool) {
        self.with_worker(login, |worker| {
            worker.difficulty = difficulty.as_f64();
            worker.fixed = fixed;
        });
    }

    pub(crate) fn block(&self, found: &FoundBlock, status: BlockStatus, reason: Option<String>) {
        let now = Instant::now();
        self.with_state(|state| {
            if status == BlockStatus::Accepted {
                state.last_block = Some(now);
            }
            state.found.count(status);
            if let Some(worker) = state.workers.get_mut(&found.login) {
                worker.blocks.count(status);
            }
            if state.blocks.len() == RECENT_BLOCKS {
                state.blocks.pop_back();
            }
            state.blocks.push_front(BlockRecord {
                found: found.clone(),
                status,
                reason,
                time: SystemTime::now(),
            });
        });
    }

    pub(crate) fn refused(&self) {
        self.with_state(|state| state.refused += 1);
    }

    pub(crate) fn set_network(&self, network: NetworkView) {
        self.with_state(|state| state.network = network);
    }

    pub(crate) fn prune(&self) {
        let now = Instant::now();
        self.with_state(|state| state.prune(now));
    }

    /// Notes the bridge, network and per-address hashrate for the charts.
    pub(crate) fn chart(&self) {
        let now = Instant::now();
        let Some((miners, network)) = self.state.lock().ok().map(|state| {
            let mut miners = BTreeMap::<String, f64>::new();
            for worker in state.workers.values() {
                *miners.entry(worker.address.clone()).or_default() += worker.short.rate(now);
            }
            (miners, state.network.hashrate)
        }) else {
            return;
        };
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        if let Ok(mut history) = self.history.lock() {
            history.record(time, &[Some(miners.values().sum()), network]);
        }
        if let Ok(mut charts) = self.miners.lock() {
            for (address, hashrate) in miners {
                if charts.len() < MINER_CHARTS || charts.contains_key(&address) {
                    charts.entry(address).or_default().record(time, hashrate);
                }
            }
            let oldest = time.saturating_sub(DAY_SECONDS);
            charts.retain(|_, series| series.latest().is_some_and(|latest| latest >= oldest));
        }
    }

    pub(crate) fn history(&self) -> Option<HistoryView> {
        self.history.lock().ok().map(|history| history.view())
    }

    pub(crate) fn miner_history(&self, address: &str) -> Option<HistoryView> {
        let charts = self.miners.lock().ok()?;
        charts.get(address).map(|series| series.view("hashrate"))
    }

    fn with_state(&self, change: impl FnOnce(&mut State)) {
        if let Ok(mut state) = self.state.lock() {
            change(&mut state);
        }
    }

    fn with_worker(&self, login: &str, change: impl FnOnce(&mut Worker)) {
        self.with_state(|state| {
            if let Some(worker) = state.workers.get_mut(login) {
                change(worker);
            }
        });
    }
}

impl State {
    /// Forgets workers offline for an hour, and the longest offline ones while the table is full.
    fn prune(&mut self, now: Instant) {
        self.workers.retain(|_, worker| {
            worker.connections > 0 || now.duration_since(worker.last_seen) < OFFLINE_KEPT
        });
        while self.workers.len() >= MAX_WORKERS {
            let oldest = self
                .workers
                .iter()
                .filter(|(_, worker)| worker.connections == 0)
                .min_by_key(|(_, worker)| worker.last_seen)
                .map(|(login, _)| login.clone());
            let Some(oldest) = oldest else {
                break;
            };
            self.workers.remove(&oldest);
        }
    }
}

impl ShareCounts {
    fn count(&mut self, share: &Share) {
        match share {
            Share::Valid(_) => self.valid += 1,
            Share::Invalid => self.invalid += 1,
            Share::Stale => self.stale += 1,
            Share::Limited => self.limited += 1,
        }
    }
}

impl BlockCounts {
    fn count(&mut self, status: BlockStatus) {
        match status {
            BlockStatus::Accepted => self.accepted += 1,
            BlockStatus::Stale => self.stale += 1,
            BlockStatus::Rejected => self.rejected += 1,
        }
    }
}

impl Worker {
    fn new(address: &str, name: &str, now: Instant) -> Self {
        Self {
            address: address.to_owned(),
            name: name.to_owned(),
            agent: String::new(),
            protocol: Protocol::V1,
            connections: 0,
            connected: None,
            difficulty: 0.0,
            fixed: false,
            short: RateWindow::new(SHORT_BUCKET, SHORT_BUCKETS, now),
            long: RateWindow::new(LONG_BUCKET, LONG_BUCKETS, now),
            shares: ShareCounts::default(),
            blocks: BlockCounts::default(),
            last_share: None,
            last_seen: now,
        }
    }
}

const fn slot(protocol: Protocol) -> usize {
    match protocol {
        Protocol::V1 => 0,
        Protocol::V2 => 1,
    }
}

#[cfg(test)]
#[path = "tests/stats.rs"]
mod tests;
