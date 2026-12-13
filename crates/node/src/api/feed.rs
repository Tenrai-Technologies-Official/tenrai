use super::{metrics::RateMeter, snapshot::ChainSnapshot};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tenrai_client_api::{
    ApiVersion, BlockSummary, ChainRates, CutSummary, RewardReference, SocketEvent,
    TransactionSummary, WorkTally,
};
use tenrai_primitives::{AddressNetwork, Hash384, SpendLock};
use tenrai_traidag::UtxoRecord;
use tenrai_traidag_storage::LockEventKind;
use tokio::sync::{broadcast, watch};

const RECENT_CUTS: usize = 256;
const RECENT_CHANGE_CUTS: usize = 64;
const MAX_HELD_CHANGES: usize = 2_000_000;
const RECENT_BLOCKS: usize = 512;
const RECENT_TRANSACTIONS: usize = 1_024;
const EVENT_BUFFER: usize = 1_024;
const NO_INDEX: u64 = u64::MAX;
const MAX_WATCHED_LOCKS: usize = 65_536;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WatchError {
    AtCapacity,
    Unavailable,
}

/// One output a cut added to or removed from an address, as the address index saw it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LockChange {
    pub(crate) kind: LockEventKind,
    pub(crate) record: UtxoRecord,
    pub(crate) spender: Option<Hash384>,
}

#[derive(Default)]
struct HeldChanges {
    cuts: VecDeque<(u64, Arc<[LockChange]>)>,
    total: usize,
}

/// Live node data the API answers from without touching the engine lock.
pub(crate) struct Feed {
    address_network: AddressNetwork,
    started_at_millis: u64,
    snapshot: watch::Sender<Option<Arc<ChainSnapshot>>>,
    meter: Mutex<RateMeter>,
    cuts: Mutex<VecDeque<CutSummary>>,
    work: Mutex<WorkTally>,
    rewards: Mutex<VecDeque<(u64, Arc<[RewardReference]>)>>,
    changes: Mutex<HeldChanges>,
    blocks: Mutex<VecDeque<BlockSummary>>,
    transactions: Mutex<VecDeque<TransactionSummary>>,
    events: broadcast::Sender<SocketEvent>,
    address_index: watch::Sender<u64>,
    /// Set when the node runs without the address index.
    address_index_off: std::sync::atomic::AtomicBool,
    watched: Mutex<BTreeMap<SpendLock, usize>>,
    mempool_listeners: AtomicUsize,
}

impl Feed {
    pub(crate) fn new(address_network: AddressNetwork) -> Arc<Self> {
        Arc::new(Self {
            address_network,
            started_at_millis: now_millis(),
            snapshot: watch::channel(None).0,
            meter: Mutex::new(RateMeter::default()),
            cuts: Mutex::new(VecDeque::with_capacity(RECENT_CUTS)),
            work: Mutex::new(WorkTally::default()),
            rewards: Mutex::new(VecDeque::with_capacity(RECENT_CUTS)),
            changes: Mutex::new(HeldChanges::default()),
            blocks: Mutex::new(VecDeque::with_capacity(RECENT_BLOCKS)),
            transactions: Mutex::new(VecDeque::with_capacity(RECENT_TRANSACTIONS)),
            events: broadcast::channel(EVENT_BUFFER).0,
            address_index: watch::channel(NO_INDEX).0,
            address_index_off: std::sync::atomic::AtomicBool::new(false),
            watched: Mutex::new(BTreeMap::new()),
            mempool_listeners: AtomicUsize::new(0),
        })
    }

    pub(crate) const fn address_network(&self) -> AddressNetwork {
        self.address_network
    }

    pub(crate) const fn started_at_millis(&self) -> u64 {
        self.started_at_millis
    }

    pub(crate) fn turn_address_index_off(&self) {
        self.address_index_off
            .store(true, std::sync::atomic::Ordering::Release);
    }

    pub(crate) fn address_index_is_off(&self) -> bool {
        self.address_index_off
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Why an address read cannot be answered while the index has no height.
    pub(crate) fn address_index_missing(&self) -> super::error::Failure {
        if self.address_index_is_off() {
            super::error::Failure::unavailable(super::error::ADDRESS_INDEX_OFF)
        } else {
            super::error::Failure::unavailable("the address index is still being built")
        }
    }

    pub(crate) fn address_index_height(&self) -> Option<u64> {
        let height = *self.address_index.borrow();
        (height != NO_INDEX).then_some(height)
    }

    pub(crate) fn set_address_index_height(&self, height: u64) {
        self.address_index.send_replace(height);
    }

    pub(crate) fn invalidate_address_index(&self) {
        self.address_index.send_replace(NO_INDEX);
        let stale = self
            .changes
            .lock()
            .ok()
            .map(|mut held| std::mem::take(&mut *held));
        drop(stale);
    }

    /// Whether the address index reaches `height` within `wait`.
    pub(crate) async fn address_index_reaches(&self, height: u64, wait: Duration) -> bool {
        let mut indexed = self.address_index.subscribe();
        let reached = indexed.wait_for(|indexed| *indexed != NO_INDEX && *indexed >= height);
        matches!(tokio::time::timeout(wait, reached).await, Ok(Ok(_)))
    }

    pub(crate) fn watch(&self, locks: &[SpendLock]) -> Result<(), WatchError> {
        let mut watched = self.watched.lock().map_err(|_| WatchError::Unavailable)?;
        add_watches(&mut watched, locks, MAX_WATCHED_LOCKS)
    }

    pub(crate) fn unwatch(&self, locks: &[SpendLock]) {
        if let Ok(mut watched) = self.watched.lock() {
            for lock in locks {
                if let Some(count) = watched.get_mut(lock) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        watched.remove(lock);
                    }
                }
            }
        }
    }

    pub(crate) fn is_watched(&self, lock: SpendLock) -> bool {
        self.watched
            .lock()
            .map(|watched| watched.contains_key(&lock))
            .unwrap_or(false)
    }

    pub(crate) fn listen_mempool(&self) {
        self.mempool_listeners.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn stop_listening_mempool(&self) {
        let _ = self
            .mempool_listeners
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                Some(count.saturating_sub(1))
            });
    }

    pub(crate) fn mempool_listened(&self) -> bool {
        self.mempool_listeners.load(Ordering::Acquire) > 0
    }

    /// Mempool transactions are only read while someone watches an address or the whole pool.
    pub(crate) fn wants_pending(&self) -> bool {
        self.mempool_listened() || self.has_watchers()
    }

    pub(crate) fn has_watchers(&self) -> bool {
        self.watched
            .lock()
            .map(|watched| !watched.is_empty())
            .unwrap_or(false)
    }

    pub(crate) fn snapshot(&self) -> Option<Arc<ChainSnapshot>> {
        self.snapshot.borrow().clone()
    }

    pub(crate) fn store_snapshot(&self, snapshot: ChainSnapshot) {
        self.snapshot.send_replace(Some(Arc::new(snapshot)));
    }

    pub(crate) fn subscribe(&self) -> broadcast::Receiver<SocketEvent> {
        self.events.subscribe()
    }

    pub(crate) fn publish(&self, event: SocketEvent) {
        let _ = self.events.send(event);
    }

    pub(crate) fn with_meter<T>(&self, use_meter: impl FnOnce(&mut RateMeter) -> T) -> Option<T> {
        self.meter
            .lock()
            .ok()
            .map(|mut meter| use_meter(&mut meter))
    }

    pub(crate) fn rates(&self) -> ChainRates {
        let now = now_millis();
        let (windows, average, network_hashes_per_second) = self
            .with_meter(|meter| {
                (
                    meter.windows(now),
                    meter.average_cut_interval_millis(),
                    meter.network_hashrate(now),
                )
            })
            .unwrap_or_default();
        ChainRates {
            api_version: ApiVersion::V1,
            sampled_at_millis: now,
            windows,
            network_hashes_per_second,
            average_cut_interval_millis: average,
        }
    }

    pub(crate) fn push_cut(&self, cut: CutSummary, hashes: Option<f64>) {
        if let Some(finalized_at) = cut.finalized_at_millis {
            self.with_meter(|meter| {
                meter.record_cut(
                    cut.cut.height,
                    finalized_at,
                    cut.registered_blocks,
                    cut.executed_blocks,
                    hashes,
                );
            });
        }
        if let Ok(mut work) = self.work.lock() {
            work.note(cut.cut.height, cut.registered_blocks);
        }
        push(&self.cuts, cut, RECENT_CUTS);
    }

    pub(crate) fn replace_work(&self, tally: WorkTally) {
        if let Ok(mut work) = self.work.lock() {
            *work = tally;
        }
    }

    pub(crate) fn work_confirmations(&self, height: u64) -> Option<u64> {
        self.work.lock().ok()?.confirmations(height)
    }

    pub(crate) fn push_rewards(&self, height: u64, rewards: Vec<RewardReference>) {
        push(&self.rewards, (height, rewards.into()), RECENT_CUTS);
    }

    pub(crate) fn rewards_at(&self, height: u64) -> Option<Arc<[RewardReference]>> {
        let rewards = self.rewards.lock().ok()?;
        rewards
            .iter()
            .rev()
            .find(|(held, _)| *held == height)
            .map(|(_, rewards)| Arc::clone(rewards))
    }

    pub(crate) fn push_changes(&self, height: u64, changes: Vec<LockChange>) {
        if let Ok(mut held) = self.changes.lock() {
            held.total += changes.len();
            held.cuts.push_back((height, changes.into()));
            while held.cuts.len() > RECENT_CHANGE_CUTS || held.total > MAX_HELD_CHANGES {
                let Some((_, dropped)) = held.cuts.pop_front() else {
                    break;
                };
                held.total -= dropped.len();
            }
        }
    }

    pub(crate) fn changes_at(&self, height: u64) -> Option<Arc<[LockChange]>> {
        let held = self.changes.lock().ok()?;
        held.cuts
            .iter()
            .rev()
            .find(|(cut, _)| *cut == height)
            .map(|(_, changes)| Arc::clone(changes))
    }

    pub(crate) fn finalized_at(&self, height: u64) -> Option<u64> {
        let cuts = self.cuts.lock().ok()?;
        cuts.iter()
            .rev()
            .find(|summary| summary.cut.height == height)
            .and_then(|summary| summary.finalized_at_millis)
    }

    pub(crate) fn push_block(&self, block: BlockSummary) {
        push(&self.blocks, block, RECENT_BLOCKS);
    }

    pub(crate) fn push_transaction(&self, transaction: TransactionSummary) {
        if let Ok(mut ring) = self.transactions.lock() {
            record_transaction(&mut ring, transaction, RECENT_TRANSACTIONS);
        }
    }

    pub(crate) fn recent_cuts(&self, limit: usize) -> Vec<CutSummary> {
        newest(&self.cuts, limit)
    }

    pub(crate) fn recent_blocks(&self, limit: usize) -> Vec<BlockSummary> {
        newest(&self.blocks, limit)
    }

    pub(crate) fn recent_transactions(&self, limit: usize) -> Vec<TransactionSummary> {
        newest(&self.transactions, limit)
    }
}

pub(crate) fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

fn push<T>(ring: &Mutex<VecDeque<T>>, item: T, capacity: usize) {
    if let Ok(mut ring) = ring.lock() {
        if ring.len() == capacity {
            ring.pop_front();
        }
        ring.push_back(item);
    }
}

/// One entry per transaction, kept at its first sighting; a late mempool event never undoes a final status.
fn record_transaction(
    ring: &mut VecDeque<TransactionSummary>,
    transaction: TransactionSummary,
    capacity: usize,
) {
    let known = ring
        .iter_mut()
        .rev()
        .find(|known| known.transaction_id == transaction.transaction_id);
    match known {
        Some(known) if known.lifecycle.is_advisory() || !transaction.lifecycle.is_advisory() => {
            *known = TransactionSummary {
                seen_at_millis: known.seen_at_millis.min(transaction.seen_at_millis),
                ..transaction
            };
        }
        Some(_) => {}
        None => {
            if ring.len() == capacity {
                ring.pop_front();
            }
            ring.push_back(transaction);
        }
    }
}

fn newest<T: Clone>(ring: &Mutex<VecDeque<T>>, limit: usize) -> Vec<T> {
    ring.lock()
        .map(|ring| ring.iter().rev().take(limit).cloned().collect())
        .unwrap_or_default()
}

fn add_watches(
    watched: &mut BTreeMap<SpendLock, usize>,
    locks: &[SpendLock],
    limit: usize,
) -> Result<(), WatchError> {
    let additions = locks
        .iter()
        .filter(|lock| !watched.contains_key(lock))
        .copied()
        .collect::<BTreeSet<_>>();
    if additions.len() > limit.saturating_sub(watched.len()) {
        return Err(WatchError::AtCapacity);
    }
    for lock in locks {
        let count = watched.entry(*lock).or_default();
        *count = count.saturating_add(1);
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/feed.rs"]
mod tests;
