use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, PoisonError};
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    BlockStatus, OutPoint, RegistrationQueue, RuleSchedule, SettlementState, StateCommitment,
    UtxoMap, WireTransaction, ordered_index::OrderedIndexNodeReader, patricia::NodeReader,
    select_execution_prefix, utxo_map_key, work_reward_outpoint,
};
use tenrai_traidag_storage::FinalizedStateView;

/// Readers of one load a cut waits for. Each reader reads one node after another, so a load takes
/// its reads times the disk's answer time divided by the readers. A disk that answers in about a
/// millisecond answered 10 to 14 thousand reads a second just as fast when they came at once,
/// while 8 readers kept its queue at 1 to 6.
const THREADS: usize = 32;

/// Readers of loads no cut is sure to need, the paths of waiting transactions, all together.
/// The reads of the next cut come first.
const SPECULATIVE_READERS: usize = 8;

/// Paths one reader walks together, level by level; small groups give every reader a share.
const GROUP: usize = 32;

/// What a load is for: the next cut, or a later cut that may need it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Load {
    Awaited,
    Ahead,
}

/// The speculative readers reading now.
static AHEAD_READERS: Mutex<usize> = Mutex::new(0);
static AHEAD_READER_FREED: Condvar = Condvar::new();

/// A place among the speculative readers, held while one group of paths loads.
struct AheadReader;

impl AheadReader {
    fn take() -> Self {
        let mut reading = AHEAD_READERS.lock().unwrap_or_else(PoisonError::into_inner);
        while *reading >= SPECULATIVE_READERS {
            reading = AHEAD_READER_FREED
                .wait(reading)
                .unwrap_or_else(PoisonError::into_inner);
        }
        *reading += 1;
        Self
    }
}

impl Drop for AheadReader {
    fn drop(&mut self) {
        let mut reading = AHEAD_READERS.lock().unwrap_or_else(PoisonError::into_inner);
        *reading = reading.saturating_sub(1);
        drop(reading);
        AHEAD_READER_FREED.notify_one();
    }
}

/// The threads, or as many as a measurement sets in `TENRAI_WARM_PATH_THREADS` (1 to 64).
fn threads() -> usize {
    static THREADS_SET: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *THREADS_SET.get_or_init(|| {
        tenrai_traidag_storage::measurement_text("TENRAI_WARM_PATH_THREADS")
            .and_then(|threads| threads.trim().parse::<usize>().ok())
            .filter(|threads| (1..=64).contains(threads))
            .unwrap_or(THREADS)
    })
}

enum Path {
    Status(Hash384),
    Output(OutPoint),
}

/// A cut reads its state node by node; the paths it is sure to touch load in parallel first.
pub(super) fn warm_cut_paths<R: NodeReader + OrderedIndexNodeReader + Sync>(
    rules: RuleSchedule,
    view: &FinalizedStateView<'_>,
    reader: &R,
    queue: &RegistrationQueue,
) {
    let height = view.head().height().saturating_add(1);
    let profile = rules.at(height);
    let mut blocks = Vec::new();
    if let Ok(prefix) = select_execution_prefix(queue.entries(), profile.execution_limits()) {
        blocks.extend(
            prefix
                .entries
                .iter()
                .map(|entry| entry.registered().block_id()),
        );
    }
    let mut rewarded = Vec::new();
    if let Some(settlement) = view
        .settlement_record()
        .ok()
        .and_then(|record| SettlementState::entering(rules, view.head().height(), record).ok())
    {
        // The anchor closing now pays the blocks registered a whole window ago.
        if let Ok(members) = settlement.anchor_members(reader, settlement.next_anchor_to_close()) {
            rewarded.extend(members);
        }
        if let Ok(batch) = settlement.dequeue_ready_payments(reader, height) {
            rewarded.extend(batch.payments().iter().map(|payment| payment.block_id()));
        }
    }
    let chain_id = profile.execution_rules().chain_id();
    let outputs = rewarded
        .iter()
        .map(|block_id| work_reward_outpoint(chain_id, *block_id))
        .collect();
    blocks.extend(rewarded);
    warm(
        reader,
        view.state(),
        blocks,
        outputs,
        threads(),
        Load::Awaited,
    );
}

/// Anchors after the next to close whose work rewards load ahead of their cut.
pub(super) const LATER_ANCHORS: u64 = 6;

/// Where the work rewards of the `anchors` anchors closing after the next one go in the outputs
/// map. Their blocks registered a whole window before, so these random paths through a large map
/// can load beside the cuts instead of in the cut that inserts the rewards.
pub(super) fn later_rewards<R: NodeReader + OrderedIndexNodeReader>(
    rules: RuleSchedule,
    view: &FinalizedStateView<'_>,
    reader: &R,
    anchors: u64,
) -> Vec<OutPoint> {
    let profile = rules.at(view.head().height().saturating_add(1));
    let Some(settlement) = view
        .settlement_record()
        .ok()
        .and_then(|record| SettlementState::entering(rules, view.head().height(), record).ok())
    else {
        return Vec::new();
    };
    let next = settlement.next_anchor_to_close();
    let chain_id = profile.execution_rules().chain_id();
    (1..=anchors)
        .filter_map(|ahead| next.checked_add(ahead))
        .flat_map(|anchor| {
            settlement
                .anchor_members(reader, anchor)
                .unwrap_or_default()
        })
        .map(|block_id| work_reward_outpoint(chain_id, block_id))
        .collect()
}

/// The outputs these transactions spend, and where the ones they create go.
pub(in crate::chain) fn touched_by<'a>(
    transactions: impl IntoIterator<Item = &'a WireTransaction>,
) -> Vec<OutPoint> {
    let mut outputs = Vec::new();
    for transaction in transactions {
        let body = transaction.body();
        outputs.extend(body.inputs().iter().copied());
        let transaction_id = transaction.transaction_id();
        outputs.extend(
            (0..body.outputs().len())
                .filter_map(|index| u32::try_from(index).ok())
                .map(|output_index| OutPoint {
                    transaction_id,
                    output_index,
                }),
        );
    }
    outputs
}

/// Prefetch spent outputs, new paths and any sibling nodes required for deletion.
/// Execution still reads and validates the same paths.
pub(in crate::chain) fn warm_spent_outputs<R: NodeReader + Sync>(
    reader: &R,
    state: StateCommitment,
    outputs: Vec<OutPoint>,
) {
    warm(reader, state, Vec::new(), outputs, threads(), Load::Awaited);
}

/// As [`warm_spent_outputs`] on at most `readers` threads, for loads no cut waits for yet;
/// they share the speculative readers.
pub(in crate::chain) fn warm_outputs_on<R: NodeReader + Sync>(
    reader: &R,
    state: StateCommitment,
    outputs: Vec<OutPoint>,
    readers: usize,
) {
    warm(reader, state, Vec::new(), outputs, readers, Load::Ahead);
}

/// As [`warm_outputs_on`] for the status record paths of blocks a later cut registers.
pub(in crate::chain) fn warm_blocks_on<R: NodeReader + Sync>(
    reader: &R,
    state: StateCommitment,
    blocks: Vec<Hash384>,
    readers: usize,
) {
    warm(reader, state, blocks, Vec::new(), readers, Load::Ahead);
}

/// The blocks a cut registers get status records of their own; their paths load in parallel
/// before the transition inserts them one at a time.
pub(in crate::chain) fn warm_registered_blocks<R: NodeReader + Sync>(
    reader: &R,
    state: StateCommitment,
    blocks: Vec<Hash384>,
) {
    warm(reader, state, blocks, Vec::new(), threads(), Load::Awaited);
}

/// Each output once and in the order of its trie key: a transaction carried by several blocks
/// touches the same outputs again, and one group of neighbouring keys shares the nodes near their
/// leaves instead of two readers loading them at once.
pub(super) fn unique_in_trie_order(mut outputs: Vec<OutPoint>) -> Vec<OutPoint> {
    outputs.sort_unstable_by_key(|outpoint| (utxo_map_key(*outpoint), *outpoint));
    outputs.dedup();
    outputs
}

fn warm<R: NodeReader + Sync>(
    reader: &R,
    state: StateCommitment,
    mut blocks: Vec<Hash384>,
    outputs: Vec<OutPoint>,
    workers: usize,
    load: Load,
) {
    let status = BlockStatus::from_root(state.block_status_root());
    let utxos = UtxoMap::from_root(state.utxo().root());
    blocks.sort_unstable();
    blocks.dedup();
    let outputs = unique_in_trie_order(outputs);
    let paths: Vec<Path> = blocks
        .into_iter()
        .map(Path::Status)
        .chain(outputs.into_iter().map(Path::Output))
        .collect();
    in_groups(&paths, workers, load, |group| {
        for path in group {
            if let Path::Status(block_id) = path {
                let _ = status.read_change_path(reader, *block_id);
            }
        }
        utxos.prefetch_change_paths(
            reader,
            group.iter().filter_map(|path| match path {
                Path::Output(outpoint) => Some(*outpoint),
                Path::Status(_) => None,
            }),
        );
    });
}

/// Reads `paths` in groups on up to `workers` threads. A load ahead of the cuts reads on the
/// shared speculative readers, one place per group; a load a cut waits for takes no place,
/// so it never queues behind them.
fn in_groups<T: Sync>(paths: &[T], workers: usize, load: Load, read: impl Fn(&[T]) + Sync) {
    let next = AtomicUsize::new(0);
    let workers = match load {
        Load::Awaited => workers.max(1),
        Load::Ahead => workers.clamp(1, SPECULATIVE_READERS),
    };
    let group_size = paths.len().div_ceil(workers).clamp(1, GROUP);
    let groups = paths.chunks(group_size);
    let purpose = tenrai_traidag::read_purpose::read_purpose();
    std::thread::scope(|scope| {
        for _ in 0..workers.min(groups.len()) {
            let worker = std::thread::Builder::new().spawn_scoped(scope, || {
                tenrai_traidag::read_purpose::set_thread_read_purpose(purpose);
                while let Some(group) = groups.clone().nth(next.fetch_add(1, Ordering::Relaxed)) {
                    let _place = (load == Load::Ahead).then(AheadReader::take);
                    read(group);
                }
            });
            if worker.is_err() {
                break;
            }
        }
    });
}

#[cfg(test)]
#[path = "warm_paths_tests.rs"]
mod tests;
