use std::sync::atomic::{AtomicUsize, Ordering};
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    BlockStatus, OutPoint, RegistrationQueue, RuleSchedule, SettlementState, StateCommitment,
    UtxoMap, WireTransaction, ordered_index::OrderedIndexNodeReader, patricia::NodeReader,
    select_execution_prefix, work_reward_outpoint,
};
use tenrai_traidag_storage::FinalizedStateView;

/// Paths that load at once. Each path reads node after node, so a disk serves as many reads at
/// a time as there are threads; a SATA disk does not get faster with more.
const THREADS: usize = 16;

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
    warm(reader, view.state(), blocks, outputs);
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
    warm(reader, state, Vec::new(), outputs);
}

/// The blocks a cut registers get status records of their own; their paths load in parallel
/// before the transition inserts them one at a time.
pub(in crate::chain) fn warm_registered_blocks<R: NodeReader + Sync>(
    reader: &R,
    state: StateCommitment,
    blocks: Vec<Hash384>,
) {
    warm(reader, state, blocks, Vec::new());
}

fn warm<R: NodeReader + Sync>(
    reader: &R,
    state: StateCommitment,
    blocks: Vec<Hash384>,
    outputs: Vec<OutPoint>,
) {
    let status = BlockStatus::from_root(state.block_status_root());
    let utxos = UtxoMap::from_root(state.utxo().root());
    let paths: Vec<Path> = blocks
        .into_iter()
        .map(Path::Status)
        .chain(outputs.into_iter().map(Path::Output))
        .collect();
    let next = AtomicUsize::new(0);
    let workers = threads();
    let group_size = paths.len().div_ceil(workers).clamp(1, 16);
    let groups = paths.chunks(group_size);
    std::thread::scope(|scope| {
        for _ in 0..workers.min(groups.len()) {
            let worker = std::thread::Builder::new().spawn_scoped(scope, || {
                while let Some(group) = groups.clone().nth(next.fetch_add(1, Ordering::Relaxed)) {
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
                }
            });
            if worker.is_err() {
                break;
            }
        }
    });
}
