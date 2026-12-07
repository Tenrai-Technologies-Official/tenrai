use super::{
    cut_routes::indexed_through, error::Failure, feed::LockChange, indexer, state::ApiState,
};
use crate::chain::bootstrap::ChainStore;
use std::{collections::BTreeMap, sync::Arc};
use tenrai_primitives::Hash384;
use tenrai_traidag::{OutPoint, UtxoMap, UtxoRecord, UtxoSource};
use tenrai_traidag_storage::{CutSummaryRecord, FinalizedTransactionOutcome, LockEventKind};

pub(crate) type Records = BTreeMap<OutPoint, UtxoRecord>;
pub(crate) type Spends = BTreeMap<OutPoint, Spent>;

pub(crate) struct Spent {
    pub(crate) record: UtxoRecord,
    pub(crate) block: Option<Hash384>,
}

pub(crate) async fn cut_changes(
    state: &ApiState,
    height: u64,
) -> Result<Arc<[LockChange]>, Failure> {
    indexed_through(state, height).await?;
    read_cut_changes(state, height).await
}

async fn read_cut_changes(state: &ApiState, height: u64) -> Result<Arc<[LockChange]>, Failure> {
    if let Some(held) = state.feed.changes_at(height) {
        return Ok(held);
    }
    state
        .query(move |chain| {
            indexer::changes_at(&chain, height)
                .map(Arc::<[LockChange]>::from)
                .map_err(|_| Failure::not_held("the node no longer holds the state of this cut"))
        })
        .await
}

/// Outputs a cut spent, by spender. Empty once pruned, unavailable until indexed.
pub(crate) async fn spent_in(
    state: &ApiState,
    height: u64,
) -> Result<BTreeMap<Hash384, Records>, Failure> {
    indexed_through(state, height).await?;
    Ok(read_cut_changes(state, height)
        .await
        .map(|changes| in_cut(&changes))
        .unwrap_or_default())
}

/// The outputs a finalized cut spent, by the transaction that spent them.
pub(crate) fn in_cut(changes: &[LockChange]) -> BTreeMap<Hash384, Records> {
    let mut spent = BTreeMap::<Hash384, Records>::new();
    for change in changes {
        if let (LockEventKind::Spent, Some(spender)) = (change.kind, change.spender) {
            spent
                .entry(spender)
                .or_default()
                .insert(change.record.outpoint(), change.record);
        }
    }
    spent
}

/// Inputs of a transaction that has not executed yet are still in the finalized UTXO set.
pub(crate) fn unspent(chain: &ChainStore, inputs: &[OutPoint]) -> Result<Records, Failure> {
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .map_err(|_| Failure::internal())?;
    let utxo = UtxoMap::from_root(view.state().utxo().root());
    let reader = view.state_nodes();
    let mut spends = Records::new();
    for input in inputs {
        if let Some(record) = utxo.get(&reader, *input).map_err(|_| Failure::internal())? {
            spends.insert(*input, record);
        }
    }
    Ok(spends)
}

/// Reward outpoints don't name their block, the paying cut's reward list does.
pub(crate) fn attribute(chain: &ChainStore, records: Records) -> Spends {
    let mut summaries = BTreeMap::<u64, Option<CutSummaryRecord>>::new();
    records
        .into_iter()
        .map(|(outpoint, record)| {
            let block = (record.source() == UtxoSource::WorkReward)
                .then(|| {
                    let height = record.created_finalized_height();
                    summaries
                        .entry(height)
                        .or_insert_with(|| chain.store().cut_summary(height).ok().flatten())
                        .as_ref()?
                        .rewards()
                        .iter()
                        .find(|reward| {
                            reward.transaction_id == outpoint.transaction_id
                                && reward.output_index == outpoint.output_index
                        })
                        .map(|reward| reward.block_id)
                })
                .flatten();
            (outpoint, Spent { record, block })
        })
        .collect()
}

pub(crate) fn executed_fee(
    chain: &ChainStore,
    transaction: Hash384,
) -> Result<Option<u128>, Failure> {
    Ok(chain
        .store()
        .finalized_transaction_location(transaction)
        .map_err(|_| Failure::internal())?
        .filter(|record| record.outcome() == FinalizedTransactionOutcome::Applied)
        .map(|record| record.fee_atoms()))
}
