use super::{
    error::Failure,
    feed::LockChange,
    indexer::{outpoint_dto, source_dto},
    ledger_view::{BlockPlacement, Depth, Settlement, block_reward, block_view, transaction_view},
    spends,
    state::ApiState,
    transaction_routes::parse_id,
};
use crate::chain::transaction_status::TerminalStatuses;
use axum::{
    Json,
    extract::{Path, Query, State},
};
use serde::Deserialize;
use std::collections::HashMap;
use tenrai_client_api::{
    AddressEventKind, ApiVersion, AtomAmount, BlockState, CutAddresses, CutBlocks, CutChange,
    CutChanges, CutTransactions, Hash384Hex, MAX_CUT_CHANGE_PAGE, MAX_CUT_TRANSACTION_PAGE,
};
use tenrai_primitives::{Address, AddressNetwork};
use tenrai_traidag::BlockStatus;
use tenrai_traidag_storage::{FinalizedTransactionOutcome, LockEventKind};

pub(super) mod funding;

const DEFAULT_CHANGE_PAGE: u32 = 1_024;
/// Maximum wait for a finalized cut to reach the address index.
const INDEX_CATCH_UP_WAIT: std::time::Duration = std::time::Duration::from_secs(3);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TransactionPageQuery {
    cursor: Option<String>,
    limit: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChangePageQuery {
    cursor: Option<u32>,
    limit: Option<u32>,
}

/// Wait briefly for the index if the requested cut is already finalized.
pub(crate) async fn indexed_through(state: &ApiState, height: u64) -> Result<(), Failure> {
    let indexed = state
        .feed
        .address_index_height()
        .ok_or(Failure::unavailable(
            "the address index is still being built",
        ))?;
    if height <= indexed {
        return Ok(());
    }
    if height <= state.snapshot()?.head.height()
        && state
            .feed
            .address_index_reaches(height, INDEX_CATCH_UP_WAIT)
            .await
    {
        return Ok(());
    }
    Err(Failure::unavailable(
        "the address index has not reached this cut yet",
    ))
}

/// Only cuts still in memory; a follower that fell further behind reads `changes` instead.
pub(crate) async fn addresses(
    State(state): State<ApiState>,
    Path(height): Path<u64>,
) -> Result<Json<CutAddresses>, Failure> {
    indexed_through(&state, height).await?;
    let changes = state.feed.changes_at(height).ok_or(Failure::not_found(
        "the node no longer holds the address changes of this cut",
    ))?;
    let network = state.feed.address_network();
    let mut addresses = changes
        .iter()
        .map(|change| Address::new(change.record.lock()).to_text(network))
        .collect::<Vec<_>>();
    addresses.dedup();
    Ok(Json(CutAddresses {
        api_version: ApiVersion::V1,
        height,
        addresses,
    }))
}

pub(crate) async fn changes(
    State(state): State<ApiState>,
    Path(height): Path<u64>,
    Query(query): Query<ChangePageQuery>,
) -> Result<Json<CutChanges>, Failure> {
    let held = spends::cut_changes(&state, height).await?;
    let offset = usize::try_from(query.cursor.unwrap_or(0)).unwrap_or(usize::MAX);
    let limit = query
        .limit
        .unwrap_or(DEFAULT_CHANGE_PAGE)
        .clamp(1, MAX_CUT_CHANGE_PAGE);
    let network = state.feed.address_network();
    let changes = held
        .iter()
        .skip(offset)
        .take(usize::try_from(limit).unwrap_or(usize::MAX))
        .map(|change| cut_change(change, network))
        .collect::<Vec<_>>();
    let end = offset.saturating_add(changes.len());
    Ok(Json(CutChanges {
        api_version: ApiVersion::V1,
        height,
        changes,
        next_cursor: (end < held.len())
            .then(|| u32::try_from(end).ok())
            .flatten(),
    }))
}

fn cut_change(change: &LockChange, network: AddressNetwork) -> CutChange {
    CutChange {
        address: Address::new(change.record.lock()).to_text(network),
        kind: match change.kind {
            LockEventKind::Received => AddressEventKind::Received,
            LockEventKind::Spent => AddressEventKind::Spent,
        },
        outpoint: outpoint_dto(change.record.outpoint()),
        amount: AtomAmount::new(change.record.amount()),
        source: source_dto(change.record.source()),
        created_finalized_height: change.record.created_finalized_height(),
        transaction_id: change.spender.map(Hash384Hex::new),
    }
}

pub(crate) async fn transactions(
    State(state): State<ApiState>,
    Path(height): Path<u64>,
    Query(query): Query<TransactionPageQuery>,
) -> Result<Json<CutTransactions>, Failure> {
    let head = state.snapshot()?.head.height();
    if height > head {
        return Err(Failure::not_found("no cut is finalized at this height yet"));
    }
    let after = query
        .cursor
        .as_deref()
        .map(parse_id)
        .transpose()?
        .map(Hash384Hex::hash);
    let limit = transaction_page_limit(query.limit);
    let network = state.feed.address_network();
    let depth = Depth::of(&state, head);
    let spent_in_cut = spends::spent_in(&state, height).await?;
    state
        .query(move |chain| {
            let (page, next_after) = funding::page(&chain, height, after, limit)?;
            let mass_rules = chain
                .rules()
                .at(height)
                .execution_rules()
                .ledger()
                .mass_rules();
            let mut statuses = TerminalStatuses::new(&chain);
            let mut bodies = HashMap::new();
            let mut transactions = Vec::with_capacity(page.len());
            for item in page {
                let (transaction, status, block, fee) = match item {
                    funding::Item::Work(record) => {
                        let work_id = record.location().work_id();
                        if let std::collections::hash_map::Entry::Vacant(slot) =
                            bodies.entry(work_id)
                        {
                            let body = chain
                                .store()
                                .retained_work(chain.rules(), work_id)
                                .map_err(|_| Failure::internal())?
                                .map(|(_, body, _)| body)
                                .ok_or(Failure::not_held(
                                    "the blocks of this cut are outside the retained history",
                                ))?;
                            slot.insert(body);
                        }
                        let transaction = bodies[&work_id]
                            .transactions()
                            .iter()
                            .find(|tx| tx.transaction_id() == record.transaction_id())
                            .cloned()
                            .ok_or(Failure::internal())?;
                        let applied = record.outcome() == FinalizedTransactionOutcome::Applied;
                        (
                            transaction,
                            statuses.of(record),
                            Some(Hash384Hex::new(work_id)),
                            applied.then(|| record.fee_atoms()),
                        )
                    }
                    funding::Item::Private(facts) => {
                        let bytes = chain
                            .store()
                            .tsp2_item(facts.source().item())
                            .map_err(|_| Failure::internal())?
                            .ok_or(Failure::not_held(
                                "the canonical private funding frame is outside retained history",
                            ))?;
                        let transaction = facts
                            .canonical_transaction(&bytes, chain.rules())
                            .map_err(|_| Failure::internal())?;
                        let status = statuses
                            .read(transaction.transaction_id())
                            .map_err(|_| Failure::internal())?
                            .ok_or_else(Failure::internal)?;
                        (transaction, status, None, Some(facts.fee_atoms()))
                    }
                };
                let mass = mass_rules
                    .mass(&transaction)
                    .map_err(|_| Failure::internal())?;
                let spent = spends::attribute(
                    &chain,
                    spent_in_cut
                        .get(&transaction.transaction_id())
                        .cloned()
                        .unwrap_or_default(),
                );
                transactions.push(transaction_view(
                    &transaction,
                    network,
                    mass,
                    status,
                    block,
                    &depth,
                    Settlement {
                        spends: &spent,
                        fee,
                    },
                ));
            }
            Ok(Json(CutTransactions {
                api_version: ApiVersion::V1,
                height,
                transactions,
                next_cursor: next_after.map(Hash384Hex::new),
            }))
        })
        .await
}

fn transaction_page_limit(requested: Option<usize>) -> usize {
    requested
        .unwrap_or(MAX_CUT_TRANSACTION_PAGE)
        .clamp(1, MAX_CUT_TRANSACTION_PAGE)
}

pub(crate) async fn blocks(
    State(state): State<ApiState>,
    Path(height): Path<u64>,
) -> Result<Json<CutBlocks>, Failure> {
    let head = state.snapshot()?.head.height();
    if height > head {
        return Err(Failure::not_found("no cut is finalized at this height yet"));
    }
    let network = state.feed.address_network();
    let depth = Depth::of(&state, head);
    state
        .query(move |chain| {
            let executed = if height == 0 {
                Vec::new()
            } else {
                chain
                    .store()
                    .executed_work_at(height)
                    .map_err(|_| Failure::internal())?
                    .ok_or(Failure::not_held(
                        "this cut is outside the retained history",
                    ))?
            };
            let view = chain
                .store()
                .finalized_state(chain.genesis(), chain.rules())
                .map_err(|_| Failure::internal())?;
            let status = BlockStatus::from_root(view.state().block_status_root());
            let nodes = view.state_nodes();
            let mut blocks = Vec::with_capacity(executed.len());
            for block_id in executed {
                let (header, body, registration_height) = chain
                    .store()
                    .retained_work(chain.rules(), block_id)
                    .map_err(|_| Failure::internal())?
                    .ok_or(Failure::not_held(
                        "the blocks of this cut are outside the retained history",
                    ))?;
                let reward = status
                    .record(&nodes, block_id)
                    .map_err(|_| Failure::internal())?
                    .and_then(block_reward);
                let placement = BlockPlacement {
                    state: BlockState::Executed,
                    registration_height: Some(registration_height),
                    execution_height: Some(height),
                    reward,
                };
                blocks.push(block_view(&header, &body, network, placement, &depth));
            }
            Ok(Json(CutBlocks {
                api_version: ApiVersion::V1,
                height,
                blocks,
            }))
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cut_transaction_pages_stay_within_the_signed_response_budget() {
        assert_eq!(transaction_page_limit(None), MAX_CUT_TRANSACTION_PAGE);
        assert_eq!(transaction_page_limit(Some(0)), 1);
        assert_eq!(
            transaction_page_limit(Some(usize::MAX)),
            MAX_CUT_TRANSACTION_PAGE
        );
    }
}
