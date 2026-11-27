use super::{
    error::Failure,
    ledger_view::{
        BlockPlacement, Depth, block_reward, block_view, block_view_parts, paid_block_reward,
    },
    live::saturating_u32,
    state::ApiState,
    transaction_routes::{RecentQuery, parse_id, recent_limit},
};
use crate::chain::{
    bootstrap::ChainStore,
    events::{finalized_cut, stored_reward, stored_stake_payout},
};
use axum::{
    Json,
    extract::{Path, Query, State},
};
use serde::Deserialize;
use tenrai_client_api::{
    ApiVersion, AtomAmount, BlockList, BlockState, BlockView, CutList, CutSummary, CutView,
    Hash384Hex,
};
use tenrai_primitives::Hash384;
use tenrai_traidag::{BlockStatus, BlockStatusRecord, EpochRules, FinalizedHead};

const DEFAULT_CUT_PAGE: u64 = 20;
const LOCATION_PAGE: usize = 256;
const MAX_CUT_PAGE: u64 = 100;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CutPageQuery {
    before: Option<u64>,
    limit: Option<u64>,
}

pub(crate) async fn block(
    State(state): State<ApiState>,
    Path(id): Path<String>,
) -> Result<Json<BlockView>, Failure> {
    let id = parse_id(&id)?;
    let snapshot = state.snapshot()?;
    let network = state.feed.address_network();
    let depth = Depth::of(&state, snapshot.head.height());
    let held = state
        .with_engine(|engine| {
            let queued = engine
                .queue()
                .entries()
                .iter()
                .find(|entry| entry.registered().block_id() == id.hash())
                .map(|entry| entry.registration_height());
            Ok(engine
                .pool()
                .get(id.hash())
                .map(|work| (work.header.clone(), work.body.clone(), queued)))
        })
        .await?;
    if let Some((header, body, queued)) = held {
        let placement = BlockPlacement {
            state: if queued.is_some() {
                BlockState::Registered
            } else {
                BlockState::Pooled
            },
            registration_height: queued,
            execution_height: None,
            reward: None,
        };
        return Ok(Json(block_view(&header, &body, network, placement, &depth)));
    }
    let view = state
        .query(move |chain| {
            let canonical = chain
                .store()
                .retained_work(chain.rules(), id.hash())
                .map_err(|_| Failure::internal())?;
            let (header, parents, transaction_ids, registration_height) = match canonical {
                Some((header, body, height)) => (
                    header,
                    body.parents().ids().to_vec(),
                    body.transactions()
                        .iter()
                        .map(|tx| tx.transaction_id())
                        .collect(),
                    height,
                ),
                None => {
                    let (header, compact, height) = chain
                        .store()
                        .compact_work(chain.rules(), id.hash())
                        .map_err(|_| Failure::internal())?
                        .ok_or(Failure::not_held(
                            "the block is unknown or outside the retained history",
                        ))?;
                    (
                        header,
                        compact.parents().ids().to_vec(),
                        compact
                            .transactions()
                            .iter()
                            .map(|tx| tx.body().transaction_id())
                            .collect(),
                        height,
                    )
                }
            };
            let record = status_record(&chain, id.hash())?;
            let paid = if record.is_none() {
                chain
                    .store()
                    .paid_work_reward(id.hash())
                    .map_err(|_| Failure::internal())?
            } else {
                None
            };
            let execution_height = record
                .and_then(BlockStatusRecord::execution_height)
                .or_else(|| paid.map(|stored| stored.reward().execution_height));
            let placement = BlockPlacement {
                state: if execution_height.is_some() {
                    BlockState::Executed
                } else {
                    BlockState::Retained
                },
                registration_height: Some(registration_height),
                execution_height,
                reward: record
                    .and_then(block_reward)
                    .or_else(|| paid.map(|stored| paid_block_reward(stored.reward()))),
            };
            Ok(block_view_parts(
                &header,
                &parents,
                transaction_ids,
                network,
                placement,
                &depth,
            ))
        })
        .await?;
    Ok(Json(view))
}

/// Execution and reward come from the status record, so empty blocks have them too.
fn status_record(
    chain: &ChainStore,
    block_id: Hash384,
) -> Result<Option<BlockStatusRecord>, Failure> {
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .map_err(|_| Failure::internal())?;
    BlockStatus::from_root(view.state().block_status_root())
        .record(&view.state_nodes(), block_id)
        .map_err(|_| Failure::internal())
}

pub(crate) async fn recent_blocks(
    State(state): State<ApiState>,
    Query(query): Query<RecentQuery>,
) -> Json<BlockList> {
    Json(BlockList {
        api_version: ApiVersion::V1,
        blocks: state.feed.recent_blocks(recent_limit(query.limit)),
    })
}

pub(crate) async fn cut(
    State(state): State<ApiState>,
    Path(height): Path<u64>,
) -> Result<Json<CutView>, Failure> {
    let snapshot = state.snapshot()?;
    let head = snapshot.head.height();
    if height > head {
        return Err(Failure::not_found("no cut is finalized at this height yet"));
    }
    let rules = snapshot.profile.epoch_rules();
    let depth = Depth::of(&state, head);
    let mut view = state
        .query(move |chain| cut_view(&chain, height, &depth, rules))
        .await?;
    if let Some(rewards) = state.feed.rewards_at(height) {
        view.rewards = Some(rewards.to_vec());
    }
    if let Some(finalized_at) = state.feed.finalized_at(height) {
        view.finalized_at_millis = Some(finalized_at);
    }
    Ok(Json(view))
}

pub(crate) async fn cuts(
    State(state): State<ApiState>,
    Query(query): Query<CutPageQuery>,
) -> Result<Json<CutList>, Failure> {
    let head = state.snapshot()?.head.height();
    let before = query
        .before
        .unwrap_or(head.saturating_add(1))
        .min(head.saturating_add(1));
    let limit = query
        .limit
        .unwrap_or(DEFAULT_CUT_PAGE)
        .clamp(1, MAX_CUT_PAGE);
    let first = before.saturating_sub(limit).max(1);
    if before <= 1 {
        return Ok(Json(CutList {
            api_version: ApiVersion::V1,
            cuts: Vec::new(),
            next_before: None,
        }));
    }
    let mut cuts = state
        .feed
        .recent_cuts(usize::try_from(MAX_CUT_PAGE * 3).unwrap_or(usize::MAX))
        .into_iter()
        .filter(|summary| summary.cut.height >= first && summary.cut.height < before)
        .collect::<Vec<_>>();
    let known = cuts
        .iter()
        .map(|summary| summary.cut.height)
        .collect::<std::collections::BTreeSet<_>>();
    let missing = (first..before)
        .filter(|height| !known.contains(height))
        .collect::<Vec<_>>();
    if !missing.is_empty() {
        let stored = state
            .query(move |chain| {
                Ok(missing
                    .into_iter()
                    .filter_map(|height| stored_summary(&chain, height))
                    .collect::<Vec<_>>())
            })
            .await?;
        cuts.extend(stored);
    }
    cuts.sort_by_key(|summary| std::cmp::Reverse(summary.cut.height));
    cuts.dedup_by_key(|summary| summary.cut.height);
    Ok(Json(CutList {
        api_version: ApiVersion::V1,
        next_before: (first > 1).then_some(first),
        cuts,
    }))
}

pub(crate) fn stored_summary(chain: &ChainStore, height: u64) -> Option<CutSummary> {
    let historical = chain
        .store()
        .historical_cut(chain.genesis(), chain.rules(), height)
        .ok()
        .flatten()?;
    let executed = chain
        .store()
        .executed_work_at(height)
        .ok()
        .flatten()
        .map_or(0, |work| work.len());
    let summary = chain.store().cut_summary(height).ok().flatten();
    Some(CutSummary {
        cut: finalized_cut(FinalizedHead::from_candidate(historical.candidate)),
        registered_blocks: saturating_u32(historical.registrations.len()),
        executed_blocks: saturating_u32(executed),
        rewards: summary.as_ref().map(|summary| {
            AtomAmount::new(
                summary
                    .rewards()
                    .iter()
                    .fold(0_u128, |total, reward| total.saturating_add(reward.amount)),
            )
        }),
        stake_rewards: summary
            .as_ref()
            .map(|summary| AtomAmount::new(summary.stake_rewards())),
        finalized_at_millis: summary.map(|summary| summary.finalized_at_millis()),
    })
}

fn cut_view(
    chain: &ChainStore,
    height: u64,
    depth: &Depth,
    rules: EpochRules,
) -> Result<CutView, Failure> {
    let (confirmations, work_confirmations) = depth.below(Some(height));
    if height == 0 {
        let genesis = chain.genesis().finalized_head();
        return Ok(CutView {
            api_version: ApiVersion::V1,
            cut: finalized_cut(genesis),
            epoch: 0,
            protocol_version: genesis.protocol_version(),
            registered_blocks: Vec::new(),
            executed_blocks: Vec::new(),
            transactions: 0,
            confirmations,
            work_confirmations,
            rewards: None,
            stake_rewards: None,
            stake_payouts: None,
            finalized_at_millis: None,
        });
    }
    let historical = chain
        .store()
        .historical_cut(chain.genesis(), chain.rules(), height)
        .map_err(|_| Failure::internal())?
        .ok_or(Failure::not_held(
            "this cut is outside the retained history",
        ))?;
    let finalized = FinalizedHead::from_candidate(historical.candidate);
    let executed = chain
        .store()
        .executed_work_at(height)
        .map_err(|_| Failure::internal())?
        .unwrap_or_default();
    let summary = chain.store().cut_summary(height).ok().flatten();
    Ok(CutView {
        api_version: ApiVersion::V1,
        cut: finalized_cut(finalized),
        epoch: rules.epoch_at_finalized_height(height),
        protocol_version: finalized.protocol_version(),
        registered_blocks: historical
            .registrations
            .into_iter()
            .map(Hash384Hex::new)
            .collect(),
        executed_blocks: executed.into_iter().map(Hash384Hex::new).collect(),
        transactions: transactions_at(chain, height)?,
        confirmations,
        work_confirmations,
        rewards: summary
            .as_ref()
            .map(|summary| summary.rewards().iter().map(stored_reward).collect()),
        stake_rewards: summary
            .as_ref()
            .map(|summary| AtomAmount::new(summary.stake_rewards())),
        stake_payouts: summary.as_ref().map(|summary| {
            summary
                .stake_payouts()
                .iter()
                .map(stored_stake_payout)
                .collect()
        }),
        finalized_at_millis: summary.map(|summary| summary.finalized_at_millis()),
    })
}

fn transactions_at(chain: &ChainStore, height: u64) -> Result<u32, Failure> {
    let mut after = None;
    super::cut_routes::funding::require_retained(chain, height)?;
    let mut count = chain
        .store()
        .private_funding_at_height(height, chain.rules())
        .map_err(|_| Failure::internal())?
        .len();
    loop {
        let page = chain
            .store()
            .finalized_transaction_locations_at_height(height, after, LOCATION_PAGE)
            .map_err(|_| Failure::internal())?;
        count = count.saturating_add(page.records().len());
        match page.next_after() {
            Some(next) => after = Some(next),
            None => return Ok(saturating_u32(count)),
        }
    }
}
