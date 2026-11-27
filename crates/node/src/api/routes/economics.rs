use super::{error::Failure, estimate, state::ApiState};
use crate::chain::{
    api_limits::RpcLane,
    view::{FeeQuote, fee_quote as quote},
};
use axum::{
    Json,
    extract::{Query, State},
};
use serde::Deserialize;
use tenrai_client_api::{
    ApiVersion, AtomAmount, CoinSupply, EmissionSchedule, FeeEstimate, MiningEstimate,
    StakingEstimate,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MiningQuery {
    hashes_per_second: f64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StakingQuery {
    amount: AtomAmount,
}

pub(crate) async fn supply(State(state): State<ApiState>) -> Result<Json<CoinSupply>, Failure> {
    Ok(Json(state.snapshot()?.supply.clone()))
}

pub(crate) async fn emission(
    State(state): State<ApiState>,
) -> Result<Json<EmissionSchedule>, Failure> {
    Ok(Json(state.snapshot()?.emission.clone()))
}

pub(crate) async fn mining_estimate(
    State(state): State<ApiState>,
    Query(query): Query<MiningQuery>,
) -> Result<Json<MiningEstimate>, Failure> {
    if !estimate::valid_hash_rate(query.hashes_per_second) {
        return Err(Failure::invalid(
            "hashes_per_second must be a finite, non-negative rate",
        ));
    }
    let snapshot = state.snapshot()?;
    let observed = state.feed.rates().network_hashes_per_second;
    let network = if observed > 0.0 {
        observed
    } else {
        snapshot.daa.expected_hashes_per_block * f64::from(snapshot.daa.target_blocks_per_second)
    };
    let outlook = estimate::mining(
        query.hashes_per_second,
        network,
        snapshot.daa.target_blocks_per_second,
        snapshot.daa.expected_hashes_per_block,
        snapshot.work_subsidy_per_day,
    );
    Ok(Json(MiningEstimate {
        api_version: ApiVersion::V1,
        finalized_height: snapshot.head.height(),
        hashes_per_second: query.hashes_per_second,
        network_hashes_per_second: network,
        network_share: outlook.network_share,
        expected_blocks_per_day: outlook.expected_blocks_per_day,
        work_subsidy_per_day: AtomAmount::new(snapshot.work_subsidy_per_day),
        expected_reward_per_day: AtomAmount::new(outlook.expected_reward_per_day),
    }))
}

pub(crate) async fn staking_estimate(
    State(state): State<ApiState>,
    Query(query): Query<StakingQuery>,
) -> Result<Json<StakingEstimate>, Failure> {
    let snapshot = state.snapshot()?;
    let outlook = estimate::staking(
        query.amount.atoms(),
        snapshot.total_bonded,
        snapshot.stake_subsidy_per_day,
    );
    Ok(Json(StakingEstimate {
        api_version: ApiVersion::V1,
        finalized_height: snapshot.head.height(),
        amount: query.amount,
        total_bonded: AtomAmount::new(snapshot.total_bonded),
        stake_subsidy_per_day: AtomAmount::new(snapshot.stake_subsidy_per_day),
        expected_reward_per_day: AtomAmount::new(outlook.expected_reward_per_day),
        annual_percentage_rate: outlook.annual_percentage_rate,
    }))
}

pub(crate) async fn fee_quote(State(state): State<ApiState>) -> Result<Json<FeeQuote>, Failure> {
    let _permit = state.admit(RpcLane::Status).await?;
    Ok(Json(quote(state.snapshot()?.profile)))
}

pub(crate) async fn fee_estimate(
    State(state): State<ApiState>,
) -> Result<Json<FeeEstimate>, Failure> {
    let _permit = state.admit(RpcLane::Status).await?;
    let snapshot = state.snapshot()?;
    let (entries, pooled_mass) = state
        .with_engine(|engine| {
            let mempool = engine.mempool();
            Ok((
                mempool
                    .by_priority()
                    .map(|entry| (entry.fee_atoms, entry.mass))
                    .collect::<Vec<_>>(),
                mempool.mass(),
            ))
        })
        .await?;
    let rules = snapshot.profile.execution_rules();
    let rate = snapshot.profile.operating_work().rate();
    let blocks_per_cut = u64::from(rate.work_blocks_per_second())
        .saturating_mul(u64::from(rate.target_cut_interval_millis()))
        / 1_000;
    let mass_per_cut = blocks_per_cut.saturating_mul(rules.work_mass().max_payload_mass);
    let minimum = snapshot.manifest.minimum_fee_per_mass.atoms();
    Ok(Json(FeeEstimate {
        api_version: ApiVersion::V1,
        finalized_height: snapshot.head.height(),
        minimum_fee_per_mass: AtomAmount::new(minimum),
        max_transaction_mass: snapshot.manifest.max_transaction_mass,
        pooled_mass,
        suggestions: estimate::fee_suggestions(&entries, minimum, mass_per_cut.max(1)),
    }))
}
