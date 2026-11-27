use super::{
    error::Failure,
    staking_routes::{
        StakePositionPageQuery, position_cursor, position_page_limit, position_view, with_stake,
    },
    state::ApiState,
    transaction_routes::parse_id,
    unbonding::Clock,
};
use axum::{
    Json,
    extract::{Path, Query, State},
};
use std::collections::BTreeSet;
use tenrai_client_api::{ApiVersion, AtomAmount, ValidatorPositionList};
use tenrai_traidag::{PosState, StakePositionKind, StakePositionRecord};

#[derive(Debug, Default, Eq, PartialEq)]
pub(crate) struct StakeTotals {
    pub(crate) self_bonded: u128,
    pub(crate) delegated: u128,
    pub(crate) stakers: u32,
}

/// Only principal that is still bonded counts; a position that asked to exit stays bonded until it unbonds.
pub(crate) fn stake_totals(records: &[StakePositionRecord]) -> StakeTotals {
    let mut owners = BTreeSet::new();
    let mut totals = StakeTotals::default();
    for record in records.iter().filter(|record| record.principal_is_bonded()) {
        owners.insert(record.owner_lock());
        let sum = match record.kind() {
            StakePositionKind::SelfBond => &mut totals.self_bonded,
            StakePositionKind::Delegated => &mut totals.delegated,
        };
        *sum = sum.saturating_add(record.principal_atoms());
    }
    totals.stakers = u32::try_from(owners.len()).unwrap_or(u32::MAX);
    totals
}

pub(crate) async fn validator_positions(
    State(state): State<ApiState>,
    Path(id): Path<String>,
    Query(query): Query<StakePositionPageQuery>,
) -> Result<Json<ValidatorPositionList>, Failure> {
    let id = parse_id(&id)?;
    let snapshot = state.snapshot()?;
    let clock = Clock::of(&snapshot);
    let position_capacity = snapshot
        .profile
        .epoch_snapshot_limits()
        .max_positions_per_validator();
    let network = state.feed.address_network();
    let after = query.cursor.as_deref().map(parse_id).transpose()?;
    let limit = position_page_limit(query.limit);
    let wanted = id.hash();
    let (page, totals, live, more) = state
        .stake_query(move |chain| {
            let max_positions = chain
                .rules()
                .widest()
                .epoch_snapshot_limits()
                .max_positions_per_validator();
            with_stake(&chain, |stake, reader| {
                let validator = stake
                    .validator(reader, wanted)
                    .map_err(|_| Failure::internal())?
                    .ok_or(Failure::not_found("the validator is not registered"))?;
                let records = PosState::validator_position_ids(reader, &validator, max_positions)
                    .map_err(|_| Failure::internal())?
                    .into_iter()
                    .map(|position_id| {
                        stake
                            .position(reader, position_id)
                            .map_err(|_| Failure::internal())?
                            .ok_or_else(Failure::internal)
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let totals = stake_totals(&records);
                let live = records.len();
                let mut page = records
                    .into_iter()
                    .filter(|record| {
                        after.is_none_or(|cursor| record.position_id() > cursor.hash())
                    })
                    .take(limit.saturating_add(1))
                    .collect::<Vec<_>>();
                let more = page.len() > limit;
                page.truncate(limit);
                Ok((page, totals, live, more))
            })
        })
        .await?;
    let positions = page
        .into_iter()
        .map(|record| position_view(record, network, clock))
        .collect::<Vec<_>>();
    let next_cursor = more.then(|| position_cursor(&positions));
    Ok(Json(ValidatorPositionList {
        api_version: ApiVersion::V1,
        finalized_height: clock.head,
        validator_id: id,
        total_bonded: AtomAmount::new(totals.self_bonded.saturating_add(totals.delegated)),
        self_bonded: AtomAmount::new(totals.self_bonded),
        delegated: AtomAmount::new(totals.delegated),
        stakers: totals.stakers,
        position_capacity,
        live_positions: u32::try_from(live).unwrap_or(u32::MAX),
        available_position_slots: position_capacity
            .saturating_sub(u32::try_from(live).unwrap_or(u32::MAX)),
        positions,
        next_cursor,
    }))
}

#[cfg(test)]
mod tests;
