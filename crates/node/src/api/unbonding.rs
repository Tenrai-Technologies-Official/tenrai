use super::{
    address_routes::parse_address, error::Failure, snapshot::ChainSnapshot, staking_routes,
    state::ApiState, transaction_routes::parse_id,
};
use axum::{
    Json,
    extract::{Path, Query, State},
};
use tenrai_client_api::{ApiVersion, AtomAmount, UnbondingPositions};
use tenrai_traidag::{EpochRules, StakePositionLifecycle};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Clock {
    pub(crate) head: u64,
    pub(crate) cut_interval_millis: u32,
    pub(crate) epochs: EpochRules,
    pub(crate) delay_cuts: u64,
    pub(crate) evidence_window_cuts: u64,
}

impl Clock {
    pub(crate) fn of(snapshot: &ChainSnapshot) -> Self {
        Self::at(snapshot.head.height(), snapshot.profile)
    }

    pub(crate) fn at(head: u64, profile: tenrai_traidag::ConsensusProfile) -> Self {
        Self {
            head,
            cut_interval_millis: profile.operating_work().rate().target_cut_interval_millis(),
            epochs: profile.epoch_rules(),
            delay_cuts: profile.unbonding_policy().delay_finalized_cuts(),
            evidence_window_cuts: profile.unbonding_policy().evidence_window_finalized_cuts(),
        }
    }

    pub(crate) fn withdrawable_height(self, lifecycle: StakePositionLifecycle) -> Option<u64> {
        match lifecycle {
            StakePositionLifecycle::Bonded => None,
            StakePositionLifecycle::Unbonding(schedule) => {
                Some(schedule.withdrawable_after_finalized_cut())
            }
            StakePositionLifecycle::DetachedUnbonding {
                withdrawable_after_finalized_cut,
                ..
            } => Some(withdrawable_after_finalized_cut),
            StakePositionLifecycle::ExitRequested {
                exit_request_height,
            } => {
                // The exit takes effect in the first committee frozen after the request.
                let frozen_after = exit_request_height.saturating_add(2);
                let epoch = self.epochs.epoch_at_finalized_height(frozen_after);
                let start = self.epochs.epoch_start_height(epoch).ok()?;
                let release = if start == frozen_after {
                    start
                } else {
                    self.epochs
                        .epoch_start_height(epoch.saturating_add(1))
                        .ok()?
                }
                .max(self.head.saturating_add(1));
                let scheduled = exit_request_height.saturating_add(self.delay_cuts);
                let evidence = release.saturating_add(self.evidence_window_cuts);
                Some(scheduled.max(evidence))
            }
        }
    }

    pub(crate) fn cuts_until(self, height: u64) -> u64 {
        height.saturating_sub(self.head)
    }

    pub(crate) fn millis_for(self, cuts: u64) -> u64 {
        cuts.saturating_mul(u64::from(self.cut_interval_millis))
    }
}

pub(crate) async fn unbonding(
    State(state): State<ApiState>,
    Path(address): Path<String>,
    Query(query): Query<staking_routes::StakePositionPageQuery>,
) -> Result<Json<UnbondingPositions>, Failure> {
    let (text, lock) = parse_address(&state, &address)?;
    let snapshot = state.snapshot()?;
    let clock = Clock::of(&snapshot);
    let after = query
        .cursor
        .as_deref()
        .map(parse_id)
        .transpose()?
        .map(|cursor| cursor.hash());
    let positions = staking_routes::owned_position_page(
        &state,
        lock,
        clock,
        after,
        staking_routes::position_page_limit(query.limit),
    )
    .await?;
    let next_cursor = positions
        .more
        .then(|| staking_routes::position_cursor(&positions.positions));
    Ok(Json(UnbondingPositions {
        api_version: ApiVersion::V1,
        address: text,
        finalized_height: clock.head,
        target_cut_interval_millis: clock.cut_interval_millis,
        unbonding_delay_cuts: clock.delay_cuts,
        estimated_unbonding_millis: clock.millis_for(clock.delay_cuts),
        unbonding: AtomAmount::new(positions.unbonding),
        withdrawable: AtomAmount::new(positions.withdrawable),
        next_cursor,
        positions: positions.positions,
    }))
}
