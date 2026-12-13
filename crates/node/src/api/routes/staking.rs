use super::{
    address_routes::parse_batch, error::Failure, ledger_view::address, state::ApiState,
    transaction_routes::parse_id, unbonding::Clock,
};
use crate::chain::bootstrap::ChainStore;
use axum::{
    Json,
    extract::{Path, Query, State},
};
use serde::Deserialize;
use tenrai_client_api::{
    AddressBatchRequest, ApiVersion, AtomAmount, Hash384Hex, MAX_STAKE_POSITION_PAGE_LIMIT,
    MAX_VALIDATOR_PAGE_LIMIT, StakePositionDetail, StakePositionKindName, StakePositionList,
    StakePositionState, StakePositionView, UtxoCursor, ValidatorDetail, ValidatorInactiveReason,
    ValidatorList, ValidatorPendingCommission, ValidatorPendingEndpoint, ValidatorSlashForfeiture,
    ValidatorSlashStatus, ValidatorState, ValidatorView,
};
use tenrai_primitives::{AddressNetwork, Hash384, SpendLock};
use tenrai_traidag::{
    ActiveCommittee, ConsensusProfile, PosState, StakePositionKind, StakePositionLifecycle,
    StakePositionRecord, ValidatorLifecycle, ValidatorRecord, patricia::walk::WalkLimits,
};
use tenrai_traidag_storage::{FinalizedStateView, StateNodeReader};

const DEFAULT_STAKE_POSITION_PAGE_LIMIT: u16 = 100;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ValidatorPageQuery {
    cursor: Option<String>,
    limit: Option<u16>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StakePositionPageQuery {
    pub(crate) cursor: Option<String>,
    pub(crate) limit: Option<u16>,
}

pub(crate) async fn validators(
    State(state): State<ApiState>,
    Query(query): Query<ValidatorPageQuery>,
) -> Result<Json<ValidatorList>, Failure> {
    let snapshot = state.snapshot()?;
    let network = state.feed.address_network();
    let limit = usize::from(
        query
            .limit
            .unwrap_or(100)
            .clamp(1, MAX_VALIDATOR_PAGE_LIMIT),
    );
    let after = query.cursor.as_deref().map(parse_id).transpose()?;
    let list = state
        .stake_query(move |chain| {
            with_stake_view(&chain, |stake, reader, view| {
                let set = ValidatorSet::read(&chain, stake, reader, view)?;
                let bonded = if view.state().stake_state_root() == snapshot.stake_state_root {
                    snapshot.total_bonded
                } else {
                    let limits = chain.rules().widest().epoch_snapshot_limits();
                    let unbonding = stake
                        .unbonding_principal(
                            reader,
                            WalkLimits::new(
                                limits.max_nodes_per_map() as usize,
                                limits.max_stake_positions() as usize,
                            ),
                            Some((snapshot.stake_state_root, snapshot.supply.unbonding.atoms())),
                        )
                        .map_err(|_| Failure::internal())?;
                    stake
                        .stake_principal(reader)
                        .map_err(|_| Failure::internal())?
                        .checked_sub(unbonding)
                        .ok_or_else(Failure::internal)?
                };
                let mut records = validator_records(&chain, stake, reader)?;
                records.sort_by_key(ValidatorRecord::validator_id);
                let registered_validators = u32::try_from(records.len()).unwrap_or(u32::MAX);
                let mut validators = records
                    .iter()
                    .filter(|record| {
                        after.is_none_or(|cursor| record.validator_id() > cursor.hash())
                    })
                    .take(limit.saturating_add(1))
                    .map(|record| {
                        let exit_request_height =
                            validator_exit_request_height(stake, reader, record)?;
                        validator_view(record, network, &set, exit_request_height)
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let more = validators.len() > limit;
                validators.truncate(limit);
                let profile = set.profile;
                let live_positions = set.live_positions;
                let finalized_height = set.height;
                let next_cursor = if more {
                    validators
                        .last()
                        .and_then(|last| UtxoCursor::new(last.validator_id.to_hex()).ok())
                } else {
                    None
                };
                let limits = profile.epoch_snapshot_limits();
                let validator_capacity = limits.max_validator_records();
                let position_capacity = limits.max_stake_positions();
                let policy = profile.stake_admission_policy();
                Ok(ValidatorList {
                    api_version: ApiVersion::V1,
                    finalized_height,
                    total_bonded: AtomAmount::new(bonded),
                    minimum_delegation: AtomAmount::new(policy.minimum_delegation_atoms()),
                    minimum_self_bond: AtomAmount::new(policy.minimum_self_bond_atoms()),
                    validator_capacity,
                    available_validator_slots: validator_capacity
                        .saturating_sub(registered_validators),
                    position_capacity,
                    live_positions,
                    available_position_slots: position_capacity.saturating_sub(live_positions),
                    validators,
                    next_cursor,
                })
            })
        })
        .await?;
    Ok(Json(list))
}

pub(crate) async fn validator(
    State(state): State<ApiState>,
    Path(id): Path<String>,
) -> Result<Json<ValidatorDetail>, Failure> {
    let id = parse_id(&id)?;
    let network = state.feed.address_network();
    let detail = state
        .query(move |chain| {
            with_stake_view(&chain, |stake, reader, view| {
                let set = ValidatorSet::read(&chain, stake, reader, view)?;
                let clock = Clock::at(set.height, set.profile);
                let record = stake
                    .validator(reader, id.hash())
                    .map_err(|_| Failure::internal())?
                    .ok_or(Failure::not_found("the validator is not registered"))?;
                let self_bond = stake
                    .position(reader, record.self_bond_position_id())
                    .map_err(|_| Failure::internal())?
                    .map(|position| {
                        let exit_request_height = position.reward_exit_height();
                        (exit_request_height, position_view(position, network, clock))
                    });
                Ok(ValidatorDetail {
                    api_version: ApiVersion::V1,
                    finalized_height: clock.head,
                    validator: validator_view(
                        &record,
                        network,
                        &set,
                        self_bond.as_ref().and_then(|(height, _)| *height),
                    )?,
                    self_bond: self_bond.map(|(_, view)| view),
                })
            })
        })
        .await?;
    Ok(Json(detail))
}

pub(crate) async fn validator_slash(
    State(state): State<ApiState>,
    Path(id): Path<String>,
) -> Result<Json<ValidatorSlashStatus>, Failure> {
    let id = parse_id(&id)?;
    state.snapshot()?;
    let status = state
        .stake_query(move |chain| {
            let view = chain
                .store()
                .finalized_state(chain.genesis(), chain.rules())
                .map_err(|_| Failure::internal())?;
            let reader = view.state_nodes();
            let finalized = view.state();
            let stake = PosState::from_roots(
                finalized.validator_registry_root(),
                finalized.stake_state_root(),
                finalized.pending_exit_root(),
            )
            .map_err(|_| Failure::internal())?;
            let registered = stake
                .validator(&reader, id.hash())
                .map_err(|_| Failure::internal())?
                .is_some();
            let forfeiture = view
                .settlement_state()
                .map_err(|_| Failure::internal())?
                .slash_forfeiture(&reader, id.hash())
                .map_err(|_| Failure::internal())?;
            if !registered && forfeiture.is_none() {
                return Err(Failure::not_found("the validator is not registered"));
            }
            Ok(ValidatorSlashStatus {
                api_version: ApiVersion::V1,
                finalized_height: view.head().height(),
                validator_id: Hash384Hex::new(id.hash()),
                active_forfeiture: forfeiture.map(|record| ValidatorSlashForfeiture {
                    self_bond_position_id: Hash384Hex::new(record.self_bond_position_id()),
                    evidence_id: Hash384Hex::new(record.evidence_id()),
                    evidence_height: record.evidence_height(),
                    applied_height: record.applied_height(),
                    retire_height: record.retire_height(),
                    position_count: record.position_count(),
                    burned_principal: AtomAmount::new(record.burned_principal_atoms()),
                }),
            })
        })
        .await?;
    Ok(Json(status))
}

pub(crate) async fn position(
    State(state): State<ApiState>,
    Path(id): Path<String>,
) -> Result<Json<StakePositionDetail>, Failure> {
    let id = parse_id(&id)?;
    let clock = Clock::of(&*state.snapshot()?);
    let network = state.feed.address_network();
    let detail = state
        .query(move |chain| {
            with_stake(&chain, |stake, reader| {
                let record = stake
                    .position(reader, id.hash())
                    .map_err(|_| Failure::internal())?
                    .ok_or(Failure::not_found("the stake position does not exist"))?;
                Ok(StakePositionDetail {
                    api_version: ApiVersion::V1,
                    finalized_height: clock.head,
                    position: position_view(record, network, clock),
                })
            })
        })
        .await?;
    Ok(Json(detail))
}

pub(crate) async fn positions_of(
    State(state): State<ApiState>,
    Query(query): Query<StakePositionPageQuery>,
    Json(request): Json<AddressBatchRequest>,
) -> Result<Json<StakePositionList>, Failure> {
    let wanted = parse_batch(&state, &request.addresses)?
        .into_iter()
        .map(|(_, lock)| lock)
        .collect::<std::collections::BTreeSet<_>>();
    let clock = Clock::of(&*state.snapshot()?);
    let network = state.feed.address_network();
    let after = query.cursor.as_deref().map(parse_id).transpose()?;
    let limit = position_page_limit(query.limit);
    let (positions, more) = state
        .stake_query(move |chain| {
            with_stake(&chain, |stake, reader| {
                let records = position_records(&chain, stake, reader)?;
                let (page, more) = position_page(
                    records,
                    after.map(|cursor| cursor.hash()),
                    limit,
                    |record| {
                        wanted.contains(&record.owner_lock())
                            || wanted.contains(&record.reward_lock())
                    },
                );
                Ok((
                    page.into_iter()
                        .map(|record| position_view(record, network, clock))
                        .collect::<Vec<_>>(),
                    more,
                ))
            })
        })
        .await?;
    let next_cursor = more.then(|| position_cursor(&positions));
    Ok(Json(StakePositionList {
        api_version: ApiVersion::V1,
        finalized_height: clock.head,
        positions,
        next_cursor,
    }))
}

pub(crate) struct OwnedPositionPage {
    pub(crate) positions: Vec<StakePositionView>,
    pub(crate) more: bool,
    pub(crate) unbonding: u128,
    pub(crate) withdrawable: u128,
}

pub(crate) async fn owned_position_page(
    state: &ApiState,
    owner: SpendLock,
    clock: Clock,
    after: Option<Hash384>,
    limit: usize,
) -> Result<OwnedPositionPage, Failure> {
    let network = state.feed.address_network();
    state
        .stake_query(move |chain| {
            with_stake(&chain, |stake, reader| {
                let records = position_records(&chain, stake, reader)?;
                let records = records
                    .into_iter()
                    .filter(|record| {
                        record.owner_lock() == owner
                            && record.lifecycle() != StakePositionLifecycle::Bonded
                    })
                    .collect::<Vec<_>>();
                let (unbonding, withdrawable) = owned_totals(&records, clock);
                let (page, more) = position_page(records, after, limit, |_| true);
                Ok(OwnedPositionPage {
                    positions: page
                        .into_iter()
                        .map(|record| position_view(record, network, clock))
                        .collect(),
                    more,
                    unbonding,
                    withdrawable,
                })
            })
        })
        .await
}

fn validator_records(
    chain: &ChainStore,
    stake: &PosState,
    reader: &StateNodeReader<'_>,
) -> Result<Vec<ValidatorRecord>, Failure> {
    let limits = chain.rules().widest().epoch_snapshot_limits();
    stake
        .validator_records(
            reader,
            WalkLimits::new(
                limits.max_nodes_per_map() as usize,
                limits.max_validator_records() as usize,
            ),
        )
        .map_err(|_| Failure::internal())
}

fn position_records(
    chain: &ChainStore,
    stake: &PosState,
    reader: &StateNodeReader<'_>,
) -> Result<Vec<StakePositionRecord>, Failure> {
    let limits = chain.rules().widest().epoch_snapshot_limits();
    stake
        .position_records(
            reader,
            WalkLimits::new(
                limits.max_nodes_per_map() as usize,
                limits.max_stake_positions() as usize,
            ),
        )
        .map_err(|_| Failure::internal())
}

fn position_page(
    mut records: Vec<StakePositionRecord>,
    after: Option<Hash384>,
    limit: usize,
    matches: impl Fn(&StakePositionRecord) -> bool,
) -> (Vec<StakePositionRecord>, bool) {
    records.retain(matches);
    records.sort_by_key(|record| record.position_id());
    let mut page = records
        .into_iter()
        .filter(|record| after.is_none_or(|cursor| record.position_id() > cursor))
        .take(limit.saturating_add(1))
        .collect::<Vec<_>>();
    let more = page.len() > limit;
    page.truncate(limit);
    (page, more)
}

pub(crate) fn position_page_limit(limit: Option<u16>) -> usize {
    usize::from(
        limit
            .unwrap_or(DEFAULT_STAKE_POSITION_PAGE_LIMIT)
            .clamp(1, MAX_STAKE_POSITION_PAGE_LIMIT),
    )
}

pub(crate) fn position_cursor(positions: &[StakePositionView]) -> UtxoCursor {
    let position = positions
        .last()
        .expect("a continued position page has a final position");
    UtxoCursor::new(position.position_id.to_hex()).expect("position identifiers are valid cursors")
}

fn owned_totals(records: &[StakePositionRecord], clock: Clock) -> (u128, u128) {
    records.iter().fold((0_u128, 0_u128), |totals, record| {
        let principal = record.principal_atoms();
        match record.lifecycle() {
            StakePositionLifecycle::Bonded => totals,
            StakePositionLifecycle::Unbonding(schedule)
                if schedule.is_withdrawable_at(clock.head) =>
            {
                (totals.0, totals.1.saturating_add(principal))
            }
            StakePositionLifecycle::DetachedUnbonding { .. }
                if record.is_withdrawable_at(clock.head) =>
            {
                (totals.0, totals.1.saturating_add(principal))
            }
            StakePositionLifecycle::DetachedUnbonding { .. } => {
                (totals.0.saturating_add(principal), totals.1)
            }
            StakePositionLifecycle::ExitRequested { .. } | StakePositionLifecycle::Unbonding(_) => {
                (totals.0.saturating_add(principal), totals.1)
            }
        }
    })
}

pub(crate) fn with_stake<T>(
    chain: &ChainStore,
    read: impl FnOnce(&PosState, &StateNodeReader<'_>) -> Result<T, Failure>,
) -> Result<T, Failure> {
    with_stake_view(chain, |stake, reader, _| read(stake, reader))
}

fn with_stake_view<T>(
    chain: &ChainStore,
    read: impl FnOnce(&PosState, &StateNodeReader<'_>, &FinalizedStateView<'_>) -> Result<T, Failure>,
) -> Result<T, Failure> {
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .map_err(|_| Failure::internal())?;
    let state = view.state();
    let stake = PosState::from_roots(
        state.validator_registry_root(),
        state.stake_state_root(),
        state.pending_exit_root(),
    )
    .map_err(|_| Failure::internal())?;
    read(&stake, &view.state_nodes(), &view)
}

struct ValidatorSet {
    height: u64,
    profile: ConsensusProfile,
    committee: ActiveCommittee,
    live_positions: u32,
}

impl ValidatorSet {
    fn read(
        chain: &ChainStore,
        stake: &PosState,
        reader: &StateNodeReader<'_>,
        view: &FinalizedStateView<'_>,
    ) -> Result<Self, Failure> {
        let height = view.head().height();
        Ok(Self {
            height,
            profile: chain.rules().at(height.saturating_add(1)),
            committee: view.active_committee().map_err(|_| Failure::internal())?,
            // Detached positions still occupy global slots after their validator leaves.
            live_positions: stake
                .position_count(reader)
                .map_err(|_| Failure::internal())?,
        })
    }
}

fn validator_view(
    record: &ValidatorRecord,
    network: AddressNetwork,
    set: &ValidatorSet,
    exit_request_height: Option<u64>,
) -> Result<ValidatorView, Failure> {
    let epoch_rules = set.profile.epoch_rules();
    let limits = set.profile.epoch_snapshot_limits();
    let position_capacity = limits.max_positions_per_validator();
    let is_active = set
        .committee
        .active()
        .iter()
        .any(|member| member.validator_id == record.validator_id());
    let inactive_reasons = if is_active {
        Vec::new()
    } else {
        validator_inactive_reasons(
            record,
            epoch_rules.epoch_at_finalized_height(set.height),
            set.profile
                .rule_set_parameters()
                .validator_heartbeat_grace_epochs(),
        )
    };
    let activation_height = epoch_rules
        .epoch_start_height(record.eligible_after_epoch())
        .map_err(|_| Failure::internal())?;
    let pending_commission = record
        .pending_commission()
        .map(|pending| {
            Ok::<ValidatorPendingCommission, Failure>(ValidatorPendingCommission {
                bps: pending.commission_bps(),
                activate_after_epoch: pending.activate_after_epoch(),
                activate_after_height: epoch_rules
                    .epoch_start_height(pending.activate_after_epoch())
                    .map_err(|_| Failure::internal())?,
            })
        })
        .transpose()?;
    let pending_endpoint = record
        .pending_endpoint()
        .map(|pending| {
            Ok::<ValidatorPendingEndpoint, Failure>(ValidatorPendingEndpoint {
                overlay_endpoint_hex: hex::encode(pending.endpoint().canonical_bytes()),
                activate_after_epoch: pending.activate_after_epoch(),
                activate_after_height: epoch_rules
                    .epoch_start_height(pending.activate_after_epoch())
                    .map_err(|_| Failure::internal())?,
            })
        })
        .transpose()?;
    Ok(ValidatorView {
        validator_id: Hash384Hex::new(record.validator_id()),
        owner_address: address(record.owner_lock(), network),
        owner_nonce: record.owner_nonce(),
        state: match record.lifecycle() {
            ValidatorLifecycle::Eligible => ValidatorState::Eligible,
            ValidatorLifecycle::ExitRequested => ValidatorState::ExitRequested,
        },
        exit_request_height,
        is_active,
        inactive_reasons,
        self_bond_position_id: Hash384Hex::new(record.self_bond_position_id()),
        position_capacity,
        live_positions: record.live_position_count(),
        available_position_slots: position_capacity.saturating_sub(record.live_position_count()),
        accepting_delegations: record.lifecycle() == ValidatorLifecycle::Eligible
            && record.live_position_count() < position_capacity
            && set.live_positions < limits.max_stake_positions(),
        consensus_key_version: record.consensus_key_version(),
        consensus_public_key: hex::encode(record.consensus_public_key()),
        overlay_endpoint_hex: hex::encode(record.endpoint().canonical_bytes()),
        pending_endpoint,
        commission_bps: record.commission_bps(),
        pending_commission,
        last_heartbeat_epoch: record.last_heartbeat_epoch(),
        last_attendance_epoch: record.last_attendance_epoch(),
        jailed_until_epoch: (record.jailed_until_epoch() != 0)
            .then_some(record.jailed_until_epoch()),
        activation_epoch: record.eligible_after_epoch(),
        activation_height,
        penalty_generation: record.penalty_generation(),
        pending_key_activation_epoch: record
            .pending_consensus_key()
            .map(|key| key.activate_after_epoch()),
    })
}

fn validator_exit_request_height(
    stake: &PosState,
    reader: &StateNodeReader<'_>,
    record: &ValidatorRecord,
) -> Result<Option<u64>, Failure> {
    if record.lifecycle() != ValidatorLifecycle::ExitRequested {
        return Ok(None);
    }
    stake
        .position(reader, record.self_bond_position_id())
        .map_err(|_| Failure::internal())?
        .and_then(|position| position.reward_exit_height())
        .map(Some)
        .ok_or_else(Failure::internal)
}

fn validator_inactive_reasons(
    record: &ValidatorRecord,
    current_epoch: u64,
    heartbeat_grace_epochs: u64,
) -> Vec<ValidatorInactiveReason> {
    let lifecycle_eligible = record.lifecycle() == ValidatorLifecycle::Eligible;
    let mut reasons = Vec::with_capacity(4);
    if !lifecycle_eligible {
        reasons.push(ValidatorInactiveReason::ExitRequested);
    }
    if record.eligible_after_epoch() > current_epoch {
        reasons.push(ValidatorInactiveReason::ActivationPending);
    }
    if lifecycle_eligible && !record.is_live_for_epoch(current_epoch, heartbeat_grace_epochs) {
        reasons.push(ValidatorInactiveReason::HeartbeatExpired);
    }
    if record.is_jailed_for_epoch(current_epoch) {
        reasons.push(ValidatorInactiveReason::Jailed);
    }
    reasons
}

pub(crate) fn position_view(
    record: StakePositionRecord,
    network: AddressNetwork,
    clock: Clock,
) -> StakePositionView {
    let (state, withdrawable_after_height) = match record.lifecycle() {
        StakePositionLifecycle::Bonded => (StakePositionState::Bonded, None),
        StakePositionLifecycle::ExitRequested { .. } => (StakePositionState::ExitRequested, None),
        StakePositionLifecycle::Unbonding(schedule) => (
            if schedule.is_withdrawable_at(clock.head) {
                StakePositionState::Withdrawable
            } else {
                StakePositionState::Unbonding
            },
            Some(schedule.withdrawable_after_finalized_cut()),
        ),
        StakePositionLifecycle::DetachedUnbonding {
            withdrawable_after_finalized_cut,
            ..
        } => (
            if record.is_withdrawable_at(clock.head) {
                StakePositionState::Withdrawable
            } else {
                StakePositionState::Unbonding
            },
            Some(withdrawable_after_finalized_cut),
        ),
    };
    let cuts = clock
        .withdrawable_height(record.lifecycle())
        .map(|height| clock.cuts_until(height));
    StakePositionView {
        position_id: Hash384Hex::new(record.position_id()),
        validator_id: Hash384Hex::new(record.validator_id()),
        owner_address: address(record.owner_lock(), network),
        reward_address: address(record.reward_lock(), network),
        principal: AtomAmount::new(record.principal_atoms()),
        position_nonce: record.position_nonce(),
        kind: match record.kind() {
            StakePositionKind::SelfBond => StakePositionKindName::SelfBond,
            StakePositionKind::Delegated => StakePositionKindName::Delegated,
        },
        state,
        future_rewards_eligible: record.is_bonded_for_new_snapshot(),
        exit_request_height: record.reward_exit_height(),
        withdrawable_after_height,
        cuts_until_withdrawable: cuts,
        estimated_millis_until_withdrawable: cuts.map(|cuts| clock.millis_for(cuts)),
    }
}

#[cfg(test)]
#[path = "../tests/staking_routes.rs"]
mod tests;
