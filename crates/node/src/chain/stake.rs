use super::engine::{CutEngine, CutEngineError};
use super::stake_cache::StakePayoutCacheKey;
use std::collections::{BTreeMap, btree_map::Entry};
use std::sync::Arc;
use tenrai_primitives::{Hash384, params::rule_set::RuleSetParameters};
use tenrai_traidag::patricia::WalkLimits;
use tenrai_traidag::pos::EpochAttendanceSummary;
use tenrai_traidag::{
    ATTENDANCE_SLOTS_PER_EPOCH, AttendanceState, AttendanceWindow, PosState, StakeAccountingPool,
    StakePayoutError, StakePayouts, StakePoolClosure, StakePositionRecord, StakePositionShare,
    StakeRewardEligibility, ValidatorRecord, distribute_stake_rewards_with_rules,
    validator_position_index_contains,
};
use tenrai_traidag_storage::{FinalizedStateLocator, FinalizedStateView};

#[derive(Clone, Debug, Eq, PartialEq)]
struct StakeRewardSource {
    eligibility: StakeRewardEligibility,
    validators: Vec<ValidatorRecord>,
    positions: Vec<StakePositionRecord>,
    rule_set: RuleSetParameters,
}

fn reward_attendance_schedule<'a>(
    participation_epoch: u64,
    attendance_absent_by_rule: bool,
    active: Option<&'a AttendanceWindow>,
    summary: Option<&'a EpochAttendanceSummary>,
) -> Result<Option<(&'a AttendanceWindow, &'a EpochAttendanceSummary)>, StakePayoutError> {
    match (active, summary) {
        (None, None) if attendance_absent_by_rule => Ok(None),
        (Some(_), None) if participation_epoch == 0 => Ok(None),
        (Some(active), Some(summary)) => Ok(Some((active, summary))),
        _ => Err(StakePayoutError::AttendanceSchedule),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExitPoolEntitlement {
    None,
    Full,
    Checkpoint(u64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StakeShareDisposition {
    Eligible(Option<u64>),
    Forfeited,
}

impl CutEngine {
    /// Builds the bounded settlement step for one finalized cut.
    pub(super) fn stake_payouts(&self, height: u64) -> Result<StakePayouts, CutEngineError> {
        let rules = self.chain().rules();
        let days = rules.at(height).days();
        let Some(income_interval) = days.interval_of_cut(height) else {
            return Ok(StakePayouts::default());
        };

        let genesis = self.chain().genesis();
        let store = self.chain().store();
        let view = store.finalized_state(genesis, rules)?;
        let reader = view.state_nodes();
        let settlement = view.settlement_state()?;

        let closing = if days.closes_interval_at(height) {
            let pool = settlement.stake_pool(&reader, income_interval)?.ok_or(
                CutEngineError::StakePoolMissing {
                    interval: income_interval,
                },
            )?;
            if !pool.is_open() {
                return Err(CutEngineError::StakePoolCloseState {
                    interval: income_interval,
                });
            }
            let (total_weight, position_count) = match self.cached_stake_payout_shares(pool)? {
                Some(shares) => (
                    shares
                        .first()
                        .ok_or(StakePayoutError::NoEligibleStake)?
                        .total_weight(),
                    u32::try_from(shares.len()).map_err(|_| StakePayoutError::PositionCount)?,
                ),
                None => (0, 0),
            };
            Some(StakePoolClosure {
                interval: income_interval,
                total_weight,
                position_count,
            })
        } else {
            None
        };

        // The closing cut freezes its pool. Payout starts with the next cut.
        if closing.is_some() {
            return Ok(StakePayouts {
                closing,
                ..StakePayouts::default()
            });
        }

        let Some(interval) = self.frozen_pool_interval(&view)? else {
            return Ok(StakePayouts::default());
        };
        let pool = settlement
            .stake_pool(&reader, interval)?
            .ok_or(CutEngineError::StakePoolMissing { interval })?;
        if pool.is_open() {
            return Ok(StakePayouts::default());
        }

        if pool.position_count() == 0 || pool.accrued_atoms() == 0 {
            let payout_rule_set = rules.at(pool.source_height()).rule_set_parameters();
            return Ok(StakePayouts {
                payout_interval: Some(interval),
                payout_rule_set: Some(payout_rule_set),
                settles_pool: Some(interval),
                shares: Vec::new(),
                payout_positions: pool.position_count(),
                ..StakePayouts::default()
            });
        }

        let all = self
            .cached_stake_payout_shares(pool)?
            .ok_or(StakePayoutError::AllocationWeights)?;
        let allocation_count =
            u32::try_from(all.len()).map_err(|_| StakePayoutError::PositionCount)?;
        if allocation_count != pool.position_count()
            || all
                .iter()
                .any(|share| share.total_weight() != pool.total_weight())
        {
            return Err(StakePayoutError::AllocationWeights.into());
        }
        let payout_rule_set = rules.at(pool.source_height()).rule_set_parameters();
        let (prefix, finishes) = payout_prefix(
            all.as_ref(),
            pool.cursor(),
            payout_rule_set.max_stake_payout_records(),
            |share| share.validator_id,
        )?;
        let payout_positions =
            u32::try_from(prefix.len()).map_err(|_| StakePayoutError::PositionCount)?;
        let shares = self.apply_exit_checkpoints(&view, pool, interval, height, prefix)?;
        if shares.is_empty() {
            return Err(CutEngineError::StakePayoutCursor { interval });
        }
        let shares = shares
            .into_iter()
            .map(StakePositionShare::into_payout_share)
            .collect();

        Ok(StakePayouts {
            closing: None,
            payout_interval: Some(interval),
            payout_rule_set: Some(payout_rule_set),
            settles_pool: finishes.then_some(interval),
            shares,
            payout_positions,
        })
    }

    fn apply_exit_checkpoints(
        &self,
        view: &FinalizedStateView<'_>,
        pool: StakeAccountingPool,
        interval: u64,
        candidate_height: u64,
        shares: Vec<StakePositionShare>,
    ) -> Result<Vec<StakePositionShare>, CutEngineError> {
        let stake = PosState::from_roots(
            view.state().validator_registry_root(),
            view.state().stake_state_root(),
            view.state().pending_exit_root(),
        )?;
        let reader = view.state_nodes();
        let settlement = view.settlement_state()?;
        let mut dispositions = Vec::with_capacity(shares.len());
        for share in &shares {
            let disposition = match stake.position(&reader, share.position_id)? {
                Some(position) => StakeShareDisposition::Eligible(position.reward_exit_height()),
                None => {
                    let forfeiture = settlement
                        .slash_forfeiture(&reader, share.validator_id)?
                        .ok_or(StakePayoutError::MissingCurrentPosition)?;
                    if !validator_position_index_contains(
                        &reader,
                        share.validator_id,
                        forfeiture.position_index_root(),
                        share.position_id,
                    )? {
                        return Err(StakePayoutError::MissingCurrentPosition.into());
                    }
                    StakeShareDisposition::Forfeited
                }
            };
            dispositions.push(disposition);
        }

        let mut checkpoints = BTreeMap::new();
        for exit_height in dispositions
            .iter()
            .filter_map(|disposition| match disposition {
                StakeShareDisposition::Eligible(exit_height) => *exit_height,
                StakeShareDisposition::Forfeited => None,
            })
        {
            if let Entry::Vacant(slot) = checkpoints.entry(exit_height) {
                let balance =
                    self.pool_balance_before_exit(pool, interval, exit_height, candidate_height)?;
                slot.insert(balance);
            }
        }

        shares
            .into_iter()
            .zip(dispositions)
            .map(|(share, disposition)| {
                let share = match disposition {
                    StakeShareDisposition::Forfeited => share.at_pool_balance(0)?,
                    StakeShareDisposition::Eligible(Some(height)) => {
                        let balance = *checkpoints
                            .get(&height)
                            .ok_or(StakePayoutError::CheckpointPool)?;
                        share.at_pool_balance(balance)?
                    }
                    StakeShareDisposition::Eligible(None) => share,
                };
                Ok(share)
            })
            .collect()
    }

    fn pool_balance_before_exit(
        &self,
        pool: StakeAccountingPool,
        interval: u64,
        exit_height: u64,
        candidate_height: u64,
    ) -> Result<u128, CutEngineError> {
        // An interval holds the cuts after the start of its day up to the one that starts the next.
        let days = self.chain().rules().at(candidate_height).days();
        let interval_start = days
            .day_start(interval)
            .and_then(|height| height.checked_add(1))
            .ok_or(StakePayoutError::CheckpointHeight)?;
        let interval_end = days
            .interval_end(interval)
            .ok_or(StakePayoutError::CheckpointHeight)?;
        let checkpoint_height = match exit_pool_entitlement(
            interval_start,
            interval_end,
            exit_height,
            candidate_height,
        )? {
            ExitPoolEntitlement::None => return Ok(0),
            ExitPoolEntitlement::Full => return Ok(pool.accrued_atoms()),
            ExitPoolEntitlement::Checkpoint(height) => height,
        };
        let rules = self.chain().rules();
        let genesis = self.chain().genesis();
        let store = self.chain().store();
        let locator = store
            .finalized_locator_at(genesis, rules, checkpoint_height)?
            .ok_or(CutEngineError::StakeSourceUnavailable {
                height: checkpoint_height,
            })?;
        let historical = store.finalized_stake_state_at(genesis, rules, locator)?;
        let reader = historical.state_nodes();
        let checkpoint = historical
            .settlement_state()?
            .stake_pool(&reader, interval)?
            .ok_or(CutEngineError::StakePoolMissing { interval })?;
        if !checkpoint.is_open()
            || checkpoint.source_state_root() != pool.source_state_root()
            || checkpoint.source_height() != pool.source_height()
            || checkpoint.accrued_atoms() > pool.accrued_atoms()
        {
            return Err(StakePayoutError::CheckpointPool.into());
        }
        Ok(checkpoint.accrued_atoms())
    }

    /// The last closed interval while its frozen pool waits for payout. Once every position is
    /// paid the pool is gone, though the count still holds the pool of the interval running now.
    fn frozen_pool_interval(
        &self,
        view: &FinalizedStateView<'_>,
    ) -> Result<Option<u64>, CutEngineError> {
        let record = view.settlement_record()?;
        if record.open_stake_pool_count() == 0 {
            return Ok(None);
        }
        let Some(interval) = record.next_interval_to_close().checked_sub(1) else {
            return Ok(None);
        };
        let reader = view.state_nodes();
        Ok(view
            .settlement_state()?
            .stake_pool(&reader, interval)?
            .is_some()
            .then_some(interval))
    }

    fn stake_records_at(
        &self,
        pool: StakeAccountingPool,
    ) -> Result<Option<StakeRewardSource>, CutEngineError> {
        let height = pool.source_height();
        let rules = self.chain().rules();
        let genesis = self.chain().genesis();
        let store = self.chain().store();
        let locator = if height == 0 {
            let head = genesis.finalized_head();
            FinalizedStateLocator::new(0, head.cut_id(), head.state_root())
        } else {
            store
                .finalized_locator_at(genesis, rules, height)?
                .ok_or(CutEngineError::StakeSourceUnavailable { height })?
        };
        let historical = store.finalized_stake_state_at(genesis, rules, locator)?;
        if historical.state().root() != pool.source_state_root() {
            return Err(StakePayoutError::SourceState.into());
        }
        let reader = historical.state_nodes();
        let participation_epoch = rules
            .at(height)
            .epoch_rules()
            .epoch_at_finalized_height(height);
        let attendance = AttendanceState::from_root(historical.state().attendance_root())
            .load(&reader)
            .map_err(StakePayoutError::from)?;
        let attendance_absent_by_rule = height == 0
            || rules.at(height).epoch_rules().cuts_per_epoch() < ATTENDANCE_SLOTS_PER_EPOCH as u64;
        let Some((active, summary)) = reward_attendance_schedule(
            participation_epoch,
            attendance_absent_by_rule,
            attendance.active_window(),
            attendance.latest_closed_epoch(),
        )?
        else {
            return Ok(None);
        };
        let active_committee = historical.committee_for_epoch(participation_epoch)?;
        let active_member_count = u16::try_from(active_committee.active().len())
            .map_err(|_| StakePayoutError::AttendanceSource)?;
        let active_members_root = active_committee
            .members_root()
            .map_err(StakePayoutError::from)?;
        if !active.matches_committee(
            participation_epoch,
            active_committee.validator_set_id(),
            active_members_root,
            active_member_count,
        ) {
            return Err(StakePayoutError::AttendanceSource.into());
        }
        let source_epoch = participation_epoch
            .checked_sub(1)
            .ok_or(StakePayoutError::AttendanceSchedule)?;
        if summary.epoch() != source_epoch {
            return Err(StakePayoutError::AttendanceSchedule.into());
        }

        let summary_committee = historical.committee_for_epoch(source_epoch)?;
        let summary_members: Vec<_> = summary_committee
            .active()
            .iter()
            .map(|validator| validator.validator_id)
            .collect();
        let summary_members_root = summary_committee
            .members_root()
            .map_err(StakePayoutError::from)?;
        if !summary.matches_committee(
            source_epoch,
            summary_committee.validator_set_id(),
            summary_members_root,
            &summary_members,
        ) {
            return Err(StakePayoutError::AttendanceSource.into());
        }
        let eligibility = StakeRewardEligibility::from_qualified_members(
            participation_epoch,
            summary
                .member_ids()
                .iter()
                .enumerate()
                .filter_map(|(index, validator_id)| {
                    summary.is_qualified(index as u8).then_some(*validator_id)
                }),
        )?;
        let stake = PosState::from_roots(
            historical.state().validator_registry_root(),
            historical.state().stake_state_root(),
            historical.state().pending_exit_root(),
        )?;
        let limits = rules.widest().epoch_snapshot_limits();
        let validators = stake.validator_records(
            &reader,
            WalkLimits::new(
                limits.max_nodes_per_map() as usize,
                limits.max_validator_records() as usize,
            ),
        )?;
        let positions = stake.position_records(
            &reader,
            WalkLimits::new(
                limits.max_nodes_per_map() as usize,
                limits.max_stake_positions() as usize,
            ),
        )?;
        Ok(Some(StakeRewardSource {
            eligibility,
            validators,
            positions,
            rule_set: rules.at(height).rule_set_parameters(),
        }))
    }

    fn cached_stake_payout_shares(
        &self,
        pool: StakeAccountingPool,
    ) -> Result<Option<Arc<[StakePositionShare]>>, CutEngineError> {
        let key = StakePayoutCacheKey::from_pool(
            pool,
            self.chain().rules().id_at(pool.source_height()).params_hash,
        );
        if let Some(shares) = self.stake_payout_cache.shares(key) {
            return Ok(shares);
        }

        let shares = match self.stake_records_at(pool)? {
            Some(source) => match distribute_stake_rewards_with_rules(
                pool.accrued_atoms(),
                &source.eligibility,
                &source.validators,
                &source.positions,
                source.rule_set,
            ) {
                Ok(shares) => Some(Arc::from(shares)),
                Err(StakePayoutError::NoEligibleStake) => None,
                Err(error) => return Err(error.into()),
            },
            None => None,
        };
        self.stake_payout_cache.store(key, shares.clone());
        Ok(shares)
    }
}

fn exit_pool_entitlement(
    interval_start: u64,
    interval_end: u64,
    exit_height: u64,
    candidate_height: u64,
) -> Result<ExitPoolEntitlement, StakePayoutError> {
    if interval_start == 0 || interval_start > interval_end || exit_height >= candidate_height {
        return Err(StakePayoutError::CheckpointHeight);
    }
    if exit_height <= interval_start {
        return Ok(ExitPoolEntitlement::None);
    }
    if exit_height > interval_end {
        return Ok(ExitPoolEntitlement::Full);
    }
    exit_height
        .checked_sub(1)
        .map(ExitPoolEntitlement::Checkpoint)
        .ok_or(StakePayoutError::CheckpointHeight)
}

/// Takes complete validator groups so an operator share is paid with every delegated share it owns.
fn payout_prefix<T: Clone>(
    shares: &[T],
    cursor: u32,
    max_stake_payout_records: u32,
    validator_id: impl Fn(&T) -> Hash384,
) -> Result<(Vec<T>, bool), StakePayoutError> {
    let start = (cursor as usize).min(shares.len());
    if start == shares.len() {
        return Ok((Vec::new(), true));
    }
    if start > 0 && validator_id(&shares[start - 1]) == validator_id(&shares[start]) {
        return Err(StakePayoutError::ValidatorGrouping);
    }

    let limit = start.saturating_add(max_stake_payout_records as usize);
    let mut end = start;
    while end < shares.len() {
        let group_start = end;
        let group = validator_id(&shares[group_start]);
        end += 1;
        while end < shares.len() && validator_id(&shares[end]) == group {
            end += 1;
        }
        if end - group_start > max_stake_payout_records as usize {
            return Err(StakePayoutError::PayoutGroupTooLarge);
        }
        if end > limit {
            end = group_start;
            break;
        }
    }
    let taken = shares[start..end].to_vec();
    Ok((taken, end == shares.len()))
}

#[cfg(test)]
#[path = "tests/finality/stake.rs"]
mod tests;
