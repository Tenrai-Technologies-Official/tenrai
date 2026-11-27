//! Collect the pre-snapshot stake states needed by pending payouts.
//! Use the same read plan during export, verification and payout.

use std::collections::BTreeSet;
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    AttendanceError, AttendanceState, EpochState, EpochStateError, PosState, PosStateError,
    RuleSchedule, SettlementError, SettlementLimits, SettlementLimitsError, SettlementNodeReader,
    SettlementState, SettlementStateRecord, StateCommitment,
    patricia::{NodeReader, WalkLimits},
};
use thiserror::Error;

/// A finalized state before the snapshot that a stake payout after it reads.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum StakeReadState {
    /// A pool's source, bound by the state root the pool records.
    Source { height: u64, state_root: Hash384 },
    /// The balance of the pool of `interval` before an exit at `height + 1` inside it.
    ExitCheckpoint { height: u64, interval: u64 },
}

impl StakeReadState {
    pub(crate) const fn height(self) -> u64 {
        match self {
            Self::Source { height, .. } | Self::ExitCheckpoint { height, .. } => height,
        }
    }
}

#[derive(Debug, Error)]
pub enum StakeSourceError {
    #[error(transparent)]
    Settlement(#[from] SettlementError),
    #[error(transparent)]
    SettlementLimits(#[from] SettlementLimitsError),
    #[error(transparent)]
    Stake(#[from] PosStateError),
    #[error(transparent)]
    Attendance(#[from] AttendanceError),
    #[error(transparent)]
    Epoch(#[from] EpochStateError),
    #[error("stake interval {0} has no calendar bounds")]
    Interval(u64),
}

/// The states before `state` that the payouts after it read: the source of every pool the next
/// cuts close or pay, and the checkpoint before every exit inside such a pool's interval. Exits
/// are taken from all current positions, a superset of those the payout looks up.
pub(crate) fn stake_read_states<R: SettlementNodeReader>(
    rules: RuleSchedule,
    state: StateCommitment,
    settlement: SettlementStateRecord,
    reader: &R,
) -> Result<BTreeSet<StakeReadState>, StakeSourceError> {
    let head = state.height();
    let next = head
        .checked_add(1)
        .ok_or(StakeSourceError::Interval(head))?;
    let days = rules.at(next).days();
    let pools =
        SettlementState::from_record(SettlementLimits::from_profile(rules.at(head))?, settlement)?;
    let intervals = days
        .interval_of_cut(next)
        .into_iter()
        .chain(settlement.next_interval_to_close().checked_sub(1))
        .collect::<BTreeSet<_>>();
    let positions = PosState::from_roots(
        state.validator_registry_root(),
        state.stake_state_root(),
        state.pending_exit_root(),
    )?
    .position_records(reader, position_limits(rules))?;

    let mut reads = BTreeSet::new();
    for interval in intervals {
        let Some(pool) = pools.stake_pool(reader, interval)? else {
            continue;
        };
        // The first day's pool starts at genesis, whose state every node holds from its bundle.
        if (1..head).contains(&pool.source_height()) {
            reads.insert(StakeReadState::Source {
                height: pool.source_height(),
                state_root: pool.source_state_root(),
            });
        }
        let start = days
            .day_start(interval)
            .and_then(|height| height.checked_add(1))
            .ok_or(StakeSourceError::Interval(interval))?;
        let end = days
            .interval_end(interval)
            .ok_or(StakeSourceError::Interval(interval))?;
        for exit in positions
            .iter()
            .filter_map(|position| position.reward_exit_height())
        {
            if let Some(height) = checkpoint_before(exit, start, end, head) {
                reads.insert(StakeReadState::ExitCheckpoint { height, interval });
            }
        }
    }
    Ok(reads)
}

/// The payout weighs an exit inside the interval `start..=end` by the pool's balance in the cut
/// before it; that cut is read from before the snapshot unless it is the head itself.
fn checkpoint_before(exit: u64, start: u64, end: u64, head: u64) -> Option<u64> {
    if exit <= start || exit > end {
        return None;
    }
    exit.checked_sub(1).filter(|height| *height < head)
}

/// Reads at a pool's source what its payout reads there, and returns the member roots of the
/// committees the payout resolves; those come from the snapshot's own epoch snapshots.
pub(crate) fn read_stake_source<R: NodeReader>(
    rules: RuleSchedule,
    source: StateCommitment,
    reader: &R,
) -> Result<Vec<Hash384>, StakeSourceError> {
    let height = source.height();
    AttendanceState::from_root(source.attendance_root()).load(reader)?;
    let epoch = rules
        .at(height)
        .epoch_rules()
        .epoch_at_finalized_height(height);
    let epochs = EpochState::from_root(source.epoch_state_root());
    let mut members = Vec::with_capacity(2);
    for epoch in [Some(epoch), epoch.checked_sub(1)].into_iter().flatten() {
        if let Some(snapshot) = epochs.snapshot(rules, reader, epoch)? {
            members.push(snapshot.committee_members_root());
        }
    }
    let stake = PosState::from_roots(
        source.validator_registry_root(),
        source.stake_state_root(),
        source.pending_exit_root(),
    )?;
    let limits = rules.widest().epoch_snapshot_limits();
    stake.validator_records(
        reader,
        WalkLimits::new(
            limits.max_nodes_per_map() as usize,
            limits.max_validator_records() as usize,
        ),
    )?;
    stake.position_records(reader, position_limits(rules))?;
    Ok(members)
}

/// Reads at an exit checkpoint what a payout reads there: the pool of `interval`.
pub(crate) fn read_exit_checkpoint<R: SettlementNodeReader>(
    rules: RuleSchedule,
    checkpoint: StateCommitment,
    settlement: SettlementStateRecord,
    reader: &R,
    interval: u64,
) -> Result<(), StakeSourceError> {
    let limits = SettlementLimits::from_profile(rules.at(checkpoint.height()))?;
    SettlementState::from_record(limits, settlement)?.stake_pool(reader, interval)?;
    Ok(())
}

fn position_limits(rules: RuleSchedule) -> WalkLimits {
    let limits = rules.widest().epoch_snapshot_limits();
    WalkLimits::new(
        limits.max_nodes_per_map() as usize,
        limits.max_stake_positions() as usize,
    )
}

#[cfg(test)]
#[path = "../tests/snapshots/bootstrap_stake_sources.rs"]
mod tests;
