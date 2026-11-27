use super::{PendingExit, PendingExitError, PosState, PosStateError, PosStateUpdate};
use crate::ConsensusProfile;
use crate::ordered_index::OrderedIndexNodeReader;
use crate::patricia::{MapError, NodeReader};
use thiserror::Error;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StakeReleaseTransition {
    NoChange,
    Applied(Box<StakeReleaseUpdate>),
}

impl StakeReleaseTransition {
    pub fn update(&self) -> Option<&PosStateUpdate> {
        match self {
            Self::NoChange => None,
            Self::Applied(update) => Some(update.as_ref().state_update()),
        }
    }

    pub fn into_update(self) -> Option<PosStateUpdate> {
        match self {
            Self::NoChange => None,
            Self::Applied(update) => Some((*update).into_state_update()),
        }
    }

    pub fn released_position_count(&self) -> u32 {
        match self {
            Self::NoChange => 0,
            Self::Applied(update) => update.released_position_count,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StakeReleaseUpdate {
    released_position_count: u32,
    state_update: PosStateUpdate,
}

impl StakeReleaseUpdate {
    pub const fn released_position_count(&self) -> u32 {
        self.released_position_count
    }

    pub const fn state_update(&self) -> &PosStateUpdate {
        &self.state_update
    }

    pub fn into_state_update(self) -> PosStateUpdate {
        self.state_update
    }
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum StakeReleaseError {
    #[error("stake position registry exceeds the epoch snapshot limit")]
    PositionLimit,
    #[error("released stake position count overflowed")]
    ReleaseCountOverflow,
    #[error("the pending-exit queue names a position that does not exist")]
    QueuedPositionMissing,
    #[error("the pending-exit queue disagrees with the position it names")]
    QueuedPositionMismatch,
    #[error(transparent)]
    PendingExit(#[from] PendingExitError),
    #[error(transparent)]
    Position(#[from] super::StakePositionError),
    #[error(transparent)]
    PosState(#[from] PosStateError),
    #[error(transparent)]
    Map(#[from] MapError),
}

pub fn release_retired_exit_positions<V, P, Q>(
    profile: ConsensusProfile,
    active_snapshot_source_height: u64,
    effective_exit_height: u64,
    state: &PosState,
    validator_reader: &V,
    position_reader: &P,
    pending_exit_reader: &Q,
) -> Result<StakeReleaseTransition, StakeReleaseError>
where
    V: NodeReader,
    P: NodeReader,
    Q: OrderedIndexNodeReader,
{
    let budget = usize::try_from(profile.epoch_snapshot_limits().max_stake_releases_per_cut())
        .map_err(|_| StakeReleaseError::PositionLimit)?;
    let queue = state.pending_exits();
    let Some(head) = queue.head(pending_exit_reader)? else {
        return Ok(StakeReleaseTransition::NoChange);
    };
    if !head.is_eligible_at(active_snapshot_source_height) {
        return Ok(StakeReleaseTransition::NoChange);
    }

    let eligible =
        queue.eligible_prefix(pending_exit_reader, active_snapshot_source_height, budget)?;
    if eligible.is_empty() {
        return Ok(StakeReleaseTransition::NoChange);
    }
    let released_position_count =
        u32::try_from(eligible.len()).map_err(|_| StakeReleaseError::ReleaseCountOverflow)?;

    let policy = profile.unbonding_policy();
    let mut replacements = Vec::with_capacity(eligible.len());
    for entry in &eligible {
        let position = state
            .position(position_reader, entry.position_id())?
            .ok_or(StakeReleaseError::QueuedPositionMissing)?;
        if position.exit_request_height() != Some(entry.exit_request_height()) {
            return Err(StakeReleaseError::QueuedPositionMismatch);
        }
        let released = position
            .release(active_snapshot_source_height, effective_exit_height, policy)?
            .ok_or(StakeReleaseError::QueuedPositionMismatch)?;
        replacements.push(released);
    }

    let mut overlay = state.overlay(validator_reader, position_reader, pending_exit_reader);
    for position in replacements {
        if overlay.replace_position(position)?.is_none() {
            return Err(PosStateError::ExpectedPositionMissing.into());
        }
    }
    for entry in eligible {
        overlay.dequeue_exit(entry)?;
    }
    let state_update = overlay.finish()?;

    Ok(StakeReleaseTransition::Applied(Box::new(
        StakeReleaseUpdate {
            released_position_count,
            state_update,
        },
    )))
}

/// Queues an exit; the caller stages it with the position transition in the same overlay.
pub fn queued_exit_for(position: &super::StakePositionRecord) -> Option<PendingExit> {
    position
        .exit_request_height()
        .map(|height| PendingExit::new(height, position.position_id()))
}
