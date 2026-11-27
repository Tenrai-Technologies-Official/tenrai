use super::{ActiveCommittee, ResolvedFinalizedState};
use crate::CommitteeMembers;
use crate::{
    EpochRulesError, EpochSnapshot, EpochSnapshotError, GenesisDescriptor, RuleSchedule,
    StateCommitment,
};
use std::sync::Arc;
use tenrai_primitives::Hash384;
use thiserror::Error;

/// Authenticated epoch-state data requested for a direct successor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EpochSnapshotRequest {
    finalized: ResolvedFinalizedState,
    candidate_height: u64,
    expected_epoch: u64,
    epoch_state_root: Hash384,
}

/// A snapshot and the state that authenticates its declared origin.
#[derive(Clone, Debug)]
pub struct EpochSnapshotResolution {
    snapshot: Arc<EpochSnapshot>,
    members: Arc<CommitteeMembers>,
    epoch_state_root: Hash384,
    source: EpochSnapshotSource,
}

/// The state resolved alongside an authenticated epoch snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EpochSnapshotSource {
    Genesis(Box<StateCommitment>),
    Finalized(Box<ResolvedFinalizedState>),
}

impl EpochSnapshotSource {
    pub fn genesis(state: StateCommitment) -> Self {
        Self::Genesis(Box::new(state))
    }

    pub fn finalized(state: ResolvedFinalizedState) -> Self {
        Self::Finalized(Box::new(state))
    }
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum EpochSnapshotResolutionError {
    #[error("the finalized height cannot advance to a successor")]
    CandidateHeightOverflow,
    #[error("the epoch snapshot was returned from another authenticated epoch-state root")]
    EpochStateRoot,
    #[error("the epoch snapshot does not match the direct successor epoch")]
    Epoch,
    #[error("the epoch snapshot origin does not match the expected epoch")]
    Origin,
    #[error("the epoch snapshot schedule is invalid: {0}")]
    Schedule(#[from] EpochRulesError),
    #[error("the epoch snapshot is invalid: {0}")]
    Snapshot(#[from] EpochSnapshotError),
    #[error("the epoch snapshot resolver failed: {0}")]
    Resolver(String),
}

/// Reads the snapshot under the predecessor's `epoch_state_root`.
pub trait EpochSnapshotResolver {
    fn resolve_epoch_snapshot(
        &self,
        request: EpochSnapshotRequest,
    ) -> Result<Option<EpochSnapshotResolution>, EpochSnapshotResolutionError>;
}

impl EpochSnapshotRequest {
    pub fn new(
        rules: RuleSchedule,
        finalized: ResolvedFinalizedState,
    ) -> Result<Self, EpochSnapshotResolutionError> {
        let state = finalized.state();
        let candidate_height = state
            .height()
            .checked_add(1)
            .ok_or(EpochSnapshotResolutionError::CandidateHeightOverflow)?;
        let expected_epoch = rules
            .at(candidate_height)
            .epoch_rules()
            .epoch_at_finalized_height(candidate_height);
        Ok(Self {
            finalized,
            candidate_height,
            expected_epoch,
            epoch_state_root: state.epoch_state_root(),
        })
    }

    pub const fn finalized(self) -> ResolvedFinalizedState {
        self.finalized
    }

    pub const fn candidate_height(self) -> u64 {
        self.candidate_height
    }

    pub const fn expected_epoch(self) -> u64 {
        self.expected_epoch
    }

    pub const fn epoch_state_root(self) -> Hash384 {
        self.epoch_state_root
    }

    pub fn require_committee(
        self,
        rules: RuleSchedule,
        genesis: GenesisDescriptor,
        resolution: &EpochSnapshotResolution,
    ) -> Result<ActiveCommittee, EpochSnapshotResolutionError> {
        if resolution.epoch_state_root != self.epoch_state_root {
            return Err(EpochSnapshotResolutionError::EpochStateRoot);
        }

        let snapshot = &resolution.snapshot;
        if !snapshot.covers(self.expected_epoch) {
            return Err(EpochSnapshotResolutionError::Epoch);
        }
        match &resolution.source {
            EpochSnapshotSource::Genesis(state) => {
                if snapshot.epoch() != 0 {
                    return Err(EpochSnapshotResolutionError::Origin);
                }
                snapshot.verify_genesis(rules, genesis, **state)?;
            }
            EpochSnapshotSource::Finalized(source) => {
                snapshot.verify_source(rules, **source)?;
            }
        }
        snapshot
            .resolve_committee(rules, resolution.members())
            .map_err(EpochSnapshotResolutionError::Snapshot)
    }
}

impl EpochSnapshotResolution {
    pub fn new(
        snapshot: EpochSnapshot,
        members: CommitteeMembers,
        epoch_state_root: Hash384,
        source: EpochSnapshotSource,
    ) -> Self {
        Self::from_shared(
            Arc::new(snapshot),
            Arc::new(members),
            epoch_state_root,
            source,
        )
    }

    /// Keeps decoded snapshot data shared across local verification requests.
    pub fn from_shared(
        snapshot: Arc<EpochSnapshot>,
        members: Arc<CommitteeMembers>,
        epoch_state_root: Hash384,
        source: EpochSnapshotSource,
    ) -> Self {
        Self {
            snapshot,
            members,
            epoch_state_root,
            source,
        }
    }

    pub fn snapshot(&self) -> &EpochSnapshot {
        self.snapshot.as_ref()
    }

    pub fn members(&self) -> &CommitteeMembers {
        self.members.as_ref()
    }

    pub const fn epoch_state_root(&self) -> Hash384 {
        self.epoch_state_root
    }

    pub const fn source(&self) -> &EpochSnapshotSource {
        &self.source
    }
}

#[cfg(test)]
#[path = "tests/epoch_snapshot.rs"]
mod tests;
