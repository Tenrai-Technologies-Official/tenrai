#[cfg(test)]
use crate::pos::PendingExitQueue;
use crate::{
    CutCandidate, CutReward, CutValidationError, EmissionStateRecord, EmissionStateRecordError,
    ResolvedFinalizedState, RuleSchedule,
};
use thiserror::Error;

/// The emission-schedule step of a candidate cut; settlement owns ledger effects.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PreparedEmissionTransition {
    candidate: CutCandidate,
    successor: EmissionStateRecord,
    scheduled_reward: CutReward,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum EmissionTransitionError {
    #[error("the predecessor does not belong to the active consensus profile")]
    PredecessorProfile,
    #[error("the predecessor emission record does not match its committed root")]
    PredecessorRoot,
    #[error("the candidate state does not commit to its emission record")]
    SuccessorRoot,
    #[error("the emission transition belongs to a different cut candidate")]
    CandidateMismatch,
    #[error("the scheduled emission reward has another finalized height")]
    ScheduledRewardHeight,
    #[error(transparent)]
    Cut(#[from] CutValidationError),
    #[error(transparent)]
    Record(#[from] EmissionStateRecordError),
}

impl PreparedEmissionTransition {
    /// Validates the one permitted schedule step for a contiguous cut candidate.
    pub fn prepare(
        rules: RuleSchedule,
        predecessor: ResolvedFinalizedState,
        predecessor_record: EmissionStateRecord,
        candidate: CutCandidate,
        successor: EmissionStateRecord,
    ) -> Result<Self, EmissionTransitionError> {
        let previous_head = predecessor.head();
        let previous_state = predecessor.state();
        if rules.of_state(predecessor).is_none() {
            return Err(EmissionTransitionError::PredecessorProfile);
        }
        if predecessor_record.commitment() != previous_state.emission_root() {
            return Err(EmissionTransitionError::PredecessorRoot);
        }
        predecessor_record.require_height(previous_head.height())?;
        // Carry the active interval across a rules upgrade.
        let commitment = candidate.commitment();
        let profile = rules.at(commitment.height());
        let previous_emission = predecessor_record.state(profile.emission())?;

        candidate.validate_successor(previous_head, rules.id_at(commitment.height()))?;
        if successor.commitment() != candidate.state().emission_root() {
            return Err(EmissionTransitionError::SuccessorRoot);
        }
        successor.require_height(commitment.height())?;
        let scheduled_reward = successor.require_successor_of(&previous_emission)?;
        if scheduled_reward.height != commitment.height() {
            return Err(EmissionTransitionError::ScheduledRewardHeight);
        }

        Ok(Self {
            candidate,
            successor,
            scheduled_reward,
        })
    }

    /// Requires this transition to be used with the candidate it validated.
    pub fn require_candidate(
        &self,
        candidate: CutCandidate,
    ) -> Result<(), EmissionTransitionError> {
        if self.candidate != candidate {
            return Err(EmissionTransitionError::CandidateMismatch);
        }
        Ok(())
    }

    pub const fn successor(&self) -> EmissionStateRecord {
        self.successor
    }

    /// Scheduled PoW and PoS amounts for this cut; this does not mint them.
    pub const fn scheduled_reward(&self) -> CutReward {
        self.scheduled_reward
    }
}

#[cfg(test)]
#[path = "tests/emission_transition.rs"]
mod tests;
