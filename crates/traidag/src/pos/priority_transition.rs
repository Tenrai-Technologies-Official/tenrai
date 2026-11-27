use super::{ProposerPriorityError, ProposerPriorityState};
use crate::{
    ActiveCommittee, CommitteeError, CutCandidate, CutValidationError, ResolvedFinalizedState,
    RuleSchedule,
};
use tenrai_primitives::Hash384;
use thiserror::Error;

/// The committed proposer-schedule step for one finalized cut.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProposerPriorityTransition {
    leader: Hash384,
    successor: ProposerPriorityState,
    epoch_activation: bool,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum ProposerPriorityTransitionError {
    #[error("the predecessor does not belong to the active consensus profile")]
    PredecessorProfile,
    #[error("the predecessor head is not certified by the supplied outgoing committee")]
    OutgoingCommittee,
    #[error("the candidate does not name the supplied incoming committee")]
    IncomingCommittee,
    #[error("a non-boundary cut changes the active committee")]
    UnexpectedCommitteeChange,
    #[error("the predecessor priority state does not match its committed root")]
    PredecessorRoot,
    #[error("the candidate priority state does not match the required schedule step")]
    SuccessorRoot,
    #[error(transparent)]
    Cut(#[from] CutValidationError),
    #[error(transparent)]
    Committee(#[from] CommitteeError),
    #[error(transparent)]
    Priority(#[from] ProposerPriorityError),
}

impl ProposerPriorityTransition {
    /// The only priority state allowed after a cut; an epoch boundary starts from zero.
    pub fn prepare(
        rules: RuleSchedule,
        predecessor: ResolvedFinalizedState,
        predecessor_priority: &ProposerPriorityState,
        outgoing: &ActiveCommittee,
        incoming: &ActiveCommittee,
        candidate: CutCandidate,
    ) -> Result<Self, ProposerPriorityTransitionError> {
        let predecessor_head = predecessor.head();
        let predecessor_state = predecessor.state();
        if rules.of_state(predecessor).is_none() {
            return Err(ProposerPriorityTransitionError::PredecessorProfile);
        }
        let profile = rules.at(candidate.commitment().height());
        if predecessor_head.validator_set_id() != outgoing.validator_set_id() {
            return Err(ProposerPriorityTransitionError::OutgoingCommittee);
        }
        if candidate.commitment().validator_set_id() != incoming.validator_set_id() {
            return Err(ProposerPriorityTransitionError::IncomingCommittee);
        }
        candidate.validate_successor(predecessor_head, profile.id())?;
        // The rules that froze a committee sized it; here it only has to fit the chain.
        outgoing.validate_against(rules.widest_committee_limits())?;
        incoming.validate_against(rules.widest_committee_limits())?;
        if predecessor_priority.root() != predecessor_state.proposer_priority_root() {
            return Err(ProposerPriorityTransitionError::PredecessorRoot);
        }
        predecessor_priority.validate_against(outgoing)?;

        let epoch_activation = profile
            .epoch_rules()
            .is_epoch_activation_boundary(candidate.commitment().height());
        if !epoch_activation && outgoing != incoming {
            return Err(ProposerPriorityTransitionError::UnexpectedCommitteeChange);
        }

        let base = if epoch_activation {
            ProposerPriorityState::for_activated_committee(incoming)?
        } else {
            predecessor_priority.clone()
        };
        let advanced = base.advance(incoming)?;
        let leader = advanced.leader();
        let successor = advanced.into_next();
        if candidate.state().proposer_priority_root() != successor.root() {
            return Err(ProposerPriorityTransitionError::SuccessorRoot);
        }

        Ok(Self {
            leader,
            successor,
            epoch_activation,
        })
    }

    pub const fn leader(&self) -> Hash384 {
        self.leader
    }

    pub fn successor(&self) -> &ProposerPriorityState {
        &self.successor
    }

    pub fn into_successor(self) -> ProposerPriorityState {
        self.successor
    }

    pub const fn is_epoch_activation(&self) -> bool {
        self.epoch_activation
    }
}

#[cfg(test)]
#[path = "tests/priority_transition.rs"]
mod tests;
