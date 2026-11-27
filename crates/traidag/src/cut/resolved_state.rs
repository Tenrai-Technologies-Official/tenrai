use super::{FinalizedHead, StateCommitment};
use crate::RuleSchedule;
#[cfg(test)]
use crate::pos::PendingExitQueue;
use thiserror::Error;

/// Finalized head and committed state checked against the rules of their height.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResolvedFinalizedState {
    head: FinalizedHead,
    state: StateCommitment,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum ResolvedFinalizedStateError {
    #[error("finalized head belongs to another chain")]
    ChainId,
    #[error("finalized head or state uses another protocol version")]
    ProtocolVersion,
    #[error("finalized head and state have different heights")]
    Height,
    #[error("finalized head or state uses another parameter profile")]
    Parameters,
    #[error("finalized head does not commit to the supplied state")]
    StateRoot,
}

impl ResolvedFinalizedState {
    pub fn new(
        rules: RuleSchedule,
        head: FinalizedHead,
        state: StateCommitment,
    ) -> Result<Self, ResolvedFinalizedStateError> {
        if head.chain_id() != rules.chain_id() {
            return Err(ResolvedFinalizedStateError::ChainId);
        }
        let expected = rules.id_at(head.height());
        if head.protocol_version() != expected.protocol_version
            || state.protocol_version() != expected.protocol_version
        {
            return Err(ResolvedFinalizedStateError::ProtocolVersion);
        }
        if head.height() != state.height() {
            return Err(ResolvedFinalizedStateError::Height);
        }
        if head.params_hash() != expected.params_hash || state.params_hash() != expected.params_hash
        {
            return Err(ResolvedFinalizedStateError::Parameters);
        }
        if head.state_root() != state.root() {
            return Err(ResolvedFinalizedStateError::StateRoot);
        }
        Ok(Self { head, state })
    }

    pub const fn head(self) -> FinalizedHead {
        self.head
    }

    pub const fn state(self) -> StateCommitment {
        self.state
    }
}

#[cfg(test)]
#[path = "tests/resolved_state.rs"]
mod tests;
