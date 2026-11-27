use super::{
    EpochState, EpochStateError, EpochStateUpdate, PosState, ProposerPriorityError,
    ProposerPriorityState, ProposerPriorityTransition, ProposerPriorityTransitionError,
    ValidatorUpdateError, ValidatorUpdateTransition, activate_scheduled_validator_updates,
};
use crate::patricia::NodeReader;
use crate::{
    ActiveCommittee, CutCandidate, CutValidationError, ResolvedFinalizedState, RuleSchedule,
};
use tenrai_primitives::Hash384;
use thiserror::Error;

/// Inputs assembled after transparent work and its scheduled validator-update step.
pub struct PosFinalizationInput<'a, E, SV, SP, CV, CP, CQ> {
    pub rules: RuleSchedule,
    pub predecessor: ResolvedFinalizedState,
    pub candidate: CutCandidate,
    pub predecessor_epoch_state: &'a EpochState,
    pub predecessor_stake: &'a PosState,
    pub post_validator_update_stake: &'a PosState,
    pub predecessor_priority: &'a ProposerPriorityState,
    pub outgoing_committee: &'a ActiveCommittee,
    pub incoming_committee: &'a ActiveCommittee,
    pub epoch_reader: &'a E,
    pub predecessor_validator_reader: &'a SV,
    pub predecessor_position_reader: &'a SP,
    pub post_validator_update_validator_reader: &'a CV,
    pub post_validator_update_position_reader: &'a CP,
    pub post_validator_update_pending_exit_reader: &'a CQ,
}

/// Canonical content-addressed write for one proposer-priority state record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProposerPriorityStateWrite {
    root: Hash384,
    value: Vec<u8>,
}

impl ProposerPriorityStateWrite {
    fn from_state(state: &ProposerPriorityState) -> Self {
        Self {
            root: state.root(),
            value: state.to_bytes(),
        }
    }

    pub const fn root(&self) -> Hash384 {
        self.root
    }

    pub fn value(&self) -> &[u8] {
        &self.value
    }

    pub fn into_parts(self) -> (Hash384, Vec<u8>) {
        (self.root, self.value)
    }

    pub fn decode(
        &self,
        committee: &ActiveCommittee,
    ) -> Result<ProposerPriorityState, ProposerPriorityError> {
        let state = ProposerPriorityState::from_bytes(&self.value, committee)?;
        state.verify_root(self.root)?;
        Ok(state)
    }
}

/// The PoS-owned portion of a validated cut transition, ready for one atomic write.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedPosFinalization {
    epoch_state_update: EpochStateUpdate,
    priority: ProposerPriorityTransition,
    priority_write: ProposerPriorityStateWrite,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum PosFinalizationError {
    #[error("the candidate does not extend the resolved predecessor")]
    Candidate(#[from] CutValidationError),
    #[error("the candidate commits another epoch-state root")]
    EpochStateRoot,
    #[error("the frozen epoch snapshot does not supply a committee for the candidate")]
    CandidateSnapshot,
    #[error("the candidate committee does not match the frozen epoch snapshot")]
    CandidateCommittee,
    #[error("the candidate commits another validator registry root")]
    ValidatorRegistryRoot,
    #[error("the candidate commits another stake-state root")]
    StakeStateRoot,
    #[error("the candidate PoS state still contains a scheduled validator activation")]
    PendingValidatorActivation,
    #[error(transparent)]
    Committee(#[from] crate::CommitteeError),
    #[error(transparent)]
    EpochState(#[from] EpochStateError),
    #[error("the candidate commits another pending-exit queue root")]
    PendingExitRoot,
    #[error(transparent)]
    StakeRelease(#[from] super::StakeReleaseError),
    #[error(transparent)]
    ValidatorUpdate(#[from] ValidatorUpdateError),
    #[error(transparent)]
    Priority(#[from] ProposerPriorityTransitionError),
}

impl PreparedPosFinalization {
    /// Prepares deterministic epoch and proposer state after the circuit's work state exists.
    pub fn prepare<E, SV, SP, CV, CP, CQ>(
        input: PosFinalizationInput<'_, E, SV, SP, CV, CP, CQ>,
    ) -> Result<Self, PosFinalizationError>
    where
        E: NodeReader,
        SV: NodeReader,
        SP: NodeReader,
        CV: NodeReader,
        CP: NodeReader,
        CQ: crate::ordered_index::OrderedIndexNodeReader,
    {
        let candidate_height = input.candidate.commitment().height();
        let profile = input.rules.at(candidate_height);
        input
            .candidate
            .validate_successor(input.predecessor.head(), profile.id())?;

        // Snapshots are frozen only from the already-finalized predecessor state.
        let epoch_state_update = input.predecessor_epoch_state.advance(
            input.rules,
            input.predecessor,
            input.predecessor_stake,
            input.epoch_reader,
            input.predecessor_validator_reader,
            input.predecessor_position_reader,
        )?;
        let successor_epoch_state = input.predecessor_epoch_state.apply(&epoch_state_update)?;
        if input.candidate.state().epoch_state_root() != successor_epoch_state.root() {
            return Err(PosFinalizationError::EpochStateRoot);
        }

        let candidate_epoch = profile
            .epoch_rules()
            .epoch_at_finalized_height(candidate_height);
        // A candidate is certified by the snapshot committed by its predecessor.
        let snapshot = input
            .predecessor_epoch_state
            .snapshot(input.rules, input.epoch_reader, candidate_epoch)?
            .ok_or(PosFinalizationError::CandidateSnapshot)?;
        if *snapshot.committee() != input.incoming_committee.descriptor()? {
            return Err(PosFinalizationError::CandidateCommittee);
        }

        if input.candidate.state().validator_registry_root()
            != input.post_validator_update_stake.validator_registry_root()
        {
            return Err(PosFinalizationError::ValidatorRegistryRoot);
        }
        if input.candidate.state().stake_state_root()
            != input.post_validator_update_stake.stake_state_root()
        {
            return Err(PosFinalizationError::StakeStateRoot);
        }
        if input.candidate.state().pending_exit_root()
            != input.post_validator_update_stake.pending_exit_root()
        {
            return Err(PosFinalizationError::PendingExitRoot);
        }

        if !matches!(
            activate_scheduled_validator_updates(
                profile,
                candidate_height,
                input.post_validator_update_stake,
                input.post_validator_update_validator_reader,
                input.post_validator_update_position_reader,
                input.post_validator_update_pending_exit_reader,
            )?,
            ValidatorUpdateTransition::NoChange
        ) {
            return Err(PosFinalizationError::PendingValidatorActivation);
        }

        let priority = ProposerPriorityTransition::prepare(
            input.rules,
            input.predecessor,
            input.predecessor_priority,
            input.outgoing_committee,
            input.incoming_committee,
            input.candidate,
        )?;
        let priority_write = ProposerPriorityStateWrite::from_state(priority.successor());

        Ok(Self {
            epoch_state_update,
            priority,
            priority_write,
        })
    }

    pub fn epoch_state_update(&self) -> &EpochStateUpdate {
        &self.epoch_state_update
    }

    pub fn priority(&self) -> &ProposerPriorityTransition {
        &self.priority
    }

    pub fn priority_write(&self) -> &ProposerPriorityStateWrite {
        &self.priority_write
    }
}

#[cfg(test)]
#[path = "tests/finalization.rs"]
mod tests;
