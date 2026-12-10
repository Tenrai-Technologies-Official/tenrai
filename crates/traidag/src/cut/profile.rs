use super::{
    ActiveCommittee, Certificate, CertifiedCut, CutCandidate, CutValidationError,
    EpochSnapshotRequest, EpochSnapshotResolutionError, EpochSnapshotResolver, FinalizedHead,
    ResolvedFinalizedState, no_transition_id,
};
use crate::{
    ConsensusProfile, CutTransitionProof, GenesisDescriptor, IncomingHandoffError, RuleSchedule,
};
use thiserror::Error;

/// Verifies certified cuts against the rules of their height.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConsensusCutVerifier {
    rules: RuleSchedule,
    genesis: GenesisDescriptor,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum ConsensusCutVerifierError {
    #[error("genesis network does not match the consensus profile")]
    GenesisNetwork,
    #[error("genesis chain ID does not match the consensus profile")]
    GenesisChain,
    #[error("genesis protocol version does not match the consensus profile")]
    GenesisProtocol,
    #[error("genesis parameters do not match the consensus profile")]
    GenesisParameters,
    #[error("finalized head belongs to another chain")]
    HeadChain,
    #[error("finalized head uses another protocol version")]
    HeadProtocol,
    #[error("finalized head uses another parameter profile")]
    HeadParameters,
    #[error("active committee does not satisfy the consensus profile: {0}")]
    Committee(#[from] super::CommitteeError),
    #[error("the finalized predecessor has no authenticated epoch snapshot")]
    EpochSnapshotUnavailable,
    #[error("the resolved epoch snapshot is invalid: {0}")]
    EpochSnapshot(#[from] EpochSnapshotResolutionError),
    #[error("an ordinary cut does not use the canonical no-transition identifier")]
    OrdinaryTransitionId,
    #[error("an epoch handoff proof is not permitted outside an epoch activation")]
    UnexpectedEpochHandoff,
    #[error("an epoch-activation cut requires a verified handoff transition")]
    EpochHandoffRequired,
    #[error("the handoff descriptor belongs to another chain")]
    HandoffChain,
    #[error("the handoff descriptor uses another protocol version")]
    HandoffProtocol,
    #[error("the handoff descriptor does not match the scheduled epoch transition")]
    HandoffEpoch,
    #[error("the handoff descriptor does not bind the finalized predecessor height")]
    HandoffHeight,
    #[error("the handoff descriptor does not bind the finalized predecessor cut")]
    HandoffCut,
    #[error("the handoff descriptor does not bind the finalized predecessor queue")]
    HandoffQueue,
    #[error("the handoff descriptor does not bind the finalized predecessor availability queue")]
    HandoffAvailabilityQueue,
    #[error("the handoff descriptor does not bind the outgoing validator set")]
    HandoffOutgoingCommittee,
    #[error("the handoff descriptor does not bind the incoming validator set")]
    HandoffIncomingCommittee,
    #[error("the handoff descriptor does not bind the active parameter profile")]
    HandoffParameters,
    #[error("the cut transition identifier does not bind the handoff descriptor")]
    HandoffTransitionId,
    #[error("the incoming handoff proof is invalid: {0}")]
    HandoffProof(#[from] IncomingHandoffError),
    #[error("compute state is inactive and must retain its canonical root")]
    ComputeRoot,
    #[error("certified cut validation failed: {0}")]
    Cut(#[from] CutValidationError),
}

impl ConsensusCutVerifier {
    pub fn new(
        rules: RuleSchedule,
        genesis: GenesisDescriptor,
    ) -> Result<Self, ConsensusCutVerifierError> {
        let profile = rules.genesis();
        let execution = profile.execution_rules();
        if genesis.network() != execution.network() {
            return Err(ConsensusCutVerifierError::GenesisNetwork);
        }
        if genesis.chain_id() != execution.chain_id() {
            return Err(ConsensusCutVerifierError::GenesisChain);
        }
        if genesis.protocol_version() != execution.protocol_version() {
            return Err(ConsensusCutVerifierError::GenesisProtocol);
        }
        if genesis.params_hash() != profile.params_hash() {
            return Err(ConsensusCutVerifierError::GenesisParameters);
        }
        Ok(Self { rules, genesis })
    }

    pub const fn rules(self) -> RuleSchedule {
        self.rules
    }

    pub const fn genesis(self) -> GenesisDescriptor {
        self.genesis
    }

    /// Checks a stored or supplied finalized head before it drives a transition, and returns
    /// the rules it was produced under.
    pub fn validate_head(
        &self,
        head: FinalizedHead,
    ) -> Result<ConsensusProfile, ConsensusCutVerifierError> {
        if head.chain_id() != self.rules.chain_id() {
            return Err(ConsensusCutVerifierError::HeadChain);
        }
        let profile = self.rules.at(head.height());
        if head.protocol_version() != profile.execution_rules().protocol_version() {
            return Err(ConsensusCutVerifierError::HeadProtocol);
        }
        if head.params_hash() != profile.params_hash() {
            return Err(ConsensusCutVerifierError::HeadParameters);
        }
        Ok(profile)
    }

    /// Verifies a successor with the committee frozen by its finalized predecessor.
    pub fn verify<R: EpochSnapshotResolver>(
        &self,
        candidate: CutCandidate,
        certificate: Certificate,
        transition: &CutTransitionProof,
        previous: ResolvedFinalizedState,
        resolver: &R,
    ) -> Result<CertifiedCut, ConsensusCutVerifierError> {
        let committee = self.resolve_predecessor_committee(previous, resolver)?;
        self.verify_with_resolved_committee(
            candidate,
            certificate,
            transition,
            previous,
            &committee,
        )
    }

    /// Verifies the predecessor-bound proposal data before validators vote.
    pub fn verify_proposal_candidate<R: EpochSnapshotResolver>(
        &self,
        candidate: CutCandidate,
        transition: &CutTransitionProof,
        previous: ResolvedFinalizedState,
        resolver: &R,
    ) -> Result<(), ConsensusCutVerifierError> {
        let committee = self.resolve_predecessor_committee(previous, resolver)?;
        self.validate_certificate_context(candidate, previous, &committee)?;
        self.validate_transition(candidate, transition, previous, &committee)
    }

    /// Checks the certificate before raw work is admitted; call [`Self::verify`] before install.
    pub fn verify_certificate<R: EpochSnapshotResolver>(
        &self,
        candidate: CutCandidate,
        certificate: &Certificate,
        previous: ResolvedFinalizedState,
        resolver: &R,
    ) -> Result<(), ConsensusCutVerifierError> {
        let committee = self.resolve_predecessor_committee(previous, resolver)?;
        self.verify_certificate_with_resolved_committee(
            candidate,
            certificate,
            previous,
            &committee,
        )
    }

    /// Verifies an ahead cut's height using the committee for the successor of `previous`.
    /// Verifying the intervening cuts requires a separate proof.
    pub fn verify_ahead_certificate<R: EpochSnapshotResolver>(
        &self,
        candidate: CutCandidate,
        certificate: &Certificate,
        previous: ResolvedFinalizedState,
        resolver: &R,
    ) -> Result<(), ConsensusCutVerifierError> {
        let committee = self.resolve_predecessor_committee(previous, resolver)?;
        self.verify_ahead_certificate_with_resolved_committee(
            candidate,
            certificate,
            previous,
            &committee,
        )
    }

    fn verify_ahead_certificate_with_resolved_committee(
        &self,
        candidate: CutCandidate,
        certificate: &Certificate,
        previous: ResolvedFinalizedState,
        committee: &ActiveCommittee,
    ) -> Result<(), ConsensusCutVerifierError> {
        self.validate_head(previous.head())?;
        let height = candidate.commitment().height();
        if height <= previous.head().height().saturating_add(1) {
            return Err(ConsensusCutVerifierError::Cut(
                CutValidationError::NonContiguousHeight,
            ));
        }
        committee.validate_against(self.rules.widest_committee_limits())?;
        CertifiedCut::validate_detached_certificate(
            candidate,
            certificate,
            previous.head().chain_id(),
            self.rules.id_at(height),
            committee,
        )
        .map_err(ConsensusCutVerifierError::Cut)
    }

    fn resolve_predecessor_committee<R: EpochSnapshotResolver>(
        &self,
        previous: ResolvedFinalizedState,
        resolver: &R,
    ) -> Result<ActiveCommittee, ConsensusCutVerifierError> {
        self.validate_head(previous.head())?;
        let request = EpochSnapshotRequest::new(self.rules, previous)?;
        let resolution = resolver
            .resolve_epoch_snapshot(request)?
            .ok_or(ConsensusCutVerifierError::EpochSnapshotUnavailable)?;
        request
            .require_committee(self.rules, self.genesis, &resolution)
            .map_err(ConsensusCutVerifierError::from)
    }

    fn verify_certificate_with_resolved_committee(
        &self,
        candidate: CutCandidate,
        certificate: &Certificate,
        previous: ResolvedFinalizedState,
        committee: &ActiveCommittee,
    ) -> Result<(), ConsensusCutVerifierError> {
        self.validate_certificate_context(candidate, previous, committee)?;
        CertifiedCut::validate_certificate(
            candidate,
            certificate,
            previous.head(),
            self.rules.id_at(candidate.commitment().height()),
            committee,
        )
        .map_err(ConsensusCutVerifierError::Cut)
    }

    fn verify_with_resolved_committee(
        &self,
        candidate: CutCandidate,
        certificate: Certificate,
        transition: &CutTransitionProof,
        previous: ResolvedFinalizedState,
        committee: &ActiveCommittee,
    ) -> Result<CertifiedCut, ConsensusCutVerifierError> {
        self.validate_certificate_context(candidate, previous, committee)?;
        self.validate_transition(candidate, transition, previous, committee)?;
        CertifiedCut::verify(
            candidate,
            certificate,
            previous.head(),
            self.rules.id_at(candidate.commitment().height()),
            committee,
        )
        .map_err(ConsensusCutVerifierError::Cut)
    }

    fn validate_certificate_context(
        &self,
        candidate: CutCandidate,
        previous: ResolvedFinalizedState,
        committee: &ActiveCommittee,
    ) -> Result<(), ConsensusCutVerifierError> {
        self.validate_head(previous.head())?;
        candidate
            .validate_successor(
                previous.head(),
                self.rules.id_at(candidate.commitment().height()),
            )
            .map_err(ConsensusCutVerifierError::Cut)?;
        // Chain-wide limits cover committees frozen before an upgrade.
        committee.validate_against(self.rules.widest_committee_limits())?;
        let height = candidate.commitment().height();
        let private = self
            .rules
            .at(height)
            .tsp2_parameters()
            .private_profile()
            .is_some();
        if private == (candidate.state().compute_root() == crate::disabled_compute_root()) {
            return Err(ConsensusCutVerifierError::ComputeRoot);
        }
        Ok(())
    }

    fn validate_transition(
        &self,
        candidate: CutCandidate,
        transition: &CutTransitionProof,
        previous: ResolvedFinalizedState,
        incoming: &ActiveCommittee,
    ) -> Result<(), ConsensusCutVerifierError> {
        let height = candidate.commitment().height();
        let epoch_activation = self
            .rules
            .at(height)
            .epoch_rules()
            .is_epoch_activation_boundary(height);

        match (epoch_activation, transition) {
            (false, CutTransitionProof::Ordinary) => {
                if candidate.commitment().transition_id() != no_transition_id() {
                    return Err(ConsensusCutVerifierError::OrdinaryTransitionId);
                }
            }
            (false, CutTransitionProof::EpochHandoff(_)) => {
                return Err(ConsensusCutVerifierError::UnexpectedEpochHandoff);
            }
            (true, CutTransitionProof::Ordinary) => {
                return Err(ConsensusCutVerifierError::EpochHandoffRequired);
            }
            (true, CutTransitionProof::EpochHandoff(proof)) => {
                self.validate_handoff(candidate, previous, incoming, proof)?;
            }
        }
        Ok(())
    }

    fn validate_handoff(
        &self,
        candidate: CutCandidate,
        previous: ResolvedFinalizedState,
        incoming: &ActiveCommittee,
        proof: &crate::IncomingHandoffProof,
    ) -> Result<(), ConsensusCutVerifierError> {
        let descriptor = proof.descriptor();
        let commitment = candidate.commitment();
        let previous_head = previous.head();
        let previous_state = previous.state();
        let incoming_epoch = self
            .rules
            .at(commitment.height())
            .epoch_rules()
            .epoch_at_finalized_height(commitment.height());
        let outgoing_epoch = incoming_epoch
            .checked_sub(1)
            .ok_or(ConsensusCutVerifierError::HandoffEpoch)?;

        if descriptor.chain_id() != commitment.chain_id() {
            return Err(ConsensusCutVerifierError::HandoffChain);
        }
        if descriptor.protocol_version() != commitment.protocol_version() {
            return Err(ConsensusCutVerifierError::HandoffProtocol);
        }
        if descriptor.outgoing_epoch() != outgoing_epoch
            || descriptor.incoming_epoch() != incoming_epoch
        {
            return Err(ConsensusCutVerifierError::HandoffEpoch);
        }
        if descriptor.last_old_height() != previous_head.height()
            || descriptor
                .first_incoming_height()
                .map_err(|_| ConsensusCutVerifierError::HandoffHeight)?
                != commitment.height()
        {
            return Err(ConsensusCutVerifierError::HandoffHeight);
        }
        if descriptor.last_old_cut_id() != previous_head.cut_id() {
            return Err(ConsensusCutVerifierError::HandoffCut);
        }
        if descriptor.queue_root() != previous_state.queue_root() {
            return Err(ConsensusCutVerifierError::HandoffQueue);
        }
        if descriptor.availability_queue_root() != previous_state.availability_queue_root() {
            return Err(ConsensusCutVerifierError::HandoffAvailabilityQueue);
        }
        if descriptor.outgoing_validator_set_id() != previous_head.validator_set_id() {
            return Err(ConsensusCutVerifierError::HandoffOutgoingCommittee);
        }
        if descriptor.incoming_validator_set_id() != commitment.validator_set_id()
            || descriptor.incoming_validator_set_id() != incoming.validator_set_id()
        {
            return Err(ConsensusCutVerifierError::HandoffIncomingCommittee);
        }
        if descriptor.incoming_params_hash() != commitment.params_hash() {
            return Err(ConsensusCutVerifierError::HandoffParameters);
        }
        if commitment.transition_id() != descriptor.transition_id() {
            return Err(ConsensusCutVerifierError::HandoffTransitionId);
        }

        proof.verify(incoming)?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn verify_with_committee(
        &self,
        candidate: CutCandidate,
        certificate: Certificate,
        transition: &CutTransitionProof,
        previous: ResolvedFinalizedState,
        committee: &ActiveCommittee,
    ) -> Result<CertifiedCut, ConsensusCutVerifierError> {
        self.verify_with_resolved_committee(candidate, certificate, transition, previous, committee)
    }

    #[cfg(test)]
    pub(crate) fn verify_certificate_with_committee(
        &self,
        candidate: CutCandidate,
        certificate: &Certificate,
        previous: ResolvedFinalizedState,
        committee: &ActiveCommittee,
    ) -> Result<(), ConsensusCutVerifierError> {
        self.verify_certificate_with_resolved_committee(candidate, certificate, previous, committee)
    }

    #[cfg(test)]
    pub(crate) fn verify_ahead_certificate_with_committee(
        &self,
        candidate: CutCandidate,
        certificate: &Certificate,
        previous: ResolvedFinalizedState,
        committee: &ActiveCommittee,
    ) -> Result<(), ConsensusCutVerifierError> {
        self.verify_ahead_certificate_with_resolved_committee(
            candidate,
            certificate,
            previous,
            committee,
        )
    }
}
