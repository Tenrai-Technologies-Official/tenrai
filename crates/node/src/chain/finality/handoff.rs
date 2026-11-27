use std::collections::BTreeMap;
use tenrai_traidag::{
    ActiveCommittee, Certificate, CertificateError, HandoffDescriptor, IncomingHandoffError,
    IncomingHandoffProof, Vote, VoteBody, VoteError, VotePhase,
};
use thiserror::Error;

/// The descriptor follows from the finalized predecessor and is itself the voting trigger.
#[derive(Clone)]
pub(super) struct HandoffState {
    descriptor: HandoffDescriptor,
    votes: BTreeMap<u32, Vote>,
    certificate: Option<IncomingHandoffProof>,
}

#[derive(Debug, Error)]
pub(super) enum HandoffLaneError {
    #[error("handoff data does not match the current activation descriptor")]
    DescriptorMismatch,
    #[error("handoff signer weight arithmetic overflowed")]
    WeightArithmetic,
    #[error(transparent)]
    Vote(#[from] VoteError),
    #[error(transparent)]
    Certificate(#[from] CertificateError),
    #[error(transparent)]
    Proof(#[from] IncomingHandoffError),
    #[error(transparent)]
    Descriptor(#[from] tenrai_traidag::HandoffDescriptorError),
}

impl HandoffState {
    pub(super) fn new(descriptor: HandoffDescriptor) -> Self {
        Self {
            descriptor,
            votes: BTreeMap::new(),
            certificate: None,
        }
    }

    pub(super) fn has_vote(&self, signer_index: u32) -> bool {
        self.votes.contains_key(&signer_index)
    }

    pub(super) fn certificate(&self) -> Option<&IncomingHandoffProof> {
        self.certificate.as_ref()
    }

    pub(super) fn admit_vote(
        &mut self,
        vote: Vote,
        incoming: &ActiveCommittee,
    ) -> Result<(), HandoffLaneError> {
        if vote.body() != self.vote_body()? {
            return Err(HandoffLaneError::DescriptorMismatch);
        }
        vote.verify(incoming)?;
        if self.votes.contains_key(&vote.signer_index()) {
            return Ok(());
        }
        self.votes.insert(vote.signer_index(), vote);
        self.complete_votes(incoming)?;
        Ok(())
    }

    pub(super) fn admit_certificate(
        &mut self,
        proof: IncomingHandoffProof,
        incoming: &ActiveCommittee,
    ) -> Result<(), HandoffLaneError> {
        if proof.descriptor() != self.descriptor {
            return Err(HandoffLaneError::DescriptorMismatch);
        }
        proof.verify(incoming)?;
        // The descriptor identifies the decision.
        // Quorum subsets and ML-DSA signatures may differ across valid proofs.
        if self.certificate.is_none() {
            self.certificate = Some(proof);
        }
        Ok(())
    }

    pub(super) fn vote_body(&self) -> Result<VoteBody, HandoffLaneError> {
        Ok(VoteBody::new(
            self.descriptor.chain_id(),
            self.descriptor.protocol_version(),
            self.descriptor.incoming_validator_set_id(),
            self.descriptor.first_incoming_height()?,
            0,
            VotePhase::Handoff,
            self.descriptor.digest(),
        ))
    }

    fn complete_votes(&mut self, incoming: &ActiveCommittee) -> Result<(), HandoffLaneError> {
        if self.certificate.is_some() {
            return Ok(());
        }
        let signed_weight = self.votes.values().try_fold(0_u128, |total, vote| {
            let validator = incoming
                .validator(vote.signer_index())
                .ok_or(HandoffLaneError::DescriptorMismatch)?;
            total
                .checked_add(validator.weight)
                .ok_or(HandoffLaneError::WeightArithmetic)
        })?;
        if signed_weight < incoming.quorum_weight() {
            return Ok(());
        }
        let certificate = Certificate::from_votes(self.votes.values().cloned().collect())?;
        let proof = IncomingHandoffProof::new(self.descriptor, certificate);
        proof.verify(incoming)?;
        self.certificate = Some(proof);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
