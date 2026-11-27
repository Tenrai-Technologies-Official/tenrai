use crate::p2p::{availability::AvailabilityMessage, consensus::ConsensusMessage};
use tenrai_traidag::ActiveCommittee;

/// The signer of a forwardable message; `Several` covers certificates and receipts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Origin {
    Member(usize),
    Several,
}

impl Origin {
    pub(super) const fn member(self) -> Option<usize> {
        match self {
            Self::Member(index) => Some(index),
            Self::Several => None,
        }
    }
}

/// `None` for messages of another committee, which only travel on direct connections.
pub(super) fn consensus_origin(
    message: &ConsensusMessage,
    committee: &ActiveCommittee,
) -> Option<Origin> {
    let (validator_set_id, signer) = match message {
        ConsensusMessage::Proposal(envelope) => {
            let proposal = envelope.proposal();
            (
                proposal.body().validator_set_id(),
                Some(proposal.proposer_index()),
            )
        }
        ConsensusMessage::Vote(vote) | ConsensusMessage::HandoffVote(vote) => {
            (vote.body().validator_set_id(), Some(vote.signer_index()))
        }
        ConsensusMessage::Certificate(certificate) => (certificate.body().validator_set_id(), None),
        ConsensusMessage::HandoffCertificate(proof) => {
            (proof.certificate().body().validator_set_id(), None)
        }
    };
    origin(committee, validator_set_id, signer)
}

pub(super) fn availability_origin(
    message: &AvailabilityMessage,
    committee: &ActiveCommittee,
) -> Option<Origin> {
    let (validator_set_id, signer) = match message {
        AvailabilityMessage::Proposal(proposal) => (
            proposal.outcome().context().validator_set_id(),
            Some(proposal.proposer_index()),
        ),
        AvailabilityMessage::Vote(vote) => {
            (vote.body().validator_set_id(), Some(vote.signer_index()))
        }
        AvailabilityMessage::Receipt(receipt) => {
            (receipt.outcome().context().validator_set_id(), None)
        }
    };
    origin(committee, validator_set_id, signer)
}

/// A cheap upper bound on the cryptographic work done by `consensus_signed`.
pub(super) fn consensus_signature_checks(message: &ConsensusMessage) -> Option<usize> {
    match message {
        ConsensusMessage::Proposal(_)
        | ConsensusMessage::Vote(_)
        | ConsensusMessage::HandoffVote(_) => Some(1),
        ConsensusMessage::Certificate(certificate) => {
            certificate_signature_checks(certificate.signatures().len())
        }
        ConsensusMessage::HandoffCertificate(proof) => {
            certificate_signature_checks(proof.certificate().signatures().len())
        }
    }
}

/// A receipt verifies the proposal signature as well as every certificate signer.
pub(super) fn availability_signature_checks(message: &AvailabilityMessage) -> Option<usize> {
    match message {
        AvailabilityMessage::Proposal(_) | AvailabilityMessage::Vote(_) => Some(1),
        AvailabilityMessage::Receipt(receipt) => {
            certificate_signature_checks(receipt.certificate().signatures().len())?.checked_add(1)
        }
    }
}

fn certificate_signature_checks(signers: usize) -> Option<usize> {
    (signers > 0 && signers <= tenrai_primitives::params::staking::MAX_VALIDATOR_RECORDS as usize)
        .then_some(signers)
}

pub(super) fn consensus_signed(message: &ConsensusMessage, committee: &ActiveCommittee) -> bool {
    match message {
        ConsensusMessage::Proposal(envelope) => envelope
            .proposal()
            .verify_member_signature(committee)
            .is_ok(),
        ConsensusMessage::Vote(vote) | ConsensusMessage::HandoffVote(vote) => {
            vote.verify(committee).is_ok()
        }
        ConsensusMessage::Certificate(certificate) => certificate.verify(committee).is_ok(),
        ConsensusMessage::HandoffCertificate(proof) => {
            proof.certificate().verify(committee).is_ok()
        }
    }
}

pub(super) fn availability_signed(
    message: &AvailabilityMessage,
    committee: &ActiveCommittee,
) -> bool {
    match message {
        AvailabilityMessage::Proposal(proposal) => {
            proposal.verify_member_signature(committee).is_ok()
        }
        AvailabilityMessage::Vote(vote) => vote.verify(committee).is_ok(),
        AvailabilityMessage::Receipt(receipt) => receipt.verify(committee).is_ok(),
    }
}

fn origin(
    committee: &ActiveCommittee,
    validator_set_id: tenrai_primitives::Hash384,
    signer: Option<u32>,
) -> Option<Origin> {
    if validator_set_id != committee.validator_set_id() {
        return None;
    }
    match signer {
        Some(index) => {
            let index = usize::try_from(index).ok()?;
            (index < committee.active().len()).then_some(Origin::Member(index))
        }
        None => Some(Origin::Several),
    }
}
