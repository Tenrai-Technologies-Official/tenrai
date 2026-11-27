use super::*;
use crate::{
    AVAILABILITY_DESCRIPTOR_BYTES, AvailabilityCertificate, AvailabilityDescriptor,
    AvailabilityOutcome, AvailabilityOutcomeContext, AvailabilityProposal, AvailabilityQueue,
    AvailabilityVote, AvailabilityVoteBody, AvailabilityVotePhase, CutCommitment, ProposalBody,
    StateCommitment, ValueRoot, Vote, no_transition_id,
};
use tenrai_auth::{ML_DSA65_SIGNATURE_BYTES, ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::Hash384;

#[path = "proposal_envelope/construction.rs"]
mod construction;
use construction::*;
#[path = "proposal_envelope/framing.rs"]
mod framing;

const CHAIN_ID: Hash384 = Hash384([1; 48]);
const PROTOCOL_VERSION: u16 = 1;
const HEIGHT: u64 = 7;
const VALIDATOR_SET_ID: Hash384 = Hash384([8; 48]);

fn availability_limits() -> AvailabilityBatchLimits {
    AvailabilityBatchLimits {
        max_entries: 3,
        max_encoded_bytes: 4_096,
        max_logical_mass: 4_096,
        max_authorizations: 16,
    }
}

fn limits() -> ProposalEnvelopeLimits {
    ProposalEnvelopeLimits::new(3, availability_limits(), 2, 10_000, 2, 2)
}

fn receipt_with_context(
    predecessor_height: u64,
    target_height: u64,
    descriptors: Vec<AvailabilityDescriptor>,
    limits: AvailabilityBatchLimits,
) -> AvailabilityReceipt {
    let outcome = AvailabilityOutcome::new(
        AvailabilityOutcomeContext::new(
            CHAIN_ID,
            PROTOCOL_VERSION,
            Hash384([23; 48]),
            predecessor_height,
            Hash384([24; 48]),
            Hash384([25; 48]),
            Hash384([26; 48]),
            VALIDATOR_SET_ID,
            target_height,
        ),
        descriptors,
        limits,
    )
    .expect("fixture availability outcome is valid");
    let body = AvailabilityVoteBody::new(
        CHAIN_ID,
        PROTOCOL_VERSION,
        Hash384([23; 48]),
        VALIDATOR_SET_ID,
        predecessor_height,
        Hash384([24; 48]),
        Hash384([25; 48]),
        target_height,
        2,
        AvailabilityVotePhase::Precommit,
        outcome.id(),
    );
    let key = MlDsa65KeygenSeed::from_bytes([24; 32]);
    let vote = AvailabilityVote::sign(body, 0, &key, [26; ML_DSA65_SIGNING_RANDOMNESS_BYTES])
        .expect("fixture availability vote signs");
    let certificate = AvailabilityCertificate::from_votes(vec![vote])
        .expect("fixture availability certificate is canonical");
    let proposal =
        AvailabilityProposal::sign(outcome, 2, 0, &key, [27; ML_DSA65_SIGNING_RANDOMNESS_BYTES])
            .expect("fixture availability proposal signs");
    AvailabilityReceipt::new(proposal, certificate, limits, 2)
        .expect("fixture availability receipt is valid")
}

fn receipt(descriptors: Vec<AvailabilityDescriptor>) -> AvailabilityReceipt {
    receipt_with_context(HEIGHT - 1, HEIGHT, descriptors, availability_limits())
}

fn candidate(receipt: &AvailabilityReceipt) -> CutCandidate {
    let state = StateCommitment::new(
        PROTOCOL_VERSION,
        HEIGHT,
        ValueRoot::new(Hash384([9; 48]), 12),
        Hash384([10; 48]),
        AvailabilityQueue::empty_root(),
        Hash384([11; 48]),
        Hash384([12; 48]),
        Hash384([13; 48]),
        Hash384([14; 48]),
        Hash384([15; 48]),
        Hash384([16; 48]),
        Hash384([17; 48]),
        Hash384([18; 48]),
        Hash384([19; 48]),
        Hash384([20; 48]),
        Hash384([21; 48]),
        Hash384([22; 48]),
        Hash384([23; 48]),
    );
    CutCandidate::new(
        CutCommitment::new(
            CHAIN_ID,
            PROTOCOL_VERSION,
            HEIGHT,
            HEIGHT,
            Hash384([2; 48]),
            Hash384([3; 48]),
            Hash384([4; 48]),
            state.root(),
            VALIDATOR_SET_ID,
            Hash384([23; 48]),
            no_transition_id(),
            receipt.outcome().id(),
            receipt.certificate_id(),
            crate::ParentPrecommitReceipt::not_sampled().id(),
        ),
        state,
    )
    .expect("fixture candidate is valid")
}

fn proposal(
    candidate: CutCandidate,
    valid_round: Option<u64>,
    polc: Option<&Certificate>,
) -> Proposal {
    let key = MlDsa65KeygenSeed::from_bytes([24; 32]);
    Proposal::sign(
        ProposalBody::new(
            CHAIN_ID,
            PROTOCOL_VERSION,
            VALIDATOR_SET_ID,
            HEIGHT,
            4,
            candidate.id(),
            valid_round,
            polc.map(polc_digest).unwrap_or(Hash384::ZERO),
        )
        .expect("fixture proposal body is valid"),
        0,
        &key,
        [25; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .expect("fixture proposal signs")
}

fn polc(candidate: CutCandidate, signers: &[u32]) -> Certificate {
    let key = MlDsa65KeygenSeed::from_bytes([24; 32]);
    let body = VoteBody::new(
        CHAIN_ID,
        PROTOCOL_VERSION,
        VALIDATOR_SET_ID,
        HEIGHT,
        2,
        VotePhase::Prevote,
        candidate.id(),
    );
    Certificate::from_votes(
        signers
            .iter()
            .map(|signer| {
                Vote::sign(
                    body,
                    *signer,
                    &key,
                    [u8::try_from(*signer).expect("fixture signer fits");
                        ML_DSA65_SIGNING_RANDOMNESS_BYTES],
                )
                .expect("fixture vote signs")
            })
            .collect(),
    )
    .expect("fixture certificate is canonical")
}
