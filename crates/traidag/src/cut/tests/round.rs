use crate::{
    ActiveCommittee, ActiveValidator, Certificate, CertificateError, CommitteeLimits, Proposal,
    ProposalBody, ProposerPriorityState, RoundAction, RoundContext, RoundError, RoundLimits,
    RoundState, Vote, VoteBody, VotePhase, nil_value, polc_digest,
};
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::Hash384;

#[path = "round/precommit.rs"]
mod precommit;
pub(in crate::cut::round) use precommit::*;

const CHAIN_ID: Hash384 = Hash384([7; 48]);
const PROTOCOL_VERSION: u16 = 1;
const HEIGHT: u64 = 9;

impl Fixture {
    pub(super) fn state(&self, local_signer: u32, limits: RoundLimits) -> RoundState {
        RoundState::new(
            RoundContext::new(CHAIN_ID, PROTOCOL_VERSION, HEIGHT),
            self.committee.clone(),
            self.priority.clone(),
            local_signer,
            limits,
        )
        .unwrap()
    }

    fn proposer_index(&self, state: &RoundState, view: u64) -> u32 {
        let expected = state.expected_proposer(view).unwrap();
        self.committee
            .active()
            .iter()
            .position(|validator| validator.validator_id == expected)
            .unwrap()
            .try_into()
            .unwrap()
    }

    pub(super) fn vote(&self, signer: u32, view: u64, phase: VotePhase, value: Hash384) -> Vote {
        let body = VoteBody::new(
            CHAIN_ID,
            PROTOCOL_VERSION,
            self.committee.validator_set_id(),
            HEIGHT,
            view,
            phase,
            value,
        );
        Vote::sign(
            body,
            signer,
            &self.keys[usize::try_from(signer).unwrap()],
            [u8::try_from(signer).unwrap() + 1; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap()
    }

    fn certificate(&self, view: u64, phase: VotePhase, value: Hash384) -> Certificate {
        self.certificate_for_body(VoteBody::new(
            CHAIN_ID,
            PROTOCOL_VERSION,
            self.committee.validator_set_id(),
            HEIGHT,
            view,
            phase,
            value,
        ))
    }

    fn certificate_for_body(&self, body: VoteBody) -> Certificate {
        Certificate::from_votes(
            (0_u32..3)
                .map(|signer| {
                    Vote::sign(
                        body,
                        signer,
                        &self.keys[usize::try_from(signer).unwrap()],
                        [u8::try_from(signer).unwrap() + 1; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
                    )
                    .unwrap()
                })
                .collect(),
        )
        .unwrap()
    }

    fn proposal(
        &self,
        state: &RoundState,
        view: u64,
        candidate: Hash384,
        valid_round: Option<u64>,
        polc: Option<&Certificate>,
    ) -> Proposal {
        let body = ProposalBody::new(
            CHAIN_ID,
            PROTOCOL_VERSION,
            self.committee.validator_set_id(),
            HEIGHT,
            view,
            candidate,
            valid_round,
            polc.map(polc_digest).unwrap_or(Hash384::ZERO),
        )
        .unwrap();
        let proposer = self.proposer_index(state, view);
        Proposal::sign(
            body,
            proposer,
            &self.keys[usize::try_from(proposer).unwrap()],
            [31; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap()
    }
}

pub(super) fn limits() -> RoundLimits {
    RoundLimits::new(6, 1).unwrap()
}

#[path = "round/quorum_progress.rs"]
mod quorum_progress;
