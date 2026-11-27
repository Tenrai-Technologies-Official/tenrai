use super::*;
use crate::StoreIdentity;
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_traidag::{
    ActiveValidator, AvailabilityBatchLimits, AvailabilityCertificate, AvailabilityOutcome,
    AvailabilityOutcomeContext, AvailabilityProposal, AvailabilityQueue, AvailabilityReceipt,
    AvailabilityVote, AvailabilityVoteBody, AvailabilityVotePhase, CommitteeLimits, CutCandidate,
    CutCommitment, CutTransitionProof, LockedValue, ParentPrecommitReceipt, Proposal, ProposalBody,
    ProposalEnvelopeParts, StateCommitment, ValidValue, ValidatorOverlayEndpoint,
    ValidatorOverlayHost, ValidatorOverlayRoute, ValueRoot, Vote, no_transition_id,
};

pub(super) const SIGNER: u32 = 0;
pub(super) const VERSION: u16 = 1;

pub(super) fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

pub(super) fn identity() -> StoreIdentity {
    StoreIdentity::new(hash(1), hash(2), hash(3)).unwrap()
}

pub(super) fn limits() -> ProposalEnvelopeLimits {
    ProposalEnvelopeLimits::new(3, availability_limits(), 3, 20_000, 3, 3)
}

fn availability_limits() -> AvailabilityBatchLimits {
    AvailabilityBatchLimits {
        max_entries: 0,
        max_encoded_bytes: 0,
        max_logical_mass: 0,
        max_authorizations: 0,
    }
}

fn endpoint(marker: u8) -> ValidatorOverlayEndpoint {
    let mut peer_id = vec![0, 32];
    peer_id.extend([marker; 32]);
    ValidatorOverlayEndpoint::new(
        vec![marker; 32],
        peer_id,
        vec![
            ValidatorOverlayRoute::tcp(
                ValidatorOverlayHost::ipv4([198, 51, 100, marker]),
                9_000 + u16::from(marker),
            )
            .unwrap(),
        ],
    )
    .unwrap()
}

pub(super) struct Fixture {
    pub(super) identity: StoreIdentity,
    pub(super) committee: ActiveCommittee,
    seeds: Vec<MlDsa65KeygenSeed>,
}

impl Fixture {
    pub(super) fn new() -> Self {
        Self::with_identity(identity(), 0x41)
    }

    pub(super) fn with_identity(identity: StoreIdentity, seed_marker: u8) -> Self {
        let seeds = (0..3)
            .map(|index| MlDsa65KeygenSeed::from_bytes([seed_marker + index; 32]))
            .collect::<Vec<_>>();
        let committee = ActiveCommittee::new(
            identity.chain_id(),
            VERSION,
            100,
            seeds
                .iter()
                .zip([40, 30, 30])
                .enumerate()
                .map(|(index, (seed, weight))| ActiveValidator {
                    validator_id: hash(index as u8 + 1),
                    consensus_public_key: seed.public_key().to_bytes(),
                    endpoint: endpoint(index as u8 + 1),
                    weight,
                })
                .collect(),
            CommitteeLimits {
                max_active_validators: 3,
                required_coverage_bps: 10_000,
            },
        )
        .unwrap();
        Self {
            identity,
            committee,
            seeds,
        }
    }

    pub(super) fn context(&self, height: u64) -> RoundContext {
        RoundContext::new(self.identity.chain_id(), VERSION, height)
    }

    pub(super) fn parent(&self, height: u64) -> Hash384 {
        let mut bytes = [0x65; 48];
        bytes[..8].copy_from_slice(&height.checked_sub(1).unwrap().to_be_bytes());
        Hash384(bytes)
    }

    fn availability(&self, height: u64, view: u64) -> AvailabilityReceipt {
        let context = AvailabilityOutcomeContext::new(
            self.identity.chain_id(),
            VERSION,
            self.identity.params_hash(),
            height - 1,
            self.parent(height),
            hash(0x76),
            AvailabilityQueue::empty_root(),
            self.committee.validator_set_id(),
            height,
        );
        let outcome = AvailabilityOutcome::new(context, Vec::new(), availability_limits()).unwrap();
        let body = AvailabilityVoteBody::new(
            context.chain_id(),
            context.protocol_version(),
            context.params_hash(),
            context.validator_set_id(),
            context.predecessor_height(),
            context.predecessor_cut_id(),
            context.predecessor_state_root(),
            height,
            view,
            AvailabilityVotePhase::Precommit,
            outcome.id(),
        );
        let votes = (0..2)
            .map(|index| {
                AvailabilityVote::sign(
                    body,
                    index,
                    &self.seeds[index as usize],
                    [0x79; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
                )
                .unwrap()
            })
            .collect();
        let certificate = AvailabilityCertificate::from_votes(votes).unwrap();
        let proposal = AvailabilityProposal::sign(
            outcome,
            view,
            0,
            &self.seeds[0],
            [0x78; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
        AvailabilityReceipt::new(proposal, certificate, availability_limits(), 3).unwrap()
    }

    pub(super) fn envelope(&self, height: u64, view: u64, marker: u8) -> ProposalEnvelope {
        let availability = self.availability(height, view);
        let state = StateCommitment::new(
            VERSION,
            height,
            ValueRoot::new(hash(marker), u128::from(marker) + 1),
            hash(marker.wrapping_add(1)),
            AvailabilityQueue::empty_root(),
            hash(marker.wrapping_add(2)),
            hash(marker.wrapping_add(3)),
            hash(marker.wrapping_add(4)),
            hash(marker.wrapping_add(5)),
            hash(marker.wrapping_add(6)),
            hash(marker.wrapping_add(7)),
            hash(marker.wrapping_add(8)),
            hash(marker.wrapping_add(9)),
            hash(marker.wrapping_add(10)),
            hash(marker.wrapping_add(11)),
            hash(marker.wrapping_add(12)),
            hash(marker.wrapping_add(13)),
            self.identity.params_hash(),
        );
        let candidate = CutCandidate::new(
            CutCommitment::new(
                self.identity.chain_id(),
                VERSION,
                height,
                height,
                self.parent(height),
                hash(marker.wrapping_add(14)),
                hash(marker.wrapping_add(15)),
                state.root(),
                self.committee.validator_set_id(),
                self.identity.params_hash(),
                no_transition_id(),
                availability.outcome().id(),
                availability.certificate_id(),
                ParentPrecommitReceipt::not_sampled().id(),
            ),
            state,
        )
        .unwrap();
        let body = ProposalBody::new(
            self.identity.chain_id(),
            VERSION,
            self.committee.validator_set_id(),
            height,
            view,
            candidate.id(),
            None,
            Hash384::ZERO,
        )
        .unwrap();
        let proposal = Proposal::sign(
            body,
            0,
            &self.seeds[0],
            [0x7a; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
        ProposalEnvelope::new(
            ProposalEnvelopeParts {
                proposal,
                candidate,
                parent_precommit_receipt: ParentPrecommitReceipt::not_sampled(),
                transition: CutTransitionProof::ordinary(),
                registration_ids: Vec::new(),
                availability_receipt: availability,
                polc: None,
            },
            limits(),
        )
        .unwrap()
    }

    pub(super) fn certificate(&self, body: VoteBody, signers: u32) -> Certificate {
        Certificate::from_votes(
            (0..signers)
                .map(|index| {
                    Vote::sign(
                        body,
                        index,
                        &self.seeds[index as usize],
                        [0x7b; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
                    )
                    .unwrap()
                })
                .collect(),
        )
        .unwrap()
    }

    pub(super) fn proof(&self, height: u64, view: u64, marker: u8) -> ProtectedRoundValueProof {
        let envelope = self.envelope(height, view, marker);
        let body = VoteBody::new(
            self.identity.chain_id(),
            VERSION,
            self.committee.validator_set_id(),
            height,
            view,
            VotePhase::Prevote,
            envelope.candidate().id(),
        );
        ProtectedRoundValueProof::new(
            self.context(height),
            self.parent(height),
            &self.committee,
            envelope,
            self.certificate(body, 2),
            limits(),
        )
        .unwrap()
    }

    pub(super) fn state(
        &self,
        height: u64,
        view: u64,
        locked: Option<&ProtectedRoundValueProof>,
        valid: Option<&ProtectedRoundValueProof>,
    ) -> RoundRecoveryState {
        RoundRecoveryState::new(
            self.context(height),
            self.committee.validator_set_id(),
            view,
            vec![0x71, 0x72],
            Vec::new(),
            locked.map(|proof| {
                LockedValue::new(
                    proof.prevote.body().value_digest(),
                    proof.prevote.body().view(),
                )
            }),
            valid.map(|proof| {
                ValidValue::new(
                    proof.prevote.body().value_digest(),
                    proof.prevote.body().view(),
                )
            }),
        )
    }
}
