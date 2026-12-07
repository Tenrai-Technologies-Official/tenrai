use super::handoff::HandoffState;
use super::*;
use crate::chain::engine::EngineLock;
use crate::chain::engine::prefix::PREFIX_RUNS;
use crate::chain::engine::{
    CommitteeSeat,
    tests::{
        advance_with_receipt, directory, engine as test_engine, mine, receipt_for_current_head,
        seats, unprepared_engine, validator_endpoint,
    },
};
use crate::chain::follow::FollowError;
use crate::p2p::consensus::ConsensusMessage;
use crate::p2p::host::NodeHost;
use std::sync::Arc;
use tenrai_auth::{
    ML_DSA65_KEYGEN_SEED_BYTES, ML_DSA65_PUBLIC_KEY_BYTES, ML_DSA65_SIGNING_RANDOMNESS_BYTES,
    MlDsa65KeygenSeed,
};
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    ActiveCommittee, ActiveValidator, AvailabilityReceipt, Certificate, CommitteeLimits,
    CutCandidate, CutTransitionProof, HandoffDescriptor, ParentPrecommitReceipt, Proposal,
    ProposalBody, ProposalEnvelope, ProposalEnvelopeLimits, ProposalEnvelopeParts,
    ProposerPriorityState, RoundAction, RoundContext, RoundState, Vote, VoteBody, VotePhase,
    nil_value,
};
use tenrai_traidag_storage::{
    PreparedProposalSlot, ProposalIntentSlot, SignerSafetyStoreError, ValidatorOutboundClass,
    VoteIntentSlot,
};

#[path = "finality/certificates.rs"]
mod certificates;
#[path = "finality/durable_vote_replay.rs"]
mod durable_vote_replay;
#[path = "finality/install_thread.rs"]
mod install_thread;
#[path = "finality/nil_rounds.rs"]
mod nil_rounds;
#[path = "finality/proposals.rs"]
mod proposals;
#[path = "finality/rebase.rs"]
mod rebase;
#[path = "finality/view_progress.rs"]
pub(in crate::chain::finality) mod view_progress;

fn actor(engine: CutEngine) -> FinalityActor {
    let config = FinalityConfig::for_rules(engine.chain().rules()).unwrap();
    let mut actor =
        FinalityActor::new(Arc::new(EngineLock::new(engine)), seats().remove(0), config).unwrap();
    let receipt = receipt_for_current_head(&actor.engine.read().unwrap());
    assert!(actor.supply_availability_receipt(receipt).unwrap());
    actor
}

fn reopened_actor(path: &std::path::PathBuf) -> FinalityActor {
    let mut restored = actor(test_engine(path));
    restored.restore_outbox().unwrap();
    restored
}

fn envelope(
    engine: &CutEngine,
    candidate: CutCandidate,
    parent_precommit_receipt: ParentPrecommitReceipt,
    transition: CutTransitionProof,
    registration_ids: Vec<Hash384>,
    availability_receipt: AvailabilityReceipt,
) -> ProposalEnvelope {
    envelope_at_view(
        engine,
        candidate,
        parent_precommit_receipt,
        transition,
        registration_ids,
        availability_receipt,
        0,
    )
}

fn envelope_at_view(
    engine: &CutEngine,
    candidate: CutCandidate,
    parent_precommit_receipt: ParentPrecommitReceipt,
    transition: CutTransitionProof,
    registration_ids: Vec<Hash384>,
    availability_receipt: AvailabilityReceipt,
    view: u64,
) -> ProposalEnvelope {
    let head = engine.chain().finalized_head().unwrap();
    let body = ProposalBody::new(
        head.chain_id(),
        head.protocol_version(),
        candidate.commitment().validator_set_id(),
        candidate.commitment().height(),
        view,
        candidate.id(),
        None,
        Hash384::ZERO,
    )
    .unwrap();
    let proposal = Proposal::sign(
        body,
        0,
        &seats()[0].seed,
        [0; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    ProposalEnvelope::new(
        ProposalEnvelopeParts {
            proposal,
            candidate,
            parent_precommit_receipt,
            transition,
            registration_ids,
            availability_receipt,
            polc: None,
        },
        ProposalEnvelopeLimits::for_rules(engine.chain().rules()).unwrap(),
    )
    .unwrap()
}

fn empty_envelope(engine: &CutEngine) -> ProposalEnvelope {
    let receipt = receipt_for_current_head(engine);
    let build = engine
        .build_receipt_candidate(CutTransitionProof::ordinary(), receipt.clone())
        .unwrap();
    envelope(
        engine,
        build.candidate(),
        build.parent_precommit_receipt().clone(),
        build.transition_proof().clone(),
        build
            .registrations()
            .iter()
            .map(|entry| entry.registered.block_id())
            .collect(),
        receipt,
    )
}

fn certificate(candidate: CutCandidate) -> Certificate {
    certificate_at(candidate, 0)
}

fn certificate_at(candidate: CutCandidate, view: u64) -> Certificate {
    let commitment = candidate.commitment();
    let body = VoteBody::new(
        commitment.chain_id(),
        commitment.protocol_version(),
        commitment.validator_set_id(),
        commitment.height(),
        view,
        VotePhase::Precommit,
        candidate.id(),
    );
    Certificate::from_votes(vec![
        Vote::sign(
            body,
            0,
            &seats()[0].seed,
            [1; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap(),
    ])
    .unwrap()
}

fn next_vote(round: &mut tenrai_traidag::RoundState, phase: VotePhase) -> VoteBody {
    match round.next_action().unwrap() {
        Some(RoundAction::SignVote { body, .. }) if body.phase() == phase => body,
        action => panic!("expected {phase:?} vote action, got {action:?}"),
    }
}

fn advance_nil_round(actor: &mut FinalityActor, persist: bool) {
    {
        let signer = &actor.seat;
        let round = actor.round.as_mut().unwrap();
        round.on_proposal_timeout().unwrap();
        let prevote = next_vote(round, VotePhase::Prevote);
        assert_eq!(prevote.value_digest(), nil_value());
        round.confirm_local_vote(prevote).unwrap();
        round
            .admit_vote(
                Vote::sign(
                    prevote,
                    signer.signer_index,
                    &signer.seed,
                    [0x74; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
                )
                .unwrap(),
            )
            .unwrap();
        round.on_prevote_timeout().unwrap();
        let precommit = next_vote(round, VotePhase::Precommit);
        assert_eq!(precommit.value_digest(), nil_value());
        round.confirm_local_vote(precommit).unwrap();
        round
            .admit_vote(
                Vote::sign(
                    precommit,
                    signer.signer_index,
                    &signer.seed,
                    [0x74; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
                )
                .unwrap(),
            )
            .unwrap();
        round.on_precommit_timeout().unwrap();
    }
    if persist {
        actor.persist_view_recovery().unwrap();
    }
}
