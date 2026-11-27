use super::super::{FinalityActor, FinalityConfig, FinalityError, FinalityProgress};
use crate::chain::engine::EngineLock;
use crate::{
    chain::engine::{
        CutEngine, CutEngineError, PROPOSAL_RUNS,
        tests::{
            advance_with_receipt, directory, engine as test_engine, mine, receipt_for_current_head,
            seats,
        },
    },
    p2p::consensus::ConsensusMessage,
};
use std::sync::Arc;
use tenrai_auth::ML_DSA65_SIGNING_RANDOMNESS_BYTES;
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    AvailabilityReceipt, CutCandidate, CutTransitionProof, ParentPrecommitReceipt, Proposal,
    ProposalBody, ProposalEnvelope, ProposalEnvelopeLimits, ProposalEnvelopeParts, RoundAction,
    RoundError, Vote, VoteBody, VotePhase, nil_value,
};

fn actor(engine: CutEngine) -> FinalityActor {
    let config = FinalityConfig::for_rules(engine.chain().rules()).unwrap();
    let mut actor =
        FinalityActor::new(Arc::new(EngineLock::new(engine)), seats().remove(0), config).unwrap();
    let receipt = receipt_for_current_head(&actor.engine.read().unwrap());
    assert!(actor.supply_availability_receipt(receipt).unwrap());
    actor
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

#[test]
fn equivocated_proposal_is_rejected_before_unavailable_work_is_deferred() {
    let source_path = directory("proposal-equivocation-source");
    let follower_path = directory("proposal-equivocation-follower");
    let mut source = test_engine(&source_path);
    advance_with_receipt(&mut source);
    mine(&mut source, 2);
    let receipt = receipt_for_current_head(&source);
    let build = source
        .build_receipt_candidate(CutTransitionProof::ordinary(), receipt.clone())
        .unwrap();
    let conflicting = envelope(
        &source,
        build.candidate(),
        build.parent_precommit_receipt().clone(),
        build.transition_proof().clone(),
        build
            .registrations()
            .iter()
            .map(|entry| entry.registered.block_id())
            .collect(),
        receipt,
    );

    let mut follower = test_engine(&follower_path);
    advance_with_receipt(&mut follower);
    assert_eq!(
        follower.chain().finalized_head().unwrap(),
        source.chain().finalized_head().unwrap()
    );
    let first = empty_envelope(&follower);
    assert_ne!(first.candidate().id(), conflicting.candidate().id());
    let mut actor = actor(follower);
    actor
        .admit(ConsensusMessage::Proposal(Box::new(first)))
        .expect("the first valid proposal is admitted");
    let prepared = actor.prepared.len();

    assert!(matches!(
        actor.admit(ConsensusMessage::Proposal(Box::new(conflicting))),
        Err(FinalityError::Round(RoundError::ProposalEquivocation))
    ));
    assert_eq!(actor.prepared.len(), prepared);
    assert!(actor.deferred.is_empty());

    drop(actor);
    drop(source);
    let _ = std::fs::remove_dir_all(source_path);
    let _ = std::fs::remove_dir_all(follower_path);
}

fn proposal_runs() -> usize {
    PROPOSAL_RUNS.with(|runs| runs.get())
}

fn nil_vote(actor: &mut FinalityActor, phase: VotePhase) -> VoteBody {
    match actor.round.as_mut().unwrap().next_action().unwrap() {
        Some(RoundAction::SignVote { body, .. })
            if body.phase() == phase && body.value_digest() == nil_value() =>
        {
            body
        }
        action => panic!("expected a nil {phase:?} vote, got {action:?}"),
    }
}

fn close_view_with_nil_votes(actor: &mut FinalityActor) {
    actor.round.as_mut().unwrap().on_proposal_timeout().unwrap();
    let prevote = nil_vote(actor, VotePhase::Prevote);
    let round = actor.round.as_mut().unwrap();
    round.confirm_local_vote(prevote).unwrap();
    round
        .admit_vote(
            Vote::sign(
                prevote,
                actor.seat.signer_index,
                &actor.seat.seed,
                [0x77; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
            )
            .unwrap(),
        )
        .unwrap();
    round.on_prevote_timeout().unwrap();
    let precommit = nil_vote(actor, VotePhase::Precommit);
    let round = actor.round.as_mut().unwrap();
    round.confirm_local_vote(precommit).unwrap();
    round
        .admit_vote(
            Vote::sign(
                precommit,
                actor.seat.signer_index,
                &actor.seat.seed,
                [0x77; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
            )
            .unwrap(),
        )
        .unwrap();
    round.on_precommit_timeout().unwrap();
}

/// A block the next cut admits and registers.
fn mine_for_the_next_cut(engine: &mut CutEngine) {
    advance_with_receipt(engine);
    mine(engine, 2);
}

/// The same cut with one registered block, proposed in view 0 and in view 1.
fn one_cut_in_two_views(engine: &mut CutEngine) -> (ProposalEnvelope, ProposalEnvelope) {
    mine_for_the_next_cut(engine);
    let receipt = receipt_for_current_head(engine);
    let build = engine
        .build_receipt_candidate(CutTransitionProof::ordinary(), receipt.clone())
        .unwrap();
    let ids = build
        .registrations()
        .iter()
        .map(|entry| entry.registered.block_id())
        .collect::<Vec<_>>();
    assert_eq!(ids.len(), 1);
    let at = |view| {
        envelope_at_view(
            engine,
            build.candidate(),
            build.parent_precommit_receipt().clone(),
            build.transition_proof().clone(),
            ids.clone(),
            receipt.clone(),
            view,
        )
    };
    (at(0), at(1))
}

#[test]
fn a_proposer_admits_its_own_build_without_running_the_cut_again() {
    let path = directory("proposal-own-build");
    let mut engine = test_engine(&path);
    mine_for_the_next_cut(&mut engine);
    let before = engine.chain().finalized_head().unwrap();
    let mut actor = actor(engine);
    let runs = proposal_runs();

    actor.try_propose().unwrap();
    assert!(actor.round().has_proposal_at(0));
    assert_eq!(actor.prepared.len(), 1);
    assert_eq!(proposal_runs(), runs);

    assert!(matches!(
        actor.drive().unwrap(),
        FinalityProgress::Finalized(head) if head.height() == before.height() + 1
    ));
    assert_eq!(proposal_runs(), runs);

    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_cut_that_already_ran_serves_a_later_proposal_of_it() {
    let path = directory("proposal-rerun");
    let mut engine = test_engine(&path);
    let (late, current) = one_cut_in_two_views(&mut engine);
    let candidate_id = late.candidate().id();
    let before = engine.chain().finalized_head().unwrap();
    let mut actor = actor(engine);
    close_view_with_nil_votes(&mut actor);
    assert_eq!(actor.round().view(), 1);
    let runs = proposal_runs();

    actor
        .admit(ConsensusMessage::Proposal(Box::new(late.clone())))
        .unwrap();
    assert_eq!(proposal_runs(), runs + 1);
    actor
        .admit(ConsensusMessage::Proposal(Box::new(late)))
        .unwrap();
    assert_eq!(
        proposal_runs(),
        runs + 1,
        "a repeated delivery runs nothing"
    );

    actor
        .admit(ConsensusMessage::Proposal(Box::new(current.clone())))
        .unwrap();
    assert_eq!(
        proposal_runs(),
        runs + 1,
        "the next view names the same cut"
    );
    assert!(actor.round().has_proposal_at(1));
    assert_eq!(actor.prepared[&candidate_id].envelope(), &current);

    assert!(matches!(
        actor.drive().unwrap(),
        FinalityProgress::Finalized(head) if head.height() == before.height() + 1
    ));

    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_cut_runs_again_once_its_precomputation_is_gone() {
    let path = directory("proposal-rerun-missing");
    let mut engine = test_engine(&path);
    let (first, _) = one_cut_in_two_views(&mut engine);
    let candidate_id = first.candidate().id();
    let mut actor = actor(engine);
    let runs = proposal_runs();

    actor
        .admit(ConsensusMessage::Proposal(Box::new(first.clone())))
        .unwrap();
    actor.prepared.remove(&candidate_id);
    actor
        .admit(ConsensusMessage::Proposal(Box::new(first)))
        .unwrap();

    assert_eq!(proposal_runs(), runs + 2);
    assert!(actor.prepared.contains_key(&candidate_id));

    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_build_stands_in_for_its_own_proposal_only() {
    let path = directory("proposal-build-own");
    let mut engine = test_engine(&path);
    let (own, _) = one_cut_in_two_views(&mut engine);
    let receipt = own.availability_receipt().clone();
    let build = || {
        engine
            .build_receipt_candidate(CutTransitionProof::ordinary(), receipt.clone())
            .unwrap()
    };

    assert!(build().into_prepared(own.clone()).is_ok());
    let unannounced = envelope(
        &engine,
        own.candidate(),
        own.parent_precommit_receipt().clone(),
        own.transition().clone(),
        Vec::new(),
        receipt.clone(),
    );
    assert!(matches!(
        build().into_prepared(unannounced),
        Err(CutEngineError::AvailabilityRegistrationMismatch)
    ));

    drop(engine);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_build_does_not_stand_in_for_another_cut_on_its_head() {
    let plain_path = directory("proposal-build-plain");
    let mined_path = directory("proposal-build-mined");
    let mut plain = test_engine(&plain_path);
    advance_with_receipt(&mut plain);
    let mut mined = test_engine(&mined_path);
    advance_with_receipt(&mut mined);
    mine(&mut mined, 2);
    assert_eq!(
        plain.chain().finalized_head().unwrap(),
        mined.chain().finalized_head().unwrap()
    );
    let other = empty_envelope(&mined);
    assert_eq!(
        other.registration_ids().len(),
        1,
        "the other cut admits and registers the mined block"
    );
    let build = plain
        .build_receipt_candidate(
            CutTransitionProof::ordinary(),
            receipt_for_current_head(&plain),
        )
        .unwrap();
    assert_ne!(build.candidate().id(), other.candidate().id());

    assert!(matches!(
        build.into_prepared(other),
        Err(CutEngineError::AvailabilityRegistrationMismatch)
    ));

    drop(plain);
    drop(mined);
    let _ = std::fs::remove_dir_all(plain_path);
    let _ = std::fs::remove_dir_all(mined_path);
}

#[path = "catchup_drop_tests.rs"]
mod ingress_drop_tests;
