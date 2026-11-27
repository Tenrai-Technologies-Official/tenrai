use super::*;
use crate::chain::engine::EngineLock;

fn advance_durable_nil_round(actor: &mut FinalityActor) {
    let signer_index = actor.seat.signer_index;
    let seed = MlDsa65KeygenSeed::from_bytes(*actor.seat.seed.as_bytes());
    let chain = actor.chain().unwrap();
    {
        let round = actor.round.as_mut().unwrap();
        round.on_proposal_timeout().unwrap();
        let prevote = next_vote(round, VotePhase::Prevote);
        chain
            .store()
            .reserve_vote_body(signer_index, prevote)
            .unwrap();
        round.confirm_local_vote(prevote).unwrap();
        round
            .admit_vote(
                Vote::sign(
                    prevote,
                    signer_index,
                    &seed,
                    [0x75; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
                )
                .unwrap(),
            )
            .unwrap();
        round.on_prevote_timeout().unwrap();
        let precommit = next_vote(round, VotePhase::Precommit);
        chain
            .store()
            .reserve_vote_body(signer_index, precommit)
            .unwrap();
        round.confirm_local_vote(precommit).unwrap();
        round
            .admit_vote(
                Vote::sign(
                    precommit,
                    signer_index,
                    &seed,
                    [0x75; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
                )
                .unwrap(),
            )
            .unwrap();
        round.on_precommit_timeout().unwrap();
    }
    actor.persist_view_recovery().unwrap();
}

#[test]
fn head_movement_rebases_the_actor_without_losing_canonical_safety() {
    let path = directory("finality-head-moved");
    let engine = test_engine(&path);
    let before = engine.chain().finalized_head().unwrap();
    let proposal = empty_envelope(&engine);
    let candidate = proposal.candidate();
    let mut actor = actor(engine);
    actor
        .admit(ConsensusMessage::Proposal(Box::new(proposal)))
        .unwrap();

    let advanced = {
        let mut engine = actor.engine.write().unwrap();
        advance_with_receipt(&mut engine).head
    };
    assert_eq!(advanced.height(), before.height() + 1);
    assert!(matches!(
        actor.admit(ConsensusMessage::Certificate(certificate(candidate))),
        Err(FinalityError::Round(RoundError::WrongVoteContext))
    ));

    assert_eq!(
        actor
            .engine
            .read()
            .unwrap()
            .chain()
            .finalized_head()
            .unwrap(),
        advanced
    );
    assert_eq!(actor.round().context().height(), advanced.height() + 1);
    assert!(actor.prepared.is_empty());

    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn an_external_cut_clears_the_stale_round_journal_before_recovery() {
    let path = directory("finality-external-rebase-journal");
    let mut actor = actor(test_engine(&path));
    let context = actor.round().context();
    let validator_set_id = actor.round().validator_set_id();
    let signer_index = actor.seat.signer_index;
    actor.try_propose().unwrap();

    let chain = actor.chain().unwrap();
    let proposal_slot = ProposalIntentSlot::new(
        context.protocol_version(),
        validator_set_id,
        context.height(),
        0,
    );
    let prepared_slot = PreparedProposalSlot::new(
        context.protocol_version(),
        validator_set_id,
        context.height(),
        0,
    );
    let vote = VoteBody::new(
        context.chain_id(),
        context.protocol_version(),
        validator_set_id,
        context.height(),
        0,
        VotePhase::Prevote,
        nil_value(),
    );
    let vote_slot = VoteIntentSlot::new(
        context.protocol_version(),
        validator_set_id,
        context.height(),
        0,
        VotePhase::Prevote,
    );
    chain.store().reserve_vote_body(signer_index, vote).unwrap();
    let limits = ProposalEnvelopeLimits::for_rules(chain.rules()).unwrap();
    assert!(
        chain
            .store()
            .proposal_intent(signer_index, proposal_slot)
            .unwrap()
            .is_some()
    );
    assert!(
        chain
            .store()
            .prepared_proposal(prepared_slot, limits)
            .unwrap()
            .is_some()
    );
    assert_eq!(
        chain.store().vote_intent(signer_index, vote_slot).unwrap(),
        Some(vote)
    );
    assert_eq!(
        chain
            .store()
            .validator_outbound_for_height_all(context.height())
            .unwrap()
            .len(),
        1
    );

    let head = {
        let mut engine = actor.engine.write().unwrap();
        advance_with_receipt(&mut engine).head
    };
    assert_eq!(head.height(), context.height());
    assert!(actor.reconcile_head().unwrap());

    assert!(
        chain
            .store()
            .proposal_intent(signer_index, proposal_slot)
            .unwrap()
            .is_none()
    );
    assert!(
        chain
            .store()
            .prepared_proposal(prepared_slot, limits)
            .unwrap()
            .is_none()
    );
    assert!(
        chain
            .store()
            .vote_intent(signer_index, vote_slot)
            .unwrap()
            .is_none()
    );
    assert!(
        chain
            .store()
            .validator_outbound_for_height_all(context.height())
            .unwrap()
            .is_empty()
    );

    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn unavailable_local_proposal_builds_do_not_stop_finality() {
    let path = directory("finality-local-proposal-unavailable");
    let mut actor = actor(test_engine(&path));
    let context = actor.round().context();

    for error in [
        FinalityError::Engine(CutEngineError::Pool(WorkPoolError::MissingArtifact)),
        FinalityError::Engine(CutEngineError::Pool(WorkPoolError::MissingCache)),
        FinalityError::Engine(CutEngineError::UnknownAnchorState),
        FinalityError::Engine(CutEngineError::StakeSourceUnavailable { height: 1 }),
    ] {
        assert!(error.is_local_proposal_build_unavailable());
        actor
            .defer_local_proposal_build_failure(error, context.height(), 0)
            .unwrap();
    }
    assert_eq!(actor.round().context(), context);
    assert!(actor.pending_outbound.is_empty());

    let integrity = FinalityError::Engine(CutEngineError::ExecutionReceiptMismatch);
    assert!(!integrity.is_local_proposal_build_unavailable());
    assert!(matches!(
        actor.defer_local_proposal_build_failure(integrity, context.height(), 0),
        Err(FinalityError::Engine(
            CutEngineError::ExecutionReceiptMismatch
        ))
    ));

    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn an_elected_proposer_persists_its_proposal_before_self_admission() {
    let path = directory("finality-local-proposal");
    let engine = test_engine(&path);
    let before = engine.chain().finalized_head().unwrap();
    let mut actor = actor(engine);

    assert!(actor.round().local_is_proposer().unwrap());
    actor.try_propose().unwrap();
    let messages = actor.chain().unwrap().store().validator_outbox(8).unwrap();
    assert_eq!(messages.len(), 1);
    assert_eq!(
        messages[0].message().class(),
        ValidatorOutboundClass::Proposal
    );
    assert!(actor.round().has_proposal_at(0));
    assert_eq!(
        actor
            .engine
            .read()
            .unwrap()
            .chain()
            .finalized_head()
            .unwrap(),
        before
    );

    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_restarted_proposer_restores_its_persisted_proposal_without_resigning() {
    let path = directory("finality-proposal-restart");
    {
        let mut actor = actor(test_engine(&path));
        actor.try_propose().unwrap();
        assert_eq!(
            actor
                .chain()
                .unwrap()
                .store()
                .validator_outbox(8)
                .unwrap()
                .len(),
            1
        );
    }

    let mut restored = reopened_actor(&path);
    assert!(restored.round().has_proposal_at(0));
    restored.try_propose().unwrap();
    assert_eq!(
        restored
            .chain()
            .unwrap()
            .store()
            .validator_outbox(8)
            .unwrap()
            .len(),
        1
    );

    drop(restored);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_local_prepared_proposal_without_its_signing_intent_stops_recovery() {
    let path = directory("finality-prepared-proposal-intent");
    {
        let engine = test_engine(&path);
        let proposal = empty_envelope(&engine);
        let limits = ProposalEnvelopeLimits::for_rules(engine.chain().rules()).unwrap();
        engine
            .chain()
            .store()
            .record_prepared_proposal(&proposal, limits)
            .unwrap();
    }

    let mut restored = actor(test_engine(&path));
    assert!(matches!(
        restored.restore_outbox(),
        Err(FinalityError::OutboundMalformed)
    ));

    drop(restored);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_restarted_local_precommit_keeps_its_lock_without_a_second_vote() {
    let path = directory("finality-vote-restart");
    let candidate;
    {
        let mut actor = actor(test_engine(&path));
        actor.try_propose().unwrap();
        candidate = actor.prepared.values().next().unwrap().candidate().id();
        assert_eq!(
            actor.drive_with_finality(false).unwrap(),
            FinalityProgress::Pending
        );
        assert_eq!(
            actor.round().locked_value().unwrap().value_digest(),
            candidate
        );
        assert_eq!(
            actor
                .chain()
                .unwrap()
                .store()
                .validator_outbox(8)
                .unwrap()
                .len(),
            3
        );
    }

    let mut restored = reopened_actor(&path);
    assert_eq!(
        restored.round().locked_value().unwrap().value_digest(),
        candidate
    );
    assert_eq!(
        restored.drive_with_finality(false).unwrap(),
        FinalityProgress::Pending
    );
    assert_eq!(
        restored
            .chain()
            .unwrap()
            .store()
            .validator_outbox(8)
            .unwrap()
            .len(),
        3
    );

    drop(restored);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_view_checkpoint_survives_the_crash_window_before_the_next_vote() {
    let path = directory("finality-view-checkpoint");
    {
        let mut actor = actor(test_engine(&path));
        advance_durable_nil_round(&mut actor);
        assert_eq!(actor.round().view(), 1);
        assert!(
            actor
                .round
                .as_mut()
                .unwrap()
                .next_action()
                .unwrap()
                .is_none()
        );
    }

    let mut restored = reopened_actor(&path);
    assert_eq!(restored.round().view(), 1);
    restored
        .round
        .as_mut()
        .unwrap()
        .on_proposal_timeout()
        .unwrap();
    let vote = next_vote(restored.round.as_mut().unwrap(), VotePhase::Prevote);
    assert_eq!(vote.view(), 1);

    drop(restored);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_recovered_precommit_keeps_its_same_unfinished_view_across_restarts() {
    let path = directory("finality-recovered-precommit-checkpoint");
    {
        let mut actor = actor(test_engine(&path));
        let signer_index = actor.seat.signer_index;
        let chain = actor.chain().unwrap();
        let round = actor.round.as_mut().unwrap();

        round.on_proposal_timeout().unwrap();
        let prevote = next_vote(round, VotePhase::Prevote);
        chain
            .store()
            .reserve_vote_body(signer_index, prevote)
            .unwrap();
        round.confirm_local_vote(prevote).unwrap();
        round
            .admit_vote(
                Vote::sign(
                    prevote,
                    signer_index,
                    &actor.seat.seed,
                    [0x76; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
                )
                .unwrap(),
            )
            .unwrap();
        round.on_prevote_timeout().unwrap();
        let precommit = next_vote(round, VotePhase::Precommit);
        chain
            .store()
            .reserve_vote_body(signer_index, precommit)
            .unwrap();
        round.confirm_local_vote(precommit).unwrap();
        // Crash after the durable local precommit, without a later view checkpoint.
        // The exact signed intent can replay, but restart cannot manufacture progression.
    }

    let restored = reopened_actor(&path);
    assert_eq!(restored.round().view(), 0);
    drop(restored);

    let restored_again = reopened_actor(&path);
    assert_eq!(restored_again.round().view(), 0);

    drop(restored_again);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn an_actor_recovers_after_more_than_one_retention_window_of_nil_views() {
    let path = directory("finality-high-view-recovery");
    let target_view = FINALITY_VIEW_RETENTION + 3;
    {
        let mut actor = actor(test_engine(&path));
        for _ in 0..target_view {
            advance_nil_round(&mut actor, true);
        }
        assert_eq!(actor.round().view(), target_view);
        assert!(actor.round().retained_view_floor() > 0);
    }

    let restored = reopened_actor(&path);
    assert_eq!(restored.round().view(), target_view);
    assert!(restored.round().expected_proposer(target_view - 1).is_ok());

    drop(restored);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_certified_availability_receipt_survives_view_retention() {
    let path = directory("finality-stale-availability-receipt");
    let engine = test_engine(&path);
    let receipt = receipt_for_current_head(&engine);
    let config = FinalityConfig::for_rules(engine.chain().rules()).unwrap();
    let mut actor =
        FinalityActor::new(Arc::new(EngineLock::new(engine)), seats().remove(0), config).unwrap();

    for _ in 0..FINALITY_VIEW_RETENTION + 1 {
        advance_nil_round(&mut actor, false);
    }
    assert!(actor.round().retained_view_floor() > receipt.proposal().view());
    assert!(actor.supply_availability_receipt(receipt).unwrap());

    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_restarted_actor_accepts_a_late_certified_proposal() {
    let path = directory("finality-restarted-stale-certificate");
    let (proposal, candidate) = {
        let engine = test_engine(&path);
        let proposal = empty_envelope(&engine);
        let candidate = proposal.candidate();
        let mut actor = actor(engine);
        for _ in 0..FINALITY_VIEW_RETENTION + 2 {
            advance_nil_round(&mut actor, true);
        }
        (proposal, candidate)
    };

    let mut restored = reopened_actor(&path);
    assert!(restored.round().retained_view_floor() > 0);
    restored
        .admit(ConsensusMessage::Proposal(Box::new(proposal)))
        .unwrap();
    restored
        .admit(ConsensusMessage::Certificate(certificate(candidate)))
        .unwrap();
    assert!(matches!(
        restored.drive().unwrap(),
        FinalityProgress::Finalized(_)
    ));

    drop(restored);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_late_proposal_and_certificate_finalize_after_view_retention_moves() {
    let path = directory("finality-stale-certificate");
    let engine = test_engine(&path);
    let before = engine.chain().finalized_head().unwrap();
    let proposal = empty_envelope(&engine);
    let candidate = proposal.candidate();
    let mut actor = actor(engine);

    for _ in 0..FINALITY_VIEW_RETENTION + 1 {
        advance_nil_round(&mut actor, false);
    }
    assert!(actor.round().view() > FINALITY_VIEW_RETENTION);

    actor
        .admit(ConsensusMessage::Proposal(Box::new(proposal)))
        .unwrap();
    assert_eq!(actor.stale_proposals.len(), 1);
    actor
        .admit(ConsensusMessage::Certificate(certificate(candidate)))
        .unwrap();
    assert!(actor.stale_proposals.is_empty());
    assert!(matches!(
        actor.drive().unwrap(),
        FinalityProgress::Finalized(head) if head.height() == before.height() + 1
    ));

    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}
