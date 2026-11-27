use super::*;

#[test]
fn sixty_percent_cannot_advance_by_timeouts_or_repeated_local_intent_recovery() {
    let fixture = fixture_with_weights([40, 30, 20, 10]);
    let mut state = fixture.state(1, limits());
    state.on_proposal_timeout().unwrap();
    let prevote = vote_action(
        state.next_action().unwrap(),
        &mut state,
        VotePhase::Prevote,
        nil_value(),
    );
    for signer in 1..4 {
        state
            .admit_vote(fixture.vote(signer, 0, VotePhase::Prevote, nil_value()))
            .unwrap();
    }
    assert!(!state.has_quorum_any(VotePhase::Prevote).unwrap());
    for _ in 0..100 {
        assert_eq!(
            state.on_prevote_timeout(),
            Err(RoundError::PrevoteQuorumPending)
        );
    }
    // Restart can recover a local precommit from an earlier delivery order.
    // Even with replies from 60% of the committee, that intent cannot advance the view.
    let precommit = fixture.vote(1, 0, VotePhase::Precommit, nil_value());
    state.restore_local_vote_intent(precommit.body()).unwrap();
    state.admit_vote(precommit.clone()).unwrap();
    for signer in [2, 3] {
        state
            .admit_vote(fixture.vote(signer, 0, VotePhase::Precommit, nil_value()))
            .unwrap();
    }
    for _ in 0..20 {
        assert_eq!(
            state.on_precommit_timeout(),
            Err(RoundError::PrecommitQuorumPending)
        );
        let saved = state.recovery_state();
        let mut reopened = fixture.state(1, limits());
        reopened.restore_recovery_state(&saved).unwrap();
        reopened.restore_local_vote_intent(prevote).unwrap();
        reopened.restore_local_vote(precommit.clone()).unwrap();
        reopened.resume_from_durable_intents().unwrap();
        assert_eq!(reopened.view(), 0);
        state = reopened;
    }
}

#[test]
fn quorum_any_counts_distinct_current_context_power_across_values() {
    let fixture = fixture();
    let mut state = fixture.state(0, limits());
    state.on_proposal_timeout().unwrap();
    vote_action(
        state.next_action().unwrap(),
        &mut state,
        VotePhase::Prevote,
        nil_value(),
    );
    for (signer, value) in [
        (0, nil_value()),
        (1, Hash384([71; 48])),
        (2, Hash384([72; 48])),
    ] {
        let vote = fixture.vote(signer, 0, VotePhase::Prevote, value);
        state.admit_vote(vote.clone()).unwrap();
        assert_eq!(state.admit_vote(vote), Err(RoundError::DuplicateVote));
    }
    assert!(state.has_quorum_any(VotePhase::Prevote).unwrap());
    assert!(
        state.prevote_evidence_at(0).unwrap().is_none(),
        "any-value power is not a fabricated QC"
    );
    assert!(!state.has_quorum_any(VotePhase::Precommit).unwrap());
    state.on_prevote_timeout().unwrap();
    vote_action(
        state.next_action().unwrap(),
        &mut state,
        VotePhase::Precommit,
        nil_value(),
    );
    assert_eq!(
        state.on_precommit_timeout(),
        Err(RoundError::PrecommitQuorumPending)
    );
}

#[test]
fn retained_vote_weight_counts_one_authenticated_vote_per_signer() {
    let fixture = fixture_with_weights([40, 30, 20, 10]);
    let mut state = fixture.state(3, limits());
    let value = Hash384([81; 48]);
    let other = Hash384([82; 48]);
    state
        .admit_vote(fixture.vote(1, 0, VotePhase::Prevote, value))
        .unwrap();
    assert_eq!(
        state.admit_vote(fixture.vote(1, 0, VotePhase::Prevote, other)),
        Err(RoundError::Equivocation)
    );
    state
        .admit_vote(fixture.vote(2, 0, VotePhase::Prevote, other))
        .unwrap();
    assert!(!state.has_quorum_any(VotePhase::Prevote).unwrap());
    assert!(state.prevote_evidence_at(0).unwrap().is_none());

    state
        .admit_vote(fixture.vote(0, 0, VotePhase::Prevote, value))
        .unwrap();
    let certificate = state.prevote_evidence_at(0).unwrap().unwrap();
    assert_eq!(certificate.body().value_digest(), value);
    assert_eq!(certificate.signatures().len(), 2);
    assert_eq!(certificate.verify(&fixture.committee), Ok(()));
}

#[test]
fn a_non_nil_prevote_qc_waits_for_its_missing_proposal_or_the_full_prevote_wait() {
    let fixture = fixture();
    let mut state = fixture.state(3, limits());
    state.on_proposal_timeout().unwrap();
    vote_action(
        state.next_action().unwrap(),
        &mut state,
        VotePhase::Prevote,
        nil_value(),
    );
    let value = Hash384([73; 48]);
    let proof = fixture.certificate(0, VotePhase::Prevote, value);
    state.admit_certificate(proof.clone()).unwrap();
    assert!(
        state.next_action().unwrap().is_none(),
        "a missing non-nil proposal is not a nil QC"
    );
    let proposal = fixture.proposal(&state, 0, value, None, None);
    state.admit_validated_proposal(proposal, None).unwrap();
    assert_eq!(state.valid_value().unwrap().value_digest(), value);
    vote_action(
        state.next_action().unwrap(),
        &mut state,
        VotePhase::Precommit,
        value,
    );
    let recovery = state.recovery_state();
    let mut restored = fixture.state(3, limits());
    restored.restore_recovery_state(&recovery).unwrap();
    assert_eq!(restored.view(), 0, "same-view lock checkpoints are valid");
}

#[test]
fn late_validated_prevote_quorum_updates_valid_after_the_local_nil_precommit() {
    let fixture = fixture();
    let mut state = fixture.state(0, limits());
    let value = Hash384([74; 48]);
    state.on_proposal_timeout().unwrap();
    vote_action(
        state.next_action().unwrap(),
        &mut state,
        VotePhase::Prevote,
        nil_value(),
    );
    state
        .admit_vote(fixture.vote(0, 0, VotePhase::Prevote, nil_value()))
        .unwrap();
    for signer in [1, 2] {
        state
            .admit_vote(fixture.vote(signer, 0, VotePhase::Prevote, value))
            .unwrap();
    }
    state.on_prevote_timeout().unwrap();
    vote_action(
        state.next_action().unwrap(),
        &mut state,
        VotePhase::Precommit,
        nil_value(),
    );
    let proposal = fixture.proposal(&state, 0, value, None, None);
    state
        .admit_validated_proposal(proposal.clone(), None)
        .unwrap();
    assert!(state.valid_value().is_none());
    state
        .admit_vote(fixture.vote(3, 0, VotePhase::Prevote, value))
        .unwrap();
    assert_eq!(state.valid_value().unwrap().value_digest(), value);
    assert!(
        state.locked_value().is_none(),
        "learning a possible decision must not invent a local lock"
    );
    assert!(
        state.next_action().unwrap().is_none(),
        "the local nil precommit slot cannot be signed twice"
    );
    let proof = state.valid_polc().unwrap().unwrap();
    state.join_view(20).unwrap();
    let saved = state.recovery_state();
    let mut restored = fixture.state(0, limits());
    restored.restore_recovery_state(&saved).unwrap();
    assert!(restored.valid_polc().unwrap().is_none());
    restored
        .restore_protected_value(proposal, None, proof.clone())
        .unwrap();
    assert_eq!(restored.valid_polc().unwrap().unwrap().body(), proof.body());
    let foreign = fixture.proposal(
        &fixture.state(0, limits()),
        0,
        Hash384([75; 48]),
        None,
        None,
    );
    assert_eq!(
        restored.restore_protected_value(foreign, None, proof),
        Err(RoundError::InvalidRecoveryState)
    );
}

#[test]
fn late_proposal_updates_valid_when_its_prevote_qc_arrived_after_a_nil_precommit() {
    let fixture = fixture();
    let mut state = fixture.state(3, limits());
    state.on_proposal_timeout().unwrap();
    vote_action(
        state.next_action().unwrap(),
        &mut state,
        VotePhase::Prevote,
        nil_value(),
    );
    // Three other validators form a value QC, but this node still has no proposal.
    let value = Hash384([76; 48]);
    state
        .admit_certificate(fixture.certificate(0, VotePhase::Prevote, value))
        .unwrap();
    state.on_prevote_timeout().unwrap();
    vote_action(
        state.next_action().unwrap(),
        &mut state,
        VotePhase::Precommit,
        nil_value(),
    );
    let proposal = fixture.proposal(&state, 0, value, None, None);
    state.admit_validated_proposal(proposal, None).unwrap();
    assert_eq!(state.valid_value().unwrap().value_digest(), value);
    assert!(state.next_action().unwrap().is_none());
}

#[test]
fn future_proposal_and_prevote_proof_do_not_create_a_future_valid_checkpoint() {
    let fixture = fixture();
    let mut state = fixture.state(3, limits());
    let value = Hash384([77; 48]);
    let proposal = fixture.proposal(&state, 1, value, None, None);
    state.admit_validated_proposal(proposal, None).unwrap();
    state
        .admit_certificate(fixture.certificate(1, VotePhase::Prevote, value))
        .unwrap();
    assert!(state.valid_value().is_none());
    assert_eq!(state.recovery_state().view(), 0);
    state.join_view(1).unwrap();
    assert_eq!(state.valid_value().unwrap().view(), 1);
    let saved = state.recovery_state();
    fixture
        .state(3, limits())
        .restore_recovery_state(&saved)
        .unwrap();
}

#[test]
fn restoring_a_local_prevote_that_completes_quorum_updates_the_checkpoint_before_precommit() {
    let fixture = fixture();
    let mut state = fixture.state(0, limits());
    let value = Hash384([78; 48]);
    let proposal = fixture.proposal(&state, 0, value, None, None);
    state.admit_validated_proposal(proposal, None).unwrap();
    for signer in [1, 2] {
        state
            .admit_vote(fixture.vote(signer, 0, VotePhase::Prevote, value))
            .unwrap();
    }
    assert!(state.valid_value().is_none());
    assert!(!state.has_local_vote(VotePhase::Precommit));
    let own = fixture.vote(0, 0, VotePhase::Prevote, value);
    state.restore_local_vote(own.clone()).unwrap();
    state.restore_local_vote(own).unwrap();
    let recovery = state.recovery_state();
    assert_eq!(recovery.valid().unwrap().value_digest(), value);
    assert_eq!(recovery.valid().unwrap().view(), 0);
    assert!(recovery.locked().is_none());
    let proof = state.valid_polc().unwrap().unwrap();
    assert_eq!(proof.body().value_digest(), value);
    assert!(
        matches!(state.next_action().unwrap(), Some(RoundAction::SignVote { body, .. })
        if body.phase() == VotePhase::Precommit && body.value_digest() == value)
    );
}

#[test]
fn a_recovered_prevote_quorum_keeps_an_existing_nil_precommit_unchanged() {
    let fixture = fixture();
    let mut state = fixture.state(0, limits());
    let value = Hash384([79; 48]);
    let proposal = fixture.proposal(&state, 0, value, None, None);
    state.admit_validated_proposal(proposal, None).unwrap();
    let nil_precommit = fixture.vote(0, 0, VotePhase::Precommit, nil_value());
    state.restore_local_vote(nil_precommit.clone()).unwrap();
    for signer in [1, 2] {
        state
            .admit_vote(fixture.vote(signer, 0, VotePhase::Prevote, value))
            .unwrap();
    }
    assert!(state.valid_value().is_none());
    state
        .restore_local_vote(fixture.vote(0, 0, VotePhase::Prevote, value))
        .unwrap();
    assert_eq!(state.valid_value().unwrap().value_digest(), value);
    assert!(state.locked_value().is_none());
    assert!(
        state.next_action().unwrap().is_none(),
        "the reserved nil slot cannot be signed again"
    );
    assert_eq!(
        state.local_vote_value(VotePhase::Precommit, 0),
        Some(nil_precommit.body().value_digest())
    );
}
