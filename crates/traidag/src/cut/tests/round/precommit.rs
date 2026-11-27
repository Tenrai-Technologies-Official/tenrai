use super::*;

pub(in crate::cut::round) struct Fixture {
    pub(super) committee: ActiveCommittee,
    pub(super) priority: ProposerPriorityState,
    pub(super) keys: [MlDsa65KeygenSeed; 4],
}

pub(in crate::cut::round) fn fixture_with_weights(weights: [u128; 4]) -> Fixture {
    let keys = [
        MlDsa65KeygenSeed::from_bytes([1; 32]),
        MlDsa65KeygenSeed::from_bytes([2; 32]),
        MlDsa65KeygenSeed::from_bytes([3; 32]),
        MlDsa65KeygenSeed::from_bytes([4; 32]),
    ];
    let committee = ActiveCommittee::new(
        CHAIN_ID,
        PROTOCOL_VERSION,
        weights.into_iter().sum(),
        keys.iter()
            .enumerate()
            .map(|(index, key)| ActiveValidator {
                validator_id: Hash384([u8::try_from(index).unwrap() + 1; 48]),
                consensus_public_key: key.public_key().to_bytes(),
                endpoint: crate::test_support::validator_endpoint(
                    u8::try_from(index).unwrap().wrapping_add(1),
                ),
                weight: weights[index],
            })
            .collect(),
        CommitteeLimits {
            max_active_validators: 64,
            required_coverage_bps: 10_000,
        },
    )
    .unwrap();
    let priority = ProposerPriorityState::for_activated_committee(&committee).unwrap();
    Fixture {
        committee,
        priority,
        keys,
    }
}

pub(in crate::cut::round) fn fixture() -> Fixture {
    fixture_with_weights([1, 1, 1, 1])
}

pub(in crate::cut::round) fn vote_action(
    action: Option<RoundAction>,
    state: &mut RoundState,
    phase: VotePhase,
    value: Hash384,
) -> VoteBody {
    match action.unwrap() {
        RoundAction::SignVote { body, .. } => {
            assert_eq!(body.phase(), phase);
            assert_eq!(body.value_digest(), value);
            state.confirm_local_vote(body).unwrap();
            body
        }
        RoundAction::Finalize(_) => panic!("expected a vote action"),
    }
}

/// Supplies distinct authenticated power for a legitimate phase timeout. Already held
/// votes and the local durable intent keep their exact value; absent peers vote nil.
pub(in crate::cut::round) fn timeout_quorum(
    fixture: &Fixture,
    state: &mut RoundState,
    phase: VotePhase,
) {
    let view = state.view();
    for signer in 0..3 {
        if state
            .vote_set(phase, view)
            .is_some_and(|set| set.votes.contains_key(&signer))
        {
            continue;
        }
        let value = if signer == state.local_signer_index() {
            state
                .local_vote_value(phase, view)
                .unwrap_or_else(nil_value)
        } else {
            nil_value()
        };
        state
            .admit_vote(fixture.vote(signer, view, phase, value))
            .unwrap();
    }
    assert!(state.has_quorum_any(phase).unwrap());
}

#[test]
fn prevote_lock_precommit_and_finalization_are_weighted_and_deterministic() {
    let fixture = fixture();
    let mut state = fixture.state(0, limits());
    let candidate = Hash384([41; 48]);
    let proposal = fixture.proposal(&state, 0, candidate, None, None);
    state.admit_validated_proposal(proposal, None).unwrap();

    vote_action(
        state.next_action().unwrap(),
        &mut state,
        VotePhase::Prevote,
        candidate,
    );
    state
        .admit_vote(fixture.vote(0, 0, VotePhase::Prevote, candidate))
        .unwrap();
    state
        .admit_vote(fixture.vote(1, 0, VotePhase::Prevote, candidate))
        .unwrap();
    state
        .admit_vote(fixture.vote(2, 0, VotePhase::Prevote, candidate))
        .unwrap();

    vote_action(
        state.next_action().unwrap(),
        &mut state,
        VotePhase::Precommit,
        candidate,
    );
    assert_eq!(state.locked_value().unwrap().value_digest(), candidate);
    assert_eq!(state.locked_value().unwrap().view(), 0);
    assert_eq!(state.valid_value().unwrap().value_digest(), candidate);

    state
        .admit_vote(fixture.vote(0, 0, VotePhase::Precommit, candidate))
        .unwrap();
    state
        .admit_vote(fixture.vote(1, 0, VotePhase::Precommit, candidate))
        .unwrap();
    state
        .admit_vote(fixture.vote(2, 0, VotePhase::Precommit, candidate))
        .unwrap();
    match state.next_action().unwrap().unwrap() {
        RoundAction::Finalize(certificate) => {
            assert_eq!(certificate.body().phase(), VotePhase::Precommit);
            assert_eq!(certificate.body().value_digest(), candidate);
            certificate.verify(&fixture.committee).unwrap();
        }
        RoundAction::SignVote { .. } => panic!("expected finality"),
    }
    assert!(state.next_action().unwrap().is_none());
}

#[test]
fn a_lock_requires_a_current_or_newer_polc_to_change_value() {
    let fixture = fixture();
    let mut state = fixture.state(0, limits());
    let first = Hash384([42; 48]);
    let second = Hash384([43; 48]);

    state.on_proposal_timeout().unwrap();
    vote_action(
        state.next_action().unwrap(),
        &mut state,
        VotePhase::Prevote,
        nil_value(),
    );
    timeout_quorum(&fixture, &mut state, VotePhase::Prevote);
    state.on_prevote_timeout().unwrap();
    vote_action(
        state.next_action().unwrap(),
        &mut state,
        VotePhase::Precommit,
        nil_value(),
    );
    timeout_quorum(&fixture, &mut state, VotePhase::Precommit);
    state.on_precommit_timeout().unwrap();
    assert_eq!(state.view(), 1);

    let first_proposal = fixture.proposal(&state, 1, first, None, None);
    state
        .admit_validated_proposal(first_proposal, None)
        .unwrap();
    vote_action(
        state.next_action().unwrap(),
        &mut state,
        VotePhase::Prevote,
        first,
    );
    for signer in 0..3 {
        state
            .admit_vote(fixture.vote(signer, 1, VotePhase::Prevote, first))
            .unwrap();
    }
    vote_action(
        state.next_action().unwrap(),
        &mut state,
        VotePhase::Precommit,
        first,
    );
    timeout_quorum(&fixture, &mut state, VotePhase::Precommit);
    state.on_precommit_timeout().unwrap();
    assert_eq!(state.view(), 2);

    let old_polc = fixture.certificate(0, VotePhase::Prevote, second);
    let old_proposal = fixture.proposal(&state, 2, second, Some(0), Some(&old_polc));
    state
        .admit_validated_proposal(old_proposal, Some(&old_polc))
        .unwrap();
    vote_action(
        state.next_action().unwrap(),
        &mut state,
        VotePhase::Prevote,
        nil_value(),
    );

    timeout_quorum(&fixture, &mut state, VotePhase::Prevote);
    state.on_prevote_timeout().unwrap();
    vote_action(
        state.next_action().unwrap(),
        &mut state,
        VotePhase::Precommit,
        nil_value(),
    );
    timeout_quorum(&fixture, &mut state, VotePhase::Precommit);
    state.on_precommit_timeout().unwrap();
    assert_eq!(state.view(), 3);

    let current_polc = fixture.certificate(1, VotePhase::Prevote, second);
    let current_proposal = fixture.proposal(&state, 3, second, Some(1), Some(&current_polc));
    state
        .admit_validated_proposal(current_proposal, Some(&current_polc))
        .unwrap();
    vote_action(
        state.next_action().unwrap(),
        &mut state,
        VotePhase::Prevote,
        second,
    );
}

#[test]
fn quorum_uses_stake_weight_not_validator_count() {
    let fixture = fixture_with_weights([4, 1, 1, 1]);
    let mut state = fixture.state(0, limits());
    let candidate = Hash384([48; 48]);
    let proposal = fixture.proposal(&state, 0, candidate, None, None);
    state.admit_validated_proposal(proposal, None).unwrap();
    vote_action(
        state.next_action().unwrap(),
        &mut state,
        VotePhase::Prevote,
        candidate,
    );

    state
        .admit_vote(fixture.vote(0, 0, VotePhase::Prevote, candidate))
        .unwrap();
    assert!(state.next_action().unwrap().is_none());
    state
        .admit_vote(fixture.vote(1, 0, VotePhase::Prevote, candidate))
        .unwrap();
    vote_action(
        state.next_action().unwrap(),
        &mut state,
        VotePhase::Precommit,
        candidate,
    );
}

#[test]
fn duplicates_and_equivocations_do_not_replace_the_first_vote_or_proposal() {
    let fixture = fixture();
    let mut state = fixture.state(0, limits());
    let first = Hash384([44; 48]);
    let second = Hash384([45; 48]);
    let vote = fixture.vote(1, 0, VotePhase::Prevote, first);
    state.admit_vote(vote.clone()).unwrap();
    assert_eq!(state.admit_vote(vote), Err(RoundError::DuplicateVote));
    assert_eq!(
        state.admit_vote(fixture.vote(1, 0, VotePhase::Prevote, second)),
        Err(RoundError::Equivocation)
    );

    let proposal = fixture.proposal(&state, 0, first, None, None);
    state
        .admit_validated_proposal(proposal.clone(), None)
        .unwrap();
    assert_eq!(
        state.admit_validated_proposal(proposal, None),
        Err(RoundError::DuplicateProposal)
    );
    let conflicting = fixture.proposal(&state, 0, second, None, None);
    assert_eq!(
        state.admit_validated_proposal(conflicting, None),
        Err(RoundError::ProposalEquivocation)
    );
}

#[test]
fn a_contradicting_vote_names_the_earlier_vote_of_its_signer() {
    let fixture = fixture();
    let mut state = fixture.state(0, limits());
    let first = fixture.vote(1, 0, VotePhase::Prevote, Hash384([44; 48]));
    let second = fixture.vote(1, 0, VotePhase::Prevote, Hash384([45; 48]));
    assert_eq!(
        state.contradicted_vote(&second),
        None,
        "nothing is held yet"
    );
    state.admit_vote(first.clone()).unwrap();

    assert_eq!(
        state.contradicted_vote(&first),
        None,
        "a repeat contradicts nothing"
    );
    assert_eq!(state.contradicted_vote(&second), Some(first));
    assert_eq!(
        state.contradicted_vote(&fixture.vote(2, 0, VotePhase::Prevote, Hash384([45; 48]))),
        None
    );
    assert_eq!(
        state.contradicted_vote(&fixture.vote(1, 0, VotePhase::Precommit, Hash384([45; 48]))),
        None
    );
}

#[test]
fn a_certificate_exposes_the_votes_it_contradicts_in_both_orders() {
    let fixture = fixture();
    let certificate = fixture.certificate(0, VotePhase::Prevote, Hash384([54; 48]));

    let mut state = fixture.state(0, limits());
    let held = fixture.vote(1, 0, VotePhase::Prevote, Hash384([53; 48]));
    state.admit_vote(held.clone()).unwrap();
    let found = state.contradicted_by(&certificate);
    assert_eq!(found, vec![(held, certificate.vote_of(1).unwrap())]);
    assert_eq!(found[0].1.body(), certificate.body());

    let mut certified = fixture.state(0, limits());
    certified.admit_certificate(certificate.clone()).unwrap();
    let late = fixture.vote(2, 0, VotePhase::Prevote, Hash384([53; 48]));
    assert_eq!(certified.contradicted_vote(&late), certificate.vote_of(2));
    assert_eq!(
        certificate.vote_of(3),
        None,
        "signer 3 is not in the certificate"
    );
}

#[test]
fn future_views_are_bounded_without_rejecting_late_votes() {
    let fixture = fixture();
    let mut state = fixture.state(0, RoundLimits::new(3, 1).unwrap());
    let value = Hash384([46; 48]);
    assert_eq!(
        state.admit_vote(fixture.vote(1, 2, VotePhase::Prevote, value)),
        Err(RoundError::FutureView)
    );
    assert_eq!(
        state.admit_vote(fixture.vote(1, 4, VotePhase::Prevote, value)),
        Err(RoundError::FutureView)
    );

    state.on_proposal_timeout().unwrap();
    vote_action(
        state.next_action().unwrap(),
        &mut state,
        VotePhase::Prevote,
        nil_value(),
    );
    timeout_quorum(&fixture, &mut state, VotePhase::Prevote);
    state.on_prevote_timeout().unwrap();
    vote_action(
        state.next_action().unwrap(),
        &mut state,
        VotePhase::Precommit,
        nil_value(),
    );
    timeout_quorum(&fixture, &mut state, VotePhase::Precommit);
    state.on_precommit_timeout().unwrap();
    assert_eq!(state.view(), 1);
    state
        .admit_vote(fixture.vote(3, 0, VotePhase::Prevote, value))
        .unwrap();
}

#[test]
fn nil_rounds_advance_without_an_absolute_view_limit() {
    let fixture = fixture();
    let mut state = fixture.state(0, RoundLimits::new(6, 1).unwrap());

    for _ in 0..80 {
        state.on_proposal_timeout().unwrap();
        vote_action(
            state.next_action().unwrap(),
            &mut state,
            VotePhase::Prevote,
            nil_value(),
        );
        timeout_quorum(&fixture, &mut state, VotePhase::Prevote);
        state.on_prevote_timeout().unwrap();
        vote_action(
            state.next_action().unwrap(),
            &mut state,
            VotePhase::Precommit,
            nil_value(),
        );
        timeout_quorum(&fixture, &mut state, VotePhase::Precommit);
        state.on_precommit_timeout().unwrap();
    }

    assert_eq!(state.view(), 80);
    assert_eq!(
        state.expected_proposer(80),
        fixture
            .priority
            .leader_for_view(&fixture.committee, 80, 81)
            .map_err(RoundError::from)
    );
    assert!(state.local_prevotes.len() <= 6);
    assert!(state.local_precommits.len() <= 6);
    assert!(state.proposal_timeouts.len() <= 6);
    assert!(state.prevote_timeouts.len() <= 6);
    assert!(state.schedule.completed_leaders.len() <= 6);
}

#[test]
fn a_recovery_snapshot_keeps_recent_leaders_without_replaying_all_views() {
    let fixture = fixture();
    let mut state = fixture.state(0, RoundLimits::new(6, 1).unwrap());

    for _ in 0..12 {
        state.on_proposal_timeout().unwrap();
        vote_action(
            state.next_action().unwrap(),
            &mut state,
            VotePhase::Prevote,
            nil_value(),
        );
        timeout_quorum(&fixture, &mut state, VotePhase::Prevote);
        state.on_prevote_timeout().unwrap();
        vote_action(
            state.next_action().unwrap(),
            &mut state,
            VotePhase::Precommit,
            nil_value(),
        );
        timeout_quorum(&fixture, &mut state, VotePhase::Precommit);
        state.on_precommit_timeout().unwrap();
    }
    let snapshot = state.recovery_state();
    let expected = state.expected_proposer(11).unwrap();

    let mut restored = fixture.state(0, RoundLimits::new(6, 1).unwrap());
    restored.restore_recovery_state(&snapshot).unwrap();
    assert_eq!(restored.view(), 12);
    assert_eq!(restored.expected_proposer(11), Ok(expected));
}

#[test]
fn a_late_precommit_certificate_can_be_verified_after_view_retention_moves() {
    let fixture = fixture();
    let mut state = fixture.state(0, RoundLimits::new(3, 1).unwrap());

    for _ in 0..4 {
        state.on_proposal_timeout().unwrap();
        vote_action(
            state.next_action().unwrap(),
            &mut state,
            VotePhase::Prevote,
            nil_value(),
        );
        timeout_quorum(&fixture, &mut state, VotePhase::Prevote);
        state.on_prevote_timeout().unwrap();
        vote_action(
            state.next_action().unwrap(),
            &mut state,
            VotePhase::Precommit,
            nil_value(),
        );
        timeout_quorum(&fixture, &mut state, VotePhase::Precommit);
        state.on_precommit_timeout().unwrap();
    }

    let certificate = fixture.certificate(0, VotePhase::Precommit, Hash384([0x91; 48]));
    assert_eq!(
        state.validate_certificate(&certificate),
        Err(RoundError::StaleView)
    );
    assert!(state.validate_stale_certificate(&certificate).is_ok());
}

#[test]
fn prevote_certificate_can_drive_a_direct_precommit() {
    let fixture = fixture();
    let mut state = fixture.state(0, limits());
    let candidate = Hash384([49; 48]);
    let proposal = fixture.proposal(&state, 0, candidate, None, None);
    state.admit_validated_proposal(proposal, None).unwrap();
    state
        .admit_certificate(fixture.certificate(0, VotePhase::Prevote, candidate))
        .unwrap();

    vote_action(
        state.next_action().unwrap(),
        &mut state,
        VotePhase::Precommit,
        candidate,
    );
    assert_eq!(state.locked_value().unwrap().value_digest(), candidate);
}

#[test]
fn precommit_certificate_waits_for_a_validated_proposal() {
    let fixture = fixture();
    let mut state = fixture.state(0, limits());
    let candidate = Hash384([50; 48]);
    state
        .admit_certificate(fixture.certificate(0, VotePhase::Precommit, candidate))
        .unwrap();
    assert!(state.next_action().unwrap().is_none());

    let proposal = fixture.proposal(&state, 0, candidate, None, None);
    state.admit_validated_proposal(proposal, None).unwrap();
    match state.next_action().unwrap().unwrap() {
        RoundAction::Finalize(certificate) => {
            assert_eq!(certificate.body().value_digest(), candidate);
        }
        RoundAction::SignVote { .. } => panic!("expected finality"),
    }
}

#[test]
fn precommit_certificate_requires_a_proposal_for_its_view() {
    let fixture = fixture();
    let mut state = fixture.state(0, limits());
    let candidate = Hash384([56; 48]);
    let proposal = fixture.proposal(&state, 0, candidate, None, None);
    state.admit_validated_proposal(proposal, None).unwrap();
    state
        .admit_certificate(fixture.certificate(1, VotePhase::Precommit, candidate))
        .unwrap();

    assert!(matches!(
        state.next_action().unwrap(),
        Some(RoundAction::SignVote { body, .. }) if body.phase() == VotePhase::Prevote
    ));
}

#[test]
fn certificates_check_context_committee_and_signatures() {
    let fixture = fixture();
    let mut state = fixture.state(0, limits());
    let value = Hash384([51; 48]);
    let wrong_context = fixture.certificate_for_body(VoteBody::new(
        Hash384([52; 48]),
        PROTOCOL_VERSION,
        fixture.committee.validator_set_id(),
        HEIGHT,
        0,
        VotePhase::Prevote,
        value,
    ));
    assert_eq!(
        state.admit_certificate(wrong_context),
        Err(RoundError::WrongVoteContext)
    );

    let other_committee = fixture_with_weights([2, 1, 1, 1]);
    assert_eq!(
        state.admit_certificate(other_committee.certificate(0, VotePhase::Prevote, value)),
        Err(RoundError::WrongVoteContext)
    );
    assert_eq!(
        state.admit_certificate(fixture.certificate(2, VotePhase::Prevote, value)),
        Err(RoundError::FutureView)
    );

    let certificate = fixture.certificate(0, VotePhase::Prevote, value);
    let mut encoded = certificate.encode();
    *encoded.last_mut().unwrap() ^= 1;
    let corrupted = Certificate::from_bytes(&encoded, 4).unwrap();
    assert_eq!(
        state.admit_certificate(corrupted),
        Err(RoundError::Certificate(CertificateError::Signature))
    );
}

#[test]
fn certificate_relay_is_idempotent_but_conflicts_are_rejected() {
    let fixture = fixture();
    let mut state = fixture.state(0, limits());
    let first = Hash384([53; 48]);
    let second = Hash384([54; 48]);
    let certificate = fixture.certificate(0, VotePhase::Prevote, first);
    state.admit_certificate(certificate.clone()).unwrap();
    state.admit_certificate(certificate).unwrap();
    assert_eq!(
        state.admit_certificate(fixture.certificate(0, VotePhase::Prevote, second)),
        Err(RoundError::ConflictingQuorum)
    );
}

#[test]
fn conflicting_precommit_certificates_are_rejected_before_proposal_validation() {
    let fixture = fixture();
    let mut state = fixture.state(0, limits());
    let first = Hash384([58; 48]);
    let second = Hash384([59; 48]);

    state
        .admit_certificate(fixture.certificate(0, VotePhase::Precommit, first))
        .unwrap();
    assert_eq!(
        state.admit_certificate(fixture.certificate(1, VotePhase::Precommit, second)),
        Err(RoundError::ConflictingQuorum)
    );
}

#[test]
fn matching_precommit_certificates_across_views_remain_compatible() {
    let fixture = fixture();
    let mut state = fixture.state(0, limits());
    let candidate = Hash384([60; 48]);

    state
        .admit_certificate(fixture.certificate(0, VotePhase::Precommit, candidate))
        .unwrap();
    state
        .admit_certificate(fixture.certificate(1, VotePhase::Precommit, candidate))
        .unwrap();
}

#[test]
fn equivalent_certificates_keep_a_canonical_representative() {
    let fixture = fixture();
    let mut state = fixture.state(0, limits());
    let candidate = Hash384([61; 48]);
    let proposal = fixture.proposal(&state, 0, candidate, None, None);
    state.admit_validated_proposal(proposal, None).unwrap();
    let first = Certificate::from_votes(vec![
        fixture.vote(0, 0, VotePhase::Precommit, candidate),
        fixture.vote(1, 0, VotePhase::Precommit, candidate),
        fixture.vote(2, 0, VotePhase::Precommit, candidate),
    ])
    .unwrap();
    let second = Certificate::from_votes(vec![
        fixture.vote(1, 0, VotePhase::Precommit, candidate),
        fixture.vote(2, 0, VotePhase::Precommit, candidate),
        fixture.vote(3, 0, VotePhase::Precommit, candidate),
    ])
    .unwrap();
    let expected = if first.encode() < second.encode() {
        first.clone()
    } else {
        second.clone()
    };

    state.admit_certificate(second).unwrap();
    state.admit_certificate(first).unwrap();

    assert_eq!(
        state.pending_finality_certificate().unwrap(),
        Some(expected)
    );
}

#[test]
fn local_vote_intent_waits_for_confirmation() {
    let fixture = fixture();
    let mut state = fixture.state(0, limits());
    let candidate = Hash384([55; 48]);
    let proposal = fixture.proposal(&state, 0, candidate, None, None);
    state.admit_validated_proposal(proposal, None).unwrap();

    let body = match state.next_action().unwrap().unwrap() {
        RoundAction::SignVote { body, .. } => body,
        RoundAction::Finalize(_) => panic!("expected a vote action"),
    };
    assert_eq!(state.on_prevote_timeout(), Err(RoundError::PrevotePending));
    match state.next_action().unwrap().unwrap() {
        RoundAction::SignVote { body: retry, .. } => assert_eq!(retry, body),
        RoundAction::Finalize(_) => panic!("expected a vote action"),
    }
    state.confirm_local_vote(body).unwrap();
    assert_eq!(
        state.on_prevote_timeout(),
        Err(RoundError::PrevoteQuorumPending)
    );
    timeout_quorum(&fixture, &mut state, VotePhase::Prevote);
    state.on_prevote_timeout().unwrap();
}

#[test]
fn durable_local_vote_recovery_preserves_the_lock_and_signing_slot() {
    let fixture = fixture();
    let mut state = fixture.state(0, limits());
    let candidate = Hash384([57; 48]);
    let other = Hash384([58; 48]);
    let vote = fixture.vote(0, 2, VotePhase::Precommit, candidate);

    state.restore_local_vote(vote.clone()).unwrap();
    state.restore_local_vote(vote).unwrap();
    let locked = state.locked_value().unwrap();
    assert_eq!(locked.value_digest(), candidate);
    assert_eq!(locked.view(), 2);
    let valid = state.valid_value().unwrap();
    assert_eq!(valid.value_digest(), candidate);
    assert_eq!(valid.view(), 2);
    assert_eq!(
        state.restore_local_vote(fixture.vote(0, 2, VotePhase::Precommit, other)),
        Err(RoundError::LocalVoteConflict)
    );
    assert_eq!(
        state.restore_local_vote(fixture.vote(1, 2, VotePhase::Precommit, candidate)),
        Err(RoundError::RecoveredVoteNotLocal)
    );
}

#[test]
fn durable_precommit_intent_locks_before_a_restart_retry() {
    let fixture = fixture();
    let mut state = fixture.state(0, limits());
    let candidate = Hash384([59; 48]);
    let body = fixture.vote(0, 3, VotePhase::Precommit, candidate).body();

    state.restore_local_vote_intent(body).unwrap();
    assert_eq!(state.locked_value().unwrap().value_digest(), candidate);
    assert_eq!(state.locked_value().unwrap().view(), 3);
    assert_eq!(state.restore_local_vote_intent(body), Ok(()));
}

#[test]
fn recovered_precommit_cannot_be_followed_by_a_conflicting_prevote() {
    let fixture = fixture();
    let mut state = fixture.state(0, limits());
    let locked = Hash384([60; 48]);
    let conflicting = Hash384([61; 48]);

    state
        .restore_local_vote(fixture.vote(0, 0, VotePhase::Precommit, locked))
        .unwrap();
    timeout_quorum(&fixture, &mut state, VotePhase::Precommit);
    state.on_precommit_timeout().unwrap();
    let proposal = fixture.proposal(&state, 1, conflicting, None, None);
    state.admit_validated_proposal(proposal, None).unwrap();

    match state.next_action().unwrap().unwrap() {
        RoundAction::SignVote { body, .. } => {
            assert_eq!(body.phase(), VotePhase::Prevote);
            assert_eq!(body.value_digest(), nil_value());
        }
        RoundAction::Finalize(_) => panic!("expected a prevote"),
    }
}

#[test]
fn proposal_encoding_binds_the_polc_and_elected_leader() {
    let fixture = fixture();
    let state = fixture.state(0, limits());
    let candidate = Hash384([47; 48]);
    let polc = fixture.certificate(0, VotePhase::Prevote, candidate);
    let proposal = fixture.proposal(&state, 1, candidate, Some(0), Some(&polc));
    assert_eq!(
        Proposal::from_bytes(&proposal.encode()),
        Ok(proposal.clone())
    );
    proposal
        .verify(&fixture.committee, state.expected_proposer(1).unwrap())
        .unwrap();
    proposal
        .verify_polc(&fixture.committee, Some(&polc))
        .unwrap();
    assert!(proposal.verify_polc(&fixture.committee, None).is_err());
}
