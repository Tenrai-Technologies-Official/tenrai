use super::tests::timeout_quorum;
use super::tests::{fixture, fixture_with_weights, limits, vote_action};
use crate::{VotePhase, nil_value};

#[test]
fn a_validator_joins_the_view_enough_others_vote_in() {
    let fixture = fixture();
    let mut state = fixture.state(0, limits());
    state
        .admit_vote(fixture.vote(1, 1, VotePhase::Prevote, nil_value()))
        .unwrap();
    assert_eq!(
        state.view_to_join([]),
        Ok(None),
        "one validator may be faulty"
    );

    state
        .admit_vote(fixture.vote(2, 1, VotePhase::Precommit, nil_value()))
        .unwrap();
    assert_eq!(state.view_to_join([]), Ok(Some(1)));

    state.join_view(1).unwrap();
    assert_eq!(state.view(), 1);
    assert_eq!(state.view_to_join([]), Ok(None));
}

#[test]
fn votes_held_outside_the_round_count_and_the_latest_shared_view_wins() {
    let fixture = fixture();
    let state = fixture.state(0, limits());

    assert_eq!(state.view_to_join([(1, 5), (2, 4)]), Ok(Some(4)));
    assert_eq!(state.view_to_join([(1, 5), (2, 4), (3, 5)]), Ok(Some(5)));
}

#[test]
fn the_own_vote_and_votes_of_past_views_move_nothing() {
    let fixture = fixture();
    let mut state = fixture.state(0, limits());
    state.join_view(3).unwrap();

    assert_eq!(
        state.view_to_join([(0, 9), (1, 9), (2, 3), (3, 2)]),
        Ok(None)
    );
}

#[test]
fn stake_decides_not_the_number_of_validators() {
    let fixture = fixture_with_weights([5, 1, 1, 1]);
    let state = fixture.state(3, limits());

    assert_eq!(state.view_to_join([(1, 2), (2, 2)]), Ok(None));
    assert_eq!(state.view_to_join([(0, 2)]), Ok(Some(2)));
}

#[test]
fn joining_a_view_keeps_the_proposer_order_of_the_height() {
    let fixture = fixture();
    let mut joined = fixture.state(0, limits());
    let mut walked = fixture.state(0, limits());
    for _ in 0..3 {
        walked.on_proposal_timeout().unwrap();
        vote_action(
            walked.next_action().unwrap(),
            &mut walked,
            VotePhase::Prevote,
            nil_value(),
        );
        timeout_quorum(&fixture, &mut walked, VotePhase::Prevote);
        walked.on_prevote_timeout().unwrap();
        vote_action(
            walked.next_action().unwrap(),
            &mut walked,
            VotePhase::Precommit,
            nil_value(),
        );
        timeout_quorum(&fixture, &mut walked, VotePhase::Precommit);
        walked.on_precommit_timeout().unwrap();
    }

    joined.join_view(3).unwrap();

    assert_eq!(joined.view(), walked.view());
    for view in 3..6 {
        assert_eq!(
            joined.expected_proposer(view),
            walked.expected_proposer(view)
        );
    }
    joined.on_proposal_timeout().unwrap();
    vote_action(
        joined.next_action().unwrap(),
        &mut joined,
        VotePhase::Prevote,
        nil_value(),
    );
}

#[test]
fn a_precommit_quorum_for_nil_closes_the_view() {
    let fixture = fixture();
    let mut state = fixture.state(0, limits());
    for signer in [1, 2] {
        state
            .admit_vote(fixture.vote(signer, 0, VotePhase::Precommit, nil_value()))
            .unwrap();
    }
    assert_eq!(
        state.view_to_join([]),
        Ok(None),
        "two of four are no quorum"
    );

    state
        .admit_vote(fixture.vote(3, 0, VotePhase::Precommit, nil_value()))
        .unwrap();
    assert_eq!(state.view_to_join([]), Ok(Some(1)));

    state.join_view(1).unwrap();
    assert_eq!(state.view_to_join([]), Ok(None), "the new view is open");
}

#[test]
fn nil_prevotes_alone_leave_the_view_open() {
    let fixture = fixture();
    let mut state = fixture.state(0, limits());
    for signer in [1, 2, 3] {
        state
            .admit_vote(fixture.vote(signer, 0, VotePhase::Prevote, nil_value()))
            .unwrap();
    }

    assert_eq!(state.view_to_join([]), Ok(None));
}

#[test]
fn distant_view_progress_authentication_does_not_relax_vote_payload_retention() {
    let fixture = fixture();
    let state = fixture.state(0, limits());
    let vote = fixture.vote(1, 100, VotePhase::Precommit, nil_value());
    assert_eq!(
        state.validate_future_vote(&vote),
        Err(crate::RoundError::FutureView)
    );
    assert_eq!(state.validate_view_progress_vote(&vote), Ok(()));
    assert_eq!(state.view(), 0);
    assert_eq!(state.votes_at_view(), (0, 0));
}
