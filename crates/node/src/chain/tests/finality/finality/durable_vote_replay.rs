use super::*;

#[test]
fn retry_after_full_publish_queue_uses_the_first_durable_vote_envelope() {
    let path = directory("finality-first-durable-vote-retry");
    let mut actor = actor(test_engine(&path));
    actor.round.as_mut().unwrap().on_proposal_timeout().unwrap();
    let Some(RoundAction::SignVote { signer_index, body }) =
        actor.round.as_mut().unwrap().next_action().unwrap()
    else {
        panic!("proposal timeout did not authorize the initial nil prevote");
    };
    let placeholder = ConsensusMessage::Vote(
        Vote::sign(
            body,
            signer_index,
            &actor.seat.seed,
            [3; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap(),
    );
    for _ in 0..MAX_PENDING_OUTBOUND {
        actor.pending_outbound.push_back(placeholder.clone());
    }
    assert!(matches!(
        actor.sign_vote(signer_index, body),
        Err(FinalityError::OutboundQueueFull)
    ));
    assert!(!actor.round().has_local_vote(VotePhase::Prevote));
    let chain = actor.chain().unwrap();
    let before = chain
        .store()
        .validator_outbound_for_height_all(body.height())
        .unwrap();
    let first = before
        .iter()
        .find(|entry| entry.message().class() == ValidatorOutboundClass::Vote)
        .unwrap()
        .message()
        .payload()
        .to_vec();
    actor.pending_outbound.clear();
    actor.sign_vote(signer_index, body).unwrap();
    assert!(actor.round().has_local_vote(VotePhase::Prevote));
    assert_eq!(actor.pending_outbound.len(), 1);
    assert_eq!(
        actor.pending_outbound.front().unwrap().encode().unwrap(),
        first
    );
    let after = chain
        .store()
        .validator_outbound_for_height_all(body.height())
        .unwrap();
    assert_eq!(
        after, before,
        "a retry must neither change the signature nor append a journal record"
    );
}
