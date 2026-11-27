use super::*;
use tenrai_auth::{
    ML_DSA65_KEYGEN_SEED_BYTES, ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed,
};
use tenrai_traidag::{Certificate, HandoffDescriptor, IncomingHandoffProof, Vote, VoteBody};

fn round(view: u64) -> OwnVoteRound {
    OwnVoteRound {
        context: RoundContext::new(Hash384([1; 48]), 2, 41),
        validator_set: Hash384([2; 48]),
        view,
        signer: 0,
    }
}

fn vote(round: OwnVoteRound, phase: VotePhase, randomness: u8) -> ConsensusMessage {
    let body = VoteBody::new(
        round.context.chain_id(),
        round.context.protocol_version(),
        round.validator_set,
        round.context.height(),
        if phase == VotePhase::Handoff {
            0
        } else {
            round.view
        },
        phase,
        Hash384::ZERO,
    );
    let signed = Vote::sign(
        body,
        round.signer,
        &MlDsa65KeygenSeed::from_bytes([11; ML_DSA65_KEYGEN_SEED_BYTES]),
        [randomness; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    if phase == VotePhase::Handoff {
        ConsensusMessage::HandoffVote(signed)
    } else {
        ConsensusMessage::Vote(signed)
    }
}

fn handoff(round: OwnVoteRound) -> ConsensusMessage {
    let descriptor = HandoffDescriptor::new(
        round.context.chain_id(),
        round.context.protocol_version(),
        0,
        1,
        40,
        Hash384([3; 48]),
        Hash384([4; 48]),
        Hash384([5; 48]),
        Hash384([6; 48]),
        round.validator_set,
        Hash384([7; 48]),
    )
    .unwrap();
    let body = VoteBody::new(
        round.context.chain_id(),
        round.context.protocol_version(),
        round.validator_set,
        41,
        0,
        VotePhase::Handoff,
        descriptor.digest(),
    );
    let signed = Vote::sign(
        body,
        0,
        &MlDsa65KeygenSeed::from_bytes([11; ML_DSA65_KEYGEN_SEED_BYTES]),
        [19; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    ConsensusMessage::HandoffCertificate(IncomingHandoffProof::new(
        descriptor,
        Certificate::from_votes(vec![signed]).unwrap(),
    ))
}

#[test]
fn exact_slots_survive_long_outages_and_same_height_view_changes_keep_handoff() {
    let mut cache = OwnVoteReplay::default();
    cache.follow(Some(round(0)), true);
    let pv = vote(round(0), VotePhase::Prevote, 1);
    let pc = vote(round(0), VotePhase::Precommit, 2);
    let hv = vote(round(0), VotePhase::Handoff, 3);
    let hc = handoff(round(0));
    for message in [&pv, &pc, &hv, &hc] {
        cache.pin(message.clone()).unwrap();
    }
    let before = cache.snapshot().unwrap();
    for _ in 0..10_000 {
        cache.follow(Some(round(0)), true);
        cache.pin(pv.clone()).unwrap();
        let after = cache.snapshot().unwrap();
        assert!(Arc::ptr_eq(
            &before.votes[0].as_ref().unwrap().message,
            &after.votes[0].as_ref().unwrap().message
        ));
        assert_eq!(after.votes.iter().flatten().count(), 3);
    }
    cache.follow(Some(round(901)), false);
    let after = cache.snapshot().unwrap();
    assert!(after.votes[0].is_none() && after.votes[1].is_none());
    assert_eq!(after.votes[2].as_ref().unwrap().message.as_ref(), &hv);
    assert_eq!(after.handoff.as_ref().unwrap().message.as_ref(), &hc);
    assert!(!after.needs_handoff);
    let mut successor = round(0);
    successor.context = RoundContext::new(successor.context.chain_id(), 2, 42);
    cache.follow(Some(successor), false);
    let after = cache.snapshot().unwrap();
    assert!(after.votes.iter().all(Option::is_none) && after.handoff.is_none());
}

#[test]
fn retry_requires_first_durable_signature_and_wrong_context_does_not_enter_cache() {
    let mut cache = OwnVoteReplay::default();
    cache.follow(Some(round(0)), false);
    let first = vote(round(0), VotePhase::Prevote, 1);
    cache.pin(first.clone()).unwrap();
    assert!(cache.pin(vote(round(0), VotePhase::Prevote, 2)).is_err());
    let mut other = round(0);
    other.signer = 1;
    cache.pin(vote(other, VotePhase::Precommit, 1)).unwrap();
    assert!(cache.snapshot().unwrap().votes[1].is_none());
    assert_eq!(
        cache.snapshot().unwrap().votes[0]
            .as_ref()
            .unwrap()
            .message
            .as_ref(),
        &first
    );
    other = round(0);
    other.validator_set = Hash384([99; 48]);
    cache.follow(Some(other), false);
    assert!(cache.snapshot().unwrap().votes.iter().all(Option::is_none));
    cache.follow(None, false);
    assert!(cache.snapshot().is_none());
}

#[test]
fn an_authorized_member_without_own_handoff_vote_keeps_the_certificate() {
    let mut cache = OwnVoteReplay::default();
    cache.follow(Some(round(0)), false);
    let hc = handoff(round(0));
    cache.pin(hc.clone()).unwrap();
    let snapshot = cache.snapshot().unwrap();
    assert!(snapshot.votes[2].is_none());
    assert_eq!(snapshot.handoff.unwrap().message.as_ref(), &hc);
}
