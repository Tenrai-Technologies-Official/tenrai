use super::*;
use crate::p2p::host::OwnVoteRound;
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    ActiveCommittee, ActiveValidator, Certificate, CommitteeLimits, HandoffDescriptor,
    IncomingHandoffProof, RoundContext, Vote, VoteBody, VotePhase,
};

fn seed(index: u32) -> MlDsa65KeygenSeed {
    MlDsa65KeygenSeed::from_bytes([51 + index as u8; 32])
}

#[test]
fn authorized_peer_without_own_handoff_vote_answers_only_verified_matching_requester() {
    let committee = ActiveCommittee::new(
        Hash384([1; 48]),
        2,
        100,
        [40_u128, 30, 30]
            .into_iter()
            .enumerate()
            .map(|(index, weight)| ActiveValidator {
                validator_id: Hash384([index as u8 + 1; 48]),
                consensus_public_key: seed(index as u32).public_key().to_bytes(),
                endpoint: crate::chain::engine::tests::validator_endpoint(index as u8 + 1),
                weight,
            })
            .collect(),
        CommitteeLimits {
            max_active_validators: 3,
            required_coverage_bps: 10_000,
        },
    )
    .unwrap();
    let authority = ValidatorOverlayAuthority::from_committee(&committee).unwrap();
    let descriptor = HandoffDescriptor::new(
        Hash384([1; 48]),
        2,
        0,
        1,
        40,
        Hash384([2; 48]),
        Hash384([3; 48]),
        Hash384([4; 48]),
        Hash384([5; 48]),
        committee.validator_set_id(),
        Hash384([6; 48]),
    )
    .unwrap();
    let body = VoteBody::new(
        Hash384([1; 48]),
        2,
        committee.validator_set_id(),
        41,
        0,
        VotePhase::Handoff,
        descriptor.digest(),
    );
    let signed = |index| {
        Vote::sign(
            body,
            index,
            &seed(index),
            [61; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap()
    };
    // B30 accepted A40+C30's certificate before B ever signed. C then leaves; A returns
    // without the certificate. B must answer A using its durable certificate, not own HV.
    let proof = IncomingHandoffProof::new(
        descriptor,
        Certificate::from_votes(vec![signed(0), signed(2)]).unwrap(),
    );
    proof.verify(&committee).unwrap();
    let message = ConsensusMessage::HandoffCertificate(proof);
    let held = OwnReplayItem {
        id: message.id().unwrap(),
        bytes: message.encoded_len().unwrap(),
        message: Arc::new(message),
    };
    let mut snapshot = OwnVoteSnapshot {
        round: OwnVoteRound {
            context: RoundContext::new(Hash384([1; 48]), 2, 41),
            validator_set: committee.validator_set_id(),
            view: 12,
            signer: 1,
        },
        needs_handoff: false,
        votes: [None, None, None],
        handoff: Some(held),
    };
    let request = ConsensusMessage::HandoffVote(signed(0));
    let peer = authority.peer_of(0).unwrap();
    let reply = matching_handoff_reply(&snapshot, &authority, peer, &request).unwrap();
    assert!(Arc::ptr_eq(
        &reply.message,
        &snapshot.handoff.as_ref().unwrap().message
    ));
    assert!(
        matching_handoff_reply(
            &snapshot,
            &authority,
            authority.peer_of(2).unwrap(),
            &request
        )
        .is_some()
    );
    assert!(matching_handoff_reply(&snapshot, &authority, PeerId::random(), &request).is_none());
    let forged = ConsensusMessage::HandoffVote(
        Vote::sign(body, 0, &seed(2), [61; ML_DSA65_SIGNING_RANDOMNESS_BYTES]).unwrap(),
    );
    assert!(matching_handoff_reply(&snapshot, &authority, peer, &forged).is_none());
    let wrong_body = VoteBody::new(
        Hash384([1; 48]),
        2,
        committee.validator_set_id(),
        42,
        0,
        VotePhase::Handoff,
        descriptor.digest(),
    );
    let wrong = ConsensusMessage::HandoffVote(
        Vote::sign(
            wrong_body,
            0,
            &seed(0),
            [61; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap(),
    );
    assert!(matching_handoff_reply(&snapshot, &authority, peer, &wrong).is_none());
    snapshot.needs_handoff = true;
    assert!(matching_handoff_reply(&snapshot, &authority, peer, &request).is_none());
}
