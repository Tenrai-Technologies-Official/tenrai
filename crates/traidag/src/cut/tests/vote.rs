use super::*;
use crate::{ActiveValidator, CommitteeLimits};

fn committee(seed: [u8; 32]) -> (ActiveCommittee, MlDsa65KeygenSeed) {
    let key = MlDsa65KeygenSeed::from_bytes(seed);
    let committee = ActiveCommittee::new(
        Hash384([3; 48]),
        1,
        1,
        vec![ActiveValidator {
            validator_id: Hash384([4; 48]),
            consensus_public_key: key.public_key().to_bytes(),
            endpoint: crate::test_support::validator_endpoint(4),
            weight: 1,
        }],
        CommitteeLimits {
            max_active_validators: 64,
            required_coverage_bps: 10_000,
        },
    )
    .unwrap();
    (committee, key)
}

#[test]
fn vote_encoding_and_signature_are_fixed() {
    let (committee, key) = committee([5; 32]);
    let body = VoteBody::new(
        Hash384([1; 48]),
        1,
        committee.validator_set_id(),
        2,
        3,
        VotePhase::Precommit,
        Hash384([6; 48]),
    );
    let vote = Vote::sign(body, 0, &key, [7; ML_DSA65_SIGNING_RANDOMNESS_BYTES]).unwrap();

    assert_eq!(vote.encode().len(), VOTE_BYTES);
    assert_eq!(Vote::from_bytes(&vote.encode()), Ok(vote.clone()));
    assert_eq!(vote.verify(&committee), Ok(()));
}

#[test]
fn nil_is_not_the_zero_digest() {
    assert_ne!(nil_value(), Hash384::ZERO);
}
