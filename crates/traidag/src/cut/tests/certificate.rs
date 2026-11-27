use super::*;
use crate::{ActiveValidator, CommitteeLimits, Vote, VotePhase};
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::Hash384;

fn committee() -> (ActiveCommittee, [MlDsa65KeygenSeed; 2]) {
    let first = MlDsa65KeygenSeed::from_bytes([1; 32]);
    let second = MlDsa65KeygenSeed::from_bytes([2; 32]);
    let committee = ActiveCommittee::new(
        Hash384([3; 48]),
        1,
        3,
        vec![
            ActiveValidator {
                validator_id: Hash384([4; 48]),
                consensus_public_key: first.public_key().to_bytes(),
                endpoint: crate::test_support::validator_endpoint(4),
                weight: 2,
            },
            ActiveValidator {
                validator_id: Hash384([5; 48]),
                consensus_public_key: second.public_key().to_bytes(),
                endpoint: crate::test_support::validator_endpoint(5),
                weight: 1,
            },
        ],
        CommitteeLimits {
            max_active_validators: 64,
            required_coverage_bps: 10_000,
        },
    )
    .unwrap();
    (committee, [first, second])
}

#[test]
fn certificate_requires_quorum_and_canonical_signers() {
    let (committee, keys) = committee();
    let body = VoteBody::new(
        Hash384([6; 48]),
        1,
        committee.validator_set_id(),
        7,
        8,
        VotePhase::Precommit,
        Hash384([9; 48]),
    );
    let first = Vote::sign(body, 0, &keys[0], [10; ML_DSA65_SIGNING_RANDOMNESS_BYTES]).unwrap();
    let second = Vote::sign(body, 1, &keys[1], [11; ML_DSA65_SIGNING_RANDOMNESS_BYTES]).unwrap();

    assert_eq!(
        Certificate::from_votes(vec![first.clone()])
            .unwrap()
            .verify(&committee),
        Err(CertificateError::InsufficientWeight)
    );
    let certificate = Certificate::from_votes(vec![first, second]).unwrap();
    assert_eq!(certificate.verify(&committee), Ok(()));
    assert_eq!(certificate.verify_expected(&committee, body), Ok(()));
    let wrong_height = VoteBody::new(
        Hash384([6; 48]),
        1,
        committee.validator_set_id(),
        9,
        8,
        VotePhase::Precommit,
        Hash384([9; 48]),
    );
    assert_eq!(
        certificate.verify_expected(&committee, wrong_height),
        Err(CertificateError::UnexpectedVoteBody)
    );
    assert_eq!(
        Certificate::from_bytes(&certificate.encode(), 2),
        Ok(certificate)
    );
    assert_eq!(
        Certificate::from_votes(Vec::new()),
        Err(CertificateError::Empty)
    );
}

#[test]
fn certificates_check_quorum_capacity_before_signatures() {
    let (committee, _) = committee();
    let body = VoteBody::new(
        Hash384([3; 48]),
        1,
        committee.validator_set_id(),
        7,
        8,
        VotePhase::Precommit,
        Hash384([9; 48]),
    );
    let certificate = Certificate::new(
        body,
        vec![CertificateSignature {
            signer_index: 0,
            signature: [0; 3_309],
        }],
    )
    .unwrap();
    assert_eq!(
        certificate.verify(&committee),
        Err(CertificateError::InsufficientWeight)
    );
    assert_eq!(
        certificate.verify_signers(&committee, body),
        Err(CertificateError::Signature)
    );
}
