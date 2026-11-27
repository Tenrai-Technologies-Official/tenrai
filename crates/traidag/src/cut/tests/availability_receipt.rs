use super::*;
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::Hash384;

fn hash(byte: u8) -> Hash384 {
    Hash384([byte; 48])
}

fn limits() -> AvailabilityBatchLimits {
    AvailabilityBatchLimits {
        max_entries: 4,
        max_encoded_bytes: 4_096,
        max_logical_mass: 4_096,
        max_authorizations: 16,
    }
}

fn descriptor(
    block: u8,
    anchor_height: u64,
    registration_not_before: u64,
) -> AvailabilityDescriptor {
    let mut bytes = [0_u8; AVAILABILITY_DESCRIPTOR_BYTES];
    bytes[0..48].copy_from_slice(hash(block).as_bytes());
    bytes[48..96].copy_from_slice(hash(block.wrapping_add(20)).as_bytes());
    bytes[96..104].copy_from_slice(&anchor_height.to_be_bytes());
    bytes[104..152].copy_from_slice(hash(block.wrapping_add(40)).as_bytes());
    bytes[152..160].copy_from_slice(&registration_not_before.to_be_bytes());
    bytes[160..168].copy_from_slice(&100_u64.to_be_bytes());
    bytes[168..176].copy_from_slice(&200_u64.to_be_bytes());
    bytes[176..180].copy_from_slice(&1_u32.to_be_bytes());
    AvailabilityDescriptor::from_bytes(&bytes).unwrap()
}

fn context() -> AvailabilityOutcomeContext {
    AvailabilityOutcomeContext::new(
        hash(1),
        1,
        hash(2),
        10,
        hash(3),
        hash(4),
        hash(5),
        hash(6),
        11,
    )
}

fn committee() -> (ActiveCommittee, [MlDsa65KeygenSeed; 2]) {
    let first = MlDsa65KeygenSeed::from_bytes([7; 32]);
    let second = MlDsa65KeygenSeed::from_bytes([8; 32]);
    let committee = ActiveCommittee::new(
        hash(9),
        10,
        3,
        vec![
            ActiveValidator {
                validator_id: hash(10),
                consensus_public_key: first.public_key().to_bytes(),
                endpoint: crate::test_support::validator_endpoint(10),
                weight: 2,
            },
            ActiveValidator {
                validator_id: hash(11),
                consensus_public_key: second.public_key().to_bytes(),
                endpoint: crate::test_support::validator_endpoint(11),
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

fn vote_body(committee: &ActiveCommittee, outcome_id: Hash384) -> AvailabilityVoteBody {
    AvailabilityVoteBody::new(
        hash(1),
        1,
        hash(2),
        committee.validator_set_id(),
        10,
        hash(3),
        hash(4),
        11,
        2,
        AvailabilityVotePhase::Precommit,
        outcome_id,
    )
}

#[test]
fn outcome_sorts_and_round_trips_canonically() {
    let outcome = AvailabilityOutcome::new(
        context(),
        vec![descriptor(13, 8, 10), descriptor(12, 7, 9)],
        limits(),
    )
    .unwrap();

    assert_eq!(outcome.descriptors()[0], descriptor(12, 7, 9));
    assert_eq!(
        AvailabilityOutcome::from_bytes(&outcome.encode(), limits()),
        Ok(outcome.clone())
    );
    assert_ne!(outcome.id(), Hash384::ZERO);
}

#[test]
fn outcome_decoder_rejects_noncanonical_order_and_duplicates() {
    let first = descriptor(12, 7, 9);
    let second = descriptor(13, 8, 10);
    let canonical = AvailabilityOutcome::new(context(), vec![first, second], limits()).unwrap();
    let mut bytes = canonical.encode();
    let start = AVAILABILITY_OUTCOME_HEADER_BYTES + 4;
    let end = start + AVAILABILITY_DESCRIPTOR_BYTES;
    let next = end + AVAILABILITY_DESCRIPTOR_BYTES;
    let second_bytes = bytes[end..next].to_vec();
    let first_bytes = bytes[start..end].to_vec();
    bytes[start..end].copy_from_slice(&second_bytes);
    bytes[end..next].copy_from_slice(&first_bytes);
    assert_eq!(
        AvailabilityOutcome::from_bytes(&bytes, limits()),
        Err(AvailabilityOutcomeError::DescriptorOrder)
    );

    assert_eq!(
        AvailabilityOutcome::new(context(), vec![first, first], limits()),
        Err(AvailabilityOutcomeError::DuplicateBlock)
    );
}

#[test]
fn availability_vote_and_certificate_are_domain_separated_and_weighted() {
    let (committee, keys) = committee();
    let outcome =
        AvailabilityOutcome::new(context(), vec![descriptor(12, 7, 9)], limits()).unwrap();
    let body = vote_body(&committee, outcome.id());
    let first =
        AvailabilityVote::sign(body, 0, &keys[0], [12; ML_DSA65_SIGNING_RANDOMNESS_BYTES]).unwrap();
    let second =
        AvailabilityVote::sign(body, 1, &keys[1], [13; ML_DSA65_SIGNING_RANDOMNESS_BYTES]).unwrap();

    assert_eq!(
        AvailabilityVote::from_bytes(&first.encode()),
        Ok(first.clone())
    );
    assert_eq!(first.signer_index(), 0);
    assert_eq!(first.verify(&committee), Ok(()));
    let partial = AvailabilityCertificate::from_votes(vec![first.clone()]).unwrap();
    let certificate = AvailabilityCertificate::from_votes(vec![first, second]).unwrap();
    assert_eq!(
        AvailabilityCertificate::from_bytes(&certificate.encode(), 64),
        Ok(certificate.clone())
    );
    assert_eq!(certificate.verify_expected(&committee, body), Ok(()));
    assert_ne!(certificate.id(), partial.id());
    assert_ne!(certificate.id(), Hash384::ZERO);

    let wrong_target = AvailabilityVoteBody::new(
        hash(1),
        1,
        hash(2),
        committee.validator_set_id(),
        10,
        hash(3),
        hash(4),
        12,
        2,
        AvailabilityVotePhase::Precommit,
        outcome.id(),
    );
    assert_eq!(
        certificate.verify_expected(&committee, wrong_target),
        Err(AvailabilityCertificateError::UnexpectedVoteBody)
    );
}

#[test]
fn a_certificate_cannot_be_built_from_prevotes() {
    let (committee, keys) = committee();
    let body = AvailabilityVoteBody::new(
        hash(1),
        1,
        hash(2),
        committee.validator_set_id(),
        10,
        hash(3),
        hash(4),
        11,
        2,
        AvailabilityVotePhase::Prevote,
        hash(14),
    );
    let vote =
        AvailabilityVote::sign(body, 0, &keys[0], [15; ML_DSA65_SIGNING_RANDOMNESS_BYTES]).unwrap();
    assert_eq!(
        AvailabilityCertificate::from_votes(vec![vote]),
        Err(AvailabilityCertificateError::WrongPhase)
    );
    assert_ne!(availability_nil_value(), Hash384::ZERO);
}
