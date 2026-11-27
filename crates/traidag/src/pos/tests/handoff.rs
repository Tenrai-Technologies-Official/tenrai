use super::*;
use crate::{ActiveValidator, Certificate, CertificateError, CommitteeLimits, Vote};
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};

const CHAIN_ID: Hash384 = Hash384([1; 48]);
const PROTOCOL_VERSION: u16 = 7;

struct TestCommittee {
    committee: ActiveCommittee,
    keys: [MlDsa65KeygenSeed; 2],
}

fn test_committee(validator_marker: u8, key_marker: u8) -> TestCommittee {
    let first = MlDsa65KeygenSeed::from_bytes([key_marker; 32]);
    let second = MlDsa65KeygenSeed::from_bytes([key_marker + 1; 32]);
    let committee = ActiveCommittee::new(
        CHAIN_ID,
        PROTOCOL_VERSION,
        3,
        vec![
            ActiveValidator {
                validator_id: Hash384([validator_marker; 48]),
                consensus_public_key: first.public_key().to_bytes(),
                endpoint: crate::test_support::validator_endpoint(key_marker),
                weight: 2,
            },
            ActiveValidator {
                validator_id: Hash384([validator_marker + 1; 48]),
                consensus_public_key: second.public_key().to_bytes(),
                endpoint: crate::test_support::validator_endpoint(key_marker + 1),
                weight: 1,
            },
        ],
        CommitteeLimits {
            max_active_validators: 2,
            required_coverage_bps: 10_000,
        },
    )
    .unwrap();
    TestCommittee {
        committee,
        keys: [first, second],
    }
}

fn descriptor(outgoing: &TestCommittee, incoming: &TestCommittee) -> HandoffDescriptor {
    HandoffDescriptor::new(
        CHAIN_ID,
        PROTOCOL_VERSION,
        4,
        5,
        99,
        Hash384([2; 48]),
        Hash384([3; 48]),
        Hash384([4; 48]),
        outgoing.committee.validator_set_id(),
        incoming.committee.validator_set_id(),
        Hash384([5; 48]),
    )
    .unwrap()
}

fn certificate(
    signers: &TestCommittee,
    validator_set_id: Hash384,
    height: u64,
    view: u64,
    phase: VotePhase,
    digest: Hash384,
) -> Certificate {
    let body = VoteBody::new(
        CHAIN_ID,
        PROTOCOL_VERSION,
        validator_set_id,
        height,
        view,
        phase,
        digest,
    );
    let votes = signers
        .keys
        .iter()
        .enumerate()
        .map(|(index, key)| {
            Vote::sign(
                body,
                u32::try_from(index).unwrap(),
                key,
                [u8::try_from(index + 10).unwrap(); ML_DSA65_SIGNING_RANDOMNESS_BYTES],
            )
            .unwrap()
        })
        .collect();
    Certificate::from_votes(votes).unwrap()
}

fn handoff_certificate(descriptor: HandoffDescriptor, incoming: &TestCommittee) -> Certificate {
    certificate(
        incoming,
        descriptor.incoming_validator_set_id(),
        descriptor.first_incoming_height().unwrap(),
        0,
        VotePhase::Handoff,
        descriptor.digest(),
    )
}

#[test]
fn handoff_and_transition_ids_match_fixed_vectors() {
    let outgoing = test_committee(10, 20);
    let incoming = test_committee(30, 40);
    let descriptor = descriptor(&outgoing, &incoming);
    let bytes = descriptor.encode();

    assert_eq!(bytes.len(), HANDOFF_DESCRIPTOR_BYTES);
    assert_eq!(HandoffDescriptor::from_bytes(&bytes), Ok(descriptor));
    assert_eq!(descriptor.first_incoming_height(), Ok(100));
    assert_eq!(
        descriptor.digest().to_hex(),
        "13d7c136b3d83a611469ed0638bb05aae72138088b8410681ffe6f048409defbc038198390396c4c0ca4fee3a1bc9ef9"
    );
    assert_eq!(
        descriptor.transition_id().to_hex(),
        "a2ac309ff060b414c7cf4a58472c6c92fba2449d1e5a4d83f118f1ddd8f234e4cbbf4612d332f2cdaa5ae69b96732a4d"
    );
}

#[test]
fn descriptor_digest_binds_each_consensus_fact() {
    let outgoing = test_committee(10, 20);
    let incoming = test_committee(30, 40);
    let descriptor = descriptor(&outgoing, &incoming);
    let bytes = descriptor.encode();

    for offset in [2, 50, 68, 76, 124, 172, 220, 268, 316] {
        let mut changed = bytes;
        changed[offset] ^= 1;
        let decoded = HandoffDescriptor::from_bytes(&changed).unwrap();
        assert_ne!(decoded.digest(), descriptor.digest());
        assert_ne!(decoded.transition_id(), descriptor.transition_id());
    }

    let next_epoch = HandoffDescriptor::new(
        descriptor.chain_id(),
        descriptor.protocol_version(),
        descriptor.outgoing_epoch() + 1,
        descriptor.incoming_epoch() + 1,
        descriptor.last_old_height(),
        descriptor.last_old_cut_id(),
        descriptor.queue_root(),
        descriptor.availability_queue_root(),
        descriptor.outgoing_validator_set_id(),
        descriptor.incoming_validator_set_id(),
        descriptor.incoming_params_hash(),
    )
    .unwrap();
    assert_ne!(next_epoch.digest(), descriptor.digest());
}

#[test]
fn descriptor_rejects_noncanonical_or_incomplete_fields() {
    let outgoing = test_committee(10, 20);
    let incoming = test_committee(30, 40);
    let descriptor = descriptor(&outgoing, &incoming);
    let bytes = descriptor.encode();

    let cases = [
        (2, HandoffDescriptorError::ZeroChainId),
        (50, HandoffDescriptorError::ZeroProtocolVersion),
        (76, HandoffDescriptorError::ZeroLastOldCutId),
        (124, HandoffDescriptorError::ZeroQueueRoot),
        (172, HandoffDescriptorError::ZeroAvailabilityQueueRoot),
        (220, HandoffDescriptorError::ZeroOutgoingValidatorSet),
        (268, HandoffDescriptorError::ZeroIncomingValidatorSet),
        (316, HandoffDescriptorError::ZeroIncomingParameters),
    ];
    for (offset, expected) in cases {
        let mut changed = bytes;
        changed[offset..offset + if offset == 50 { 2 } else { 48 }].fill(0);
        assert_eq!(HandoffDescriptor::from_bytes(&changed), Err(expected));
    }

    let mut wrong_epoch = bytes;
    wrong_epoch[60..68].copy_from_slice(&6_u64.to_be_bytes());
    assert_eq!(
        HandoffDescriptor::from_bytes(&wrong_epoch),
        Err(HandoffDescriptorError::EpochOrder)
    );

    let mut overflowing_epoch = bytes;
    overflowing_epoch[52..60].copy_from_slice(&u64::MAX.to_be_bytes());
    assert_eq!(
        HandoffDescriptor::from_bytes(&overflowing_epoch),
        Err(HandoffDescriptorError::EpochOverflow)
    );

    let mut overflowing_height = bytes;
    overflowing_height[68..76].copy_from_slice(&u64::MAX.to_be_bytes());
    assert_eq!(
        HandoffDescriptor::from_bytes(&overflowing_height),
        Err(HandoffDescriptorError::HeightOverflow)
    );

    let mut wrong_version = bytes;
    wrong_version[1] = 2;
    assert_eq!(
        HandoffDescriptor::from_bytes(&wrong_version),
        Err(HandoffDescriptorError::UnsupportedVersion)
    );
    assert_eq!(
        HandoffDescriptor::from_bytes(&bytes[..HANDOFF_DESCRIPTOR_BYTES - 1]),
        Err(HandoffDescriptorError::WrongLength)
    );
}

#[test]
fn incoming_quorum_authenticates_the_exact_handoff() {
    let outgoing = test_committee(10, 20);
    let incoming = test_committee(30, 40);
    let descriptor = descriptor(&outgoing, &incoming);
    let proof = IncomingHandoffProof::new(descriptor, handoff_certificate(descriptor, &incoming));

    assert_eq!(proof.verify(&incoming.committee), Ok(()));
    assert_eq!(
        proof.verify_committee_ids(&outgoing.committee, &incoming.committee),
        Ok(())
    );
}

#[test]
fn proof_rejects_old_set_and_wrong_vote_contexts() {
    let outgoing = test_committee(10, 20);
    let incoming = test_committee(30, 40);
    let descriptor = descriptor(&outgoing, &incoming);
    let expected_height = descriptor.first_incoming_height().unwrap();

    for (height, view, phase, digest) in [
        (expected_height, 1, VotePhase::Handoff, descriptor.digest()),
        (
            expected_height + 1,
            0,
            VotePhase::Handoff,
            descriptor.digest(),
        ),
        (
            expected_height,
            0,
            VotePhase::Precommit,
            descriptor.digest(),
        ),
        (expected_height, 0, VotePhase::Handoff, Hash384([90; 48])),
    ] {
        let proof = IncomingHandoffProof::new(
            descriptor,
            certificate(
                &incoming,
                descriptor.incoming_validator_set_id(),
                height,
                view,
                phase,
                digest,
            ),
        );
        assert_eq!(
            proof.verify(&incoming.committee),
            Err(IncomingHandoffError::Certificate(
                CertificateError::UnexpectedVoteBody
            ))
        );
    }

    let old_body = certificate(
        &outgoing,
        descriptor.outgoing_validator_set_id(),
        expected_height,
        0,
        VotePhase::Handoff,
        descriptor.digest(),
    );
    assert_eq!(
        IncomingHandoffProof::new(descriptor, old_body).verify(&incoming.committee),
        Err(IncomingHandoffError::Certificate(
            CertificateError::UnexpectedVoteBody
        ))
    );

    let old_keys_with_expected_body = certificate(
        &outgoing,
        descriptor.incoming_validator_set_id(),
        expected_height,
        0,
        VotePhase::Handoff,
        descriptor.digest(),
    );
    assert_eq!(
        IncomingHandoffProof::new(descriptor, old_keys_with_expected_body)
            .verify(&incoming.committee),
        Err(IncomingHandoffError::Certificate(
            CertificateError::Signature
        ))
    );
}

#[test]
fn proof_checks_the_declared_incoming_and_outgoing_committee_ids() {
    let outgoing = test_committee(10, 20);
    let incoming = test_committee(30, 40);
    let another_outgoing = test_committee(50, 60);
    let descriptor = descriptor(&outgoing, &incoming);
    let proof = IncomingHandoffProof::new(descriptor, handoff_certificate(descriptor, &incoming));

    assert_eq!(
        proof.verify_committee_ids(&another_outgoing.committee, &incoming.committee),
        Err(IncomingHandoffError::OutgoingCommittee)
    );

    let swapped = HandoffDescriptor::new(
        descriptor.chain_id(),
        descriptor.protocol_version(),
        descriptor.outgoing_epoch(),
        descriptor.incoming_epoch(),
        descriptor.last_old_height(),
        descriptor.last_old_cut_id(),
        descriptor.queue_root(),
        descriptor.availability_queue_root(),
        descriptor.incoming_validator_set_id(),
        descriptor.outgoing_validator_set_id(),
        descriptor.incoming_params_hash(),
    )
    .unwrap();
    let swapped_proof = IncomingHandoffProof::new(
        swapped,
        certificate(
            &outgoing,
            swapped.incoming_validator_set_id(),
            swapped.first_incoming_height().unwrap(),
            0,
            VotePhase::Handoff,
            swapped.digest(),
        ),
    );
    assert_eq!(
        swapped_proof.verify(&incoming.committee),
        Err(IncomingHandoffError::IncomingCommittee)
    );
}

#[test]
fn proof_does_not_accept_an_incomplete_or_malformed_certificate() {
    let outgoing = test_committee(10, 20);
    let incoming = test_committee(30, 40);
    let descriptor = descriptor(&outgoing, &incoming);
    let body = VoteBody::new(
        CHAIN_ID,
        PROTOCOL_VERSION,
        descriptor.incoming_validator_set_id(),
        descriptor.first_incoming_height().unwrap(),
        0,
        VotePhase::Handoff,
        descriptor.digest(),
    );
    let one_vote = Vote::sign(
        body,
        0,
        &incoming.keys[0],
        [7; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    let incomplete = Certificate::from_votes(vec![one_vote]).unwrap();
    assert_eq!(
        IncomingHandoffProof::new(descriptor, incomplete).verify(&incoming.committee),
        Err(IncomingHandoffError::Certificate(
            CertificateError::InsufficientWeight
        ))
    );

    let mut malformed = handoff_certificate(descriptor, &incoming).encode();
    let second_index = crate::VOTE_BODY_BYTES + 4 + 4 + 3_309;
    malformed[second_index..second_index + 4].copy_from_slice(&0_u32.to_be_bytes());
    assert_eq!(
        Certificate::from_bytes(&malformed, 2),
        Err(CertificateError::SignerOrder)
    );
}
