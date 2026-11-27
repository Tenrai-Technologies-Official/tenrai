use super::*;
use crate::pos::{
    HANDOFF_DESCRIPTOR_BYTES, HandoffDescriptor, INCOMING_HANDOFF_PROOF_PREFIX_BYTES,
    IncomingHandoffProof, IncomingHandoffProofCodecError, MAX_HANDOFF_CERTIFICATE_BYTES,
    MAX_HANDOFF_CERTIFICATE_SIGNERS,
};
use crate::{
    ActiveCommittee, ActiveValidator, Certificate, CertificateError, CertificateSignature,
    CommitteeLimits, VOTE_BODY_BYTES, Vote, VoteBody, VotePhase,
};
use tenrai_auth::{ML_DSA65_SIGNATURE_BYTES, ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::Hash384;

const CHAIN_ID: Hash384 = Hash384([1; 48]);
const PROTOCOL_VERSION: u16 = 7;

struct TestCommittee {
    committee: ActiveCommittee,
    keys: [MlDsa65KeygenSeed; 2],
}

fn committee(validator_marker: u8, key_marker: u8) -> TestCommittee {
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

fn handoff_proof() -> (IncomingHandoffProof, TestCommittee, TestCommittee) {
    let outgoing = committee(10, 20);
    let incoming = committee(30, 40);
    let descriptor = HandoffDescriptor::new(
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
    .unwrap();
    let body = VoteBody::new(
        CHAIN_ID,
        PROTOCOL_VERSION,
        descriptor.incoming_validator_set_id(),
        descriptor.first_incoming_height().unwrap(),
        0,
        VotePhase::Handoff,
        descriptor.digest(),
    );
    let votes = incoming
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
    let certificate = Certificate::from_votes(votes).unwrap();
    (
        IncomingHandoffProof::new(descriptor, certificate),
        outgoing,
        incoming,
    )
}

#[test]
fn ordinary_transition_has_one_canonical_encoding() {
    let encoded = CutTransitionProof::ordinary().encode().unwrap();

    assert_eq!(encoded, [0, 1, 0]);
    assert_eq!(
        CutTransitionProof::from_bytes(&encoded),
        Ok(CutTransitionProof::Ordinary)
    );

    let mut trailing = encoded.clone();
    trailing.push(0);
    assert_eq!(
        CutTransitionProof::from_bytes(&trailing),
        Err(CutTransitionProofError::NonCanonicalEncoding)
    );
}

#[test]
fn epoch_handoff_round_trips_with_the_exact_certificate() {
    let (proof, outgoing, incoming) = handoff_proof();
    let transition = CutTransitionProof::epoch_handoff(proof.clone());
    let encoded = transition.encode().unwrap();

    assert_eq!(&encoded[..2], &CUT_TRANSITION_PROOF_VERSION.to_be_bytes());
    assert_eq!(encoded[2], EPOCH_HANDOFF_TAG);
    assert!(encoded.len() <= MAX_CUT_TRANSITION_PROOF_BYTES);
    assert_eq!(CutTransitionProof::from_bytes(&encoded), Ok(transition));

    let proof_bytes = proof.encode().unwrap();
    assert_eq!(
        IncomingHandoffProof::from_bytes(&proof_bytes),
        Ok(proof.clone())
    );
    assert_eq!(
        proof.verify_committee_ids(&outgoing.committee, &incoming.committee),
        Ok(())
    );
}

#[test]
fn decoder_rejects_wrong_versions_tags_lengths_and_trailing_bytes() {
    for bytes in [vec![], vec![0], vec![0, 1], vec![0, 2, 0], vec![0, 1, 2]] {
        assert!(CutTransitionProof::from_bytes(&bytes).is_err());
    }

    let (proof, _, _) = handoff_proof();
    let mut encoded = CutTransitionProof::epoch_handoff(proof).encode().unwrap();
    encoded.push(0);
    assert_eq!(
        CutTransitionProof::from_bytes(&encoded),
        Err(CutTransitionProofError::Handoff(
            IncomingHandoffProofCodecError::NonCanonicalEncoding
        ))
    );

    let declared_length = CUT_TRANSITION_PROOF_HEADER_BYTES + HANDOFF_DESCRIPTOR_BYTES;
    let mut oversized = vec![0, 1, EPOCH_HANDOFF_TAG];
    oversized.extend_from_slice(&[1; HANDOFF_DESCRIPTOR_BYTES]);
    oversized.extend_from_slice(
        &u32::try_from(MAX_HANDOFF_CERTIFICATE_BYTES + 1)
            .unwrap()
            .to_be_bytes(),
    );
    assert_eq!(oversized.len(), declared_length + 4);
    assert_eq!(
        CutTransitionProof::from_bytes(&oversized),
        Err(CutTransitionProofError::Handoff(
            IncomingHandoffProofCodecError::CertificateTooLarge
        ))
    );
}

#[test]
fn handoff_codec_rejects_noncanonical_certificate_and_oversized_encoder_input() {
    let (proof, _, _) = handoff_proof();
    let mut malformed = proof.encode().unwrap();
    let second_signer =
        INCOMING_HANDOFF_PROOF_PREFIX_BYTES + VOTE_BODY_BYTES + 4 + 4 + ML_DSA65_SIGNATURE_BYTES;
    malformed[second_signer..second_signer + 4].copy_from_slice(&0_u32.to_be_bytes());
    assert_eq!(
        IncomingHandoffProof::from_bytes(&malformed),
        Err(IncomingHandoffProofCodecError::Certificate(
            CertificateError::SignerOrder
        ))
    );

    let descriptor = proof.descriptor();
    let signatures = (0..=MAX_HANDOFF_CERTIFICATE_SIGNERS)
        .map(|signer_index| CertificateSignature {
            signer_index,
            signature: [0; ML_DSA65_SIGNATURE_BYTES],
        })
        .collect();
    let certificate = Certificate::new(proof.certificate().body(), signatures).unwrap();
    let oversized = IncomingHandoffProof::new(descriptor, certificate);
    assert_eq!(
        oversized.encode(),
        Err(IncomingHandoffProofCodecError::CertificateTooLarge)
    );
}
