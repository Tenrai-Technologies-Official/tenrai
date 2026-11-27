use super::*;
use crate::chain::engine::tests::validator_endpoint;
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::Hash384;
use tenrai_traidag::{ActiveValidator, CommitteeLimits};

fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn fixture() -> (
    HandoffState,
    HandoffDescriptor,
    ActiveCommittee,
    [MlDsa65KeygenSeed; 4],
) {
    let seeds = [
        MlDsa65KeygenSeed::from_bytes([7; 32]),
        MlDsa65KeygenSeed::from_bytes([8; 32]),
        MlDsa65KeygenSeed::from_bytes([9; 32]),
        MlDsa65KeygenSeed::from_bytes([10; 32]),
    ];
    let incoming = ActiveCommittee::new(
        hash(1),
        1,
        4,
        seeds
            .iter()
            .enumerate()
            .map(|(index, seed)| ActiveValidator {
                validator_id: hash(u8::try_from(index).unwrap() + 2),
                consensus_public_key: *seed.public_key().as_bytes(),
                endpoint: validator_endpoint(u8::try_from(index).unwrap() + 2),
                weight: 1,
            })
            .collect(),
        CommitteeLimits {
            max_active_validators: 4,
            required_coverage_bps: 10_000,
        },
    )
    .unwrap();
    let descriptor = HandoffDescriptor::new(
        hash(1),
        1,
        0,
        1,
        0,
        hash(3),
        hash(4),
        hash(5),
        hash(6),
        incoming.validator_set_id(),
        hash(7),
    )
    .unwrap();
    (HandoffState::new(descriptor), descriptor, incoming, seeds)
}

fn vote(state: &HandoffState, signer_index: u32, seed: &MlDsa65KeygenSeed, marker: u8) -> Vote {
    Vote::sign(
        state.vote_body().unwrap(),
        signer_index,
        seed,
        [marker; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap()
}

#[test]
fn quorum_votes_form_the_handoff_certificate_without_a_leader_proposal() {
    let (mut state, descriptor, incoming, seeds) = fixture();
    assert_eq!(incoming.quorum_weight(), 3);

    // One member is left out: a quorum over the descriptor is enough.
    for signer_index in 1..=3 {
        let vote = vote(
            &state,
            signer_index,
            &seeds[usize::try_from(signer_index).unwrap()],
            u8::try_from(signer_index).unwrap() + 12,
        );
        state.admit_vote(vote, &incoming).unwrap();
    }

    let proof = state.certificate().expect("quorum handoff certificate");
    assert_eq!(proof.descriptor(), descriptor);
    assert_eq!(proof.verify(&incoming), Ok(()));
}

#[test]
fn a_verified_handoff_certificate_is_accepted_without_a_leader_proposal() {
    let (mut state, descriptor, incoming, seeds) = fixture();
    let votes = (1..=3)
        .map(|signer_index| {
            vote(
                &state,
                signer_index,
                &seeds[usize::try_from(signer_index).unwrap()],
                u8::try_from(signer_index).unwrap() + 16,
            )
        })
        .collect();
    let proof = IncomingHandoffProof::new(descriptor, Certificate::from_votes(votes).unwrap());

    state.admit_certificate(proof, &incoming).unwrap();
    assert!(state.certificate().is_some());
}

#[test]
fn valid_handoff_vote_retransmissions_do_not_equivocate() {
    let (mut state, _, incoming, seeds) = fixture();
    let first = vote(&state, 1, &seeds[1], 20);
    state.admit_vote(first.clone(), &incoming).unwrap();
    let retransmission = vote(&state, 1, &seeds[1], 21);
    assert_ne!(first.signature(), retransmission.signature());

    state.admit_vote(retransmission, &incoming).unwrap();
    assert!(state.has_vote(first.signer_index()));
    assert_eq!(state.votes.get(&first.signer_index()), Some(&first));
}

#[test]
fn equivalent_handoff_quorums_are_accepted_without_replacing_the_retained_proof() {
    let (mut state, descriptor, incoming, seeds) = fixture();
    let proof = |signers: &[u32], randomness: u8| {
        IncomingHandoffProof::new(
            descriptor,
            Certificate::from_votes(
                signers
                    .iter()
                    .map(|&index| {
                        vote(
                            &HandoffState::new(descriptor),
                            index,
                            &seeds[index as usize],
                            randomness,
                        )
                    })
                    .collect(),
            )
            .unwrap(),
        )
    };
    let first = proof(&[0, 1, 2], 22);
    state.admit_certificate(first.clone(), &incoming).unwrap();

    let other_subset = proof(&[1, 2, 3], 23);
    assert_ne!(first, other_subset);
    assert_eq!(
        tenrai_traidag::CutTransitionProof::epoch_handoff(first.clone()).transition_id(),
        tenrai_traidag::CutTransitionProof::epoch_handoff(other_subset.clone()).transition_id(),
    );
    state.admit_certificate(other_subset, &incoming).unwrap();
    let other_signatures = proof(&[0, 1, 2], 24);
    assert_ne!(first, other_signatures);
    state
        .admit_certificate(other_signatures, &incoming)
        .unwrap();

    assert_eq!(state.certificate(), Some(&first));
}

#[test]
fn an_existing_handoff_proof_does_not_bypass_verification_of_later_proofs() {
    let (mut state, descriptor, incoming, seeds) = fixture();
    let first = IncomingHandoffProof::new(
        descriptor,
        Certificate::from_votes(
            (0..3)
                .map(|index| vote(&state, index, &seeds[index as usize], 25))
                .collect(),
        )
        .unwrap(),
    );
    state.admit_certificate(first.clone(), &incoming).unwrap();

    let insufficient = IncomingHandoffProof::new(
        descriptor,
        Certificate::from_votes(vec![vote(&state, 3, &seeds[3], 26)]).unwrap(),
    );
    assert!(state.admit_certificate(insufficient, &incoming).is_err());
    let invalid_signature = IncomingHandoffProof::new(
        descriptor,
        Certificate::from_votes(
            (0..3)
                .map(|index| vote(&state, index, &seeds[3], 27))
                .collect(),
        )
        .unwrap(),
    );
    assert!(
        state
            .admit_certificate(invalid_signature, &incoming)
            .is_err()
    );
    let mut foreign_descriptor = first.encode().unwrap();
    foreign_descriptor[76] ^= 1;
    let foreign_descriptor = IncomingHandoffProof::from_bytes(&foreign_descriptor).unwrap();
    assert!(matches!(
        state.admit_certificate(foreign_descriptor, &incoming),
        Err(HandoffLaneError::DescriptorMismatch),
    ));
    assert_eq!(state.certificate(), Some(&first));
}
