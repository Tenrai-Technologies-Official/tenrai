//! The fixtures of this module build other statements, for which that proof must not verify.

use super::super::verification::{
    Tsp2ProofVerificationError, Tsp2VerifiedProofCache, artifact_resource_usage,
};
use super::*;
use crate::tsp2::{
    envelope::{TSP2_ARTIFACT_FRAME_FIXED_BYTES, TSP2_ARTIFACT_FRAME_VERSION, Tsp2ArtifactFrame},
    verifier_input::Tsp2VerifierInstance,
};
use tenrai_tsp2_verifier::{
    Tsp2Circuit, Tsp2Verifier, Tsp2VerifyError, VERIFIER_SCRATCH_BYTES, VERIFIER_WORK_UNITS,
};

pub(super) const PROOF: &[u8] =
    include_bytes!("../../../../../tsp2/verifier/tests/vectors/q1/transfer-proof.bin");
const STATEMENT: &[u8] =
    include_bytes!("../../../../../tsp2/verifier/tests/vectors/q1/transfer-statement.bin");
const CAPSULES: &[u8] =
    include_bytes!("../../../../../tsp2/verifier/tests/vectors/q1/transfer-capsules.bin");
const DIGEST_HEX: &str =
    include_str!("../../../../../tsp2/verifier/tests/vectors/q1/transfer-statement-digest.hex");

/// The proof-byte cap of the frames here; the schedules set their own limits.
pub(super) const FRAME_PROOF_BYTES: u64 = 2 << 20;

pub(super) fn verifier() -> Tsp2Verifier {
    Tsp2Verifier::pinned(tenrai_tsp2_verifier::Tsp2Circuit::Transfer)
        .expect("the release carries its pinned key")
}

fn laboratory_digest() -> Hash384 {
    Hash384::from_hex(DIGEST_HEX.trim()).expect("the vector digest is hexadecimal")
}

fn laboratory_frame(proof: &[u8]) -> Tsp2ArtifactFrame {
    let mut bytes = TSP2_ARTIFACT_FRAME_VERSION.to_be_bytes().to_vec();
    bytes.extend_from_slice(STATEMENT);
    bytes.extend_from_slice(CAPSULES);
    bytes.extend_from_slice(&u32::try_from(proof.len()).unwrap().to_be_bytes());
    bytes.extend_from_slice(proof);
    Tsp2ArtifactFrame::from_canonical_bytes(&bytes, FRAME_PROOF_BYTES)
        .expect("the laboratory artifact parses")
}

fn with_flipped_byte(position: usize) -> Vec<u8> {
    let mut proof = PROOF.to_vec();
    proof[position] ^= 0x10;
    proof
}

/// A schedule a Q1 artifact fits, with `proof_bytes` as its proof limit.
pub(super) fn q1_schedule(proof_bytes: u64) -> Tsp2ResourceSchedule {
    let notes = u64::try_from(TSP2_PRIVATE_TRANSFER_OUTPUT_COUNT).unwrap();
    let transfer = Tsp2ResourceUsage::new(
        FRAME_PROOF_BYTES + 8_192,
        proof_bytes,
        VERIFIER_WORK_UNITS,
        VERIFIER_SCRATCH_BYTES,
        FRAME_PROOF_BYTES + 8_192,
        notes,
        u64::try_from(TSP2_PRIVATE_TRANSFER_NULLIFIER_COUNT).unwrap(),
        notes * TSP2_DURABLE_RECOVERY_BYTES_PER_NOTE,
    );
    Tsp2ResourceSchedule::new(
        TSP2_RESOURCE_SCHEDULE_VERSION,
        transfer,
        scaled_usage(transfer, 8),
        1,
        Tsp2MassRules::new(1, 1, 1, 1, 1, 1, 1, 1).unwrap(),
        1,
    )
    .unwrap()
}

/// A locally authenticated instance and an artifact of its statement carrying `proof`.
fn case(
    nonce_marker: u8,
    schedule: Tsp2ResourceSchedule,
    proof: &[u8],
) -> (Tsp2VerifierInstance, Tsp2ArtifactFrame) {
    case_spending(nonce_marker, [0x46, 0x47], schedule, proof)
}

/// [`case`] spending the two notes whose nullifiers `spent` names, in ascending order.
pub(super) fn case_spending(
    nonce_marker: u8,
    spent: [u8; 2],
    schedule: Tsp2ResourceSchedule,
    proof: &[u8],
) -> (Tsp2VerifierInstance, Tsp2ArtifactFrame) {
    let fixture = fixture();
    let (relation, capsules) = relation_with_capsules_for_schedule(
        fixture.context,
        fixture.suite_binding,
        nonce_marker,
        spent.map(nullifier),
        [40_000, 51_274],
        schedule,
    );
    let frame = Tsp2ArtifactFrame::new(
        relation.statement(),
        capsules,
        proof.to_vec(),
        FRAME_PROOF_BYTES,
    )
    .expect("the fixture artifact frames");
    let instance = Tsp2VerifierInstance::new(relation, fixture.record, schedule)
        .expect("the fixture relation is an instance at its predecessor");
    (instance, frame)
}

#[test]
fn the_laboratory_artifact_verifies_through_the_node_parser() {
    let frame = laboratory_frame(PROOF);
    assert_eq!(
        frame.statement().digest(),
        laboratory_digest(),
        "the node derives the laboratory's public input"
    );
    let verifier = verifier();
    let mut cache = Tsp2VerifiedProofCache::new(4);
    cache
        .verify(&verifier, frame.statement().digest(), frame.proof_bytes())
        .expect("the laboratory proof verifies for its statement");
    assert_eq!(cache.len(), 1);
    cache
        .verify(&verifier, frame.statement().digest(), frame.proof_bytes())
        .expect("a verified proof is known");
    assert_eq!(cache.len(), 1, "a known proof is not added again");

    let changed = laboratory_frame(&with_flipped_byte(PROOF.len() / 2));
    assert!(
        cache
            .verify(
                &verifier,
                changed.statement().digest(),
                changed.proof_bytes()
            )
            .is_err(),
        "another proof of the same statement is verified anew"
    );
    assert_eq!(cache.len(), 1, "a refused proof is not remembered");

    let mut nothing = Tsp2VerifiedProofCache::new(0);
    nothing
        .verify(&verifier, frame.statement().digest(), frame.proof_bytes())
        .expect("the laboratory proof verifies");
    assert_eq!(nothing.len(), 0);
}

#[test]
fn a_warm_transfer_proof_cache_refuses_every_other_circuit() {
    let frame = laboratory_frame(PROOF);
    let digest = frame.statement().digest();
    let transfer = verifier();
    let mut warm = Tsp2VerifiedProofCache::new(1);
    warm.verify(&transfer, digest, frame.proof_bytes())
        .expect("the transfer proof warms the cache");

    for circuit in Tsp2Circuit::ALL {
        if circuit == Tsp2Circuit::Transfer {
            continue;
        }
        let foreign = Tsp2Verifier::pinned(circuit).expect("the release carries its pinned key");
        let mut cold = Tsp2VerifiedProofCache::new(1);
        for cache in [&mut cold, &mut warm] {
            let result = cache.verify(&foreign, digest, frame.proof_bytes());
            assert!(
                matches!(result, Err(Tsp2VerifyError::Rejected(_))),
                "{circuit:?}: {result:?}"
            );
        }
        assert_eq!(cold.len(), 0, "a wrong-circuit proof is not remembered");
        assert_eq!(warm.len(), 1, "a rejection preserves the verified transfer");
    }
    let mut other_digest = digest;
    other_digest.0[0] ^= 1;
    assert!(matches!(
        warm.verify(&transfer, other_digest, frame.proof_bytes()),
        Err(Tsp2VerifyError::Rejected(_))
    ));
    let mut other_profile = frame.proof_bytes().to_vec();
    other_profile[6] ^= 1;
    assert!(matches!(
        warm.verify(&transfer, digest, &other_profile),
        Err(Tsp2VerifyError::MalformedProof(_))
    ));
    assert_eq!(
        warm.len(),
        1,
        "other statements and profiles are not cached"
    );
    warm.verify(&transfer, digest, frame.proof_bytes())
        .expect("the correct transfer verifier still accepts its cached proof");
}

#[test]
fn a_transfer_capability_refuses_another_circuit_before_proof_decoding() {
    let (instance, frame) = case(0x45, q1_schedule(FRAME_PROOF_BYTES), &[0]);
    let mut cache = Tsp2VerifiedProofCache::new(1);
    for circuit in Tsp2Circuit::ALL {
        if circuit == Tsp2Circuit::Transfer {
            continue;
        }
        let foreign = Tsp2Verifier::pinned(circuit).expect("the release carries its pinned key");
        for result in [
            VerifiedTsp2Proof::verify(&foreign, &instance, &frame),
            VerifiedTsp2Proof::verify_cached(&foreign, &instance, &frame, &mut cache),
        ] {
            assert!(
                matches!(
                    result,
                    Err(Tsp2ProofVerificationError::Proof(
                        Tsp2VerifyError::Rejected(_)
                    ))
                ),
                "{circuit:?}: {result:?}"
            );
        }
    }
    assert_eq!(cache.len(), 0);
}

#[test]
fn a_proof_under_another_profile_tag_is_refused_before_decoding() {
    let verifier = verifier();
    for position in 6..22 {
        let frame = laboratory_frame(&with_flipped_byte(position));
        let result = Tsp2VerifiedProofCache::new(1).verify(
            &verifier,
            frame.statement().digest(),
            frame.proof_bytes(),
        );
        assert!(
            matches!(result, Err(Tsp2VerifyError::MalformedProof(_))),
            "tag byte {position}: {result:?}"
        );
    }
}

#[test]
fn the_resource_vector_comes_from_the_artifact_and_the_profile() {
    let frame = laboratory_frame(PROOF);
    let usage = artifact_resource_usage(&frame);
    let proof_bytes = u64::try_from(PROOF.len()).unwrap();
    assert_eq!(usage.wire_bytes(), frame.canonical_len());
    assert_eq!(
        usage.wire_bytes(),
        u64::try_from(TSP2_ARTIFACT_FRAME_FIXED_BYTES).unwrap() + proof_bytes
    );
    assert_eq!(usage.proof_bytes(), proof_bytes);
    assert_eq!(usage.verifier_work(), VERIFIER_WORK_UNITS);
    assert_eq!(usage.scratch_bytes(), VERIFIER_SCRATCH_BYTES);
    assert_eq!(usage.queue_bytes(), usage.wire_bytes());
    require_intrinsic_resource_usage(usage)
        .expect("the vector carries the fixed note, nullifier and recovery counts");
}

#[test]
fn an_artifact_of_another_statement_is_refused_before_any_proof_work() {
    let schedule = q1_schedule(FRAME_PROOF_BYTES);
    let (instance, _) = case(0x45, schedule, PROOF);
    let (_, other) = case(0x55, schedule, PROOF);
    assert_eq!(
        VerifiedTsp2Proof::verify(&verifier(), &instance, &other),
        Err(Tsp2ProofVerificationError::StatementMismatch)
    );
}

#[test]
fn a_proof_above_the_schedule_limit_is_refused_before_verification() {
    let limit = u64::try_from(PROOF.len()).unwrap() - 1;
    let (instance, frame) = case(0x45, q1_schedule(limit), PROOF);
    let result = VerifiedTsp2Proof::verify(&verifier(), &instance, &frame);
    assert!(
        matches!(result, Err(Tsp2ProofVerificationError::Resources(_))),
        "{result:?}"
    );
}

#[test]
fn a_proof_of_another_statement_is_rejected_at_verification() {
    let (instance, frame) = case(0x45, q1_schedule(FRAME_PROOF_BYTES), PROOF);
    let mut cache = Tsp2VerifiedProofCache::new(4);
    for result in [
        VerifiedTsp2Proof::verify(&verifier(), &instance, &frame),
        VerifiedTsp2Proof::verify_cached(&verifier(), &instance, &frame, &mut cache),
    ] {
        assert!(
            matches!(
                result,
                Err(Tsp2ProofVerificationError::Proof(
                    Tsp2VerifyError::Rejected(_)
                ))
            ),
            "{result:?}"
        );
    }
    assert_eq!(cache.len(), 0);
}

#[test]
fn parallel_verification_returns_each_single_result_in_order() {
    let schedule = q1_schedule(FRAME_PROOF_BYTES);
    let tagged = with_flipped_byte(10);
    let cases = [
        case(0x45, schedule, PROOF),
        case(0x46, q1_schedule(1_000), PROOF),
        case(0x47, schedule, &tagged),
        case(0x48, schedule, PROOF),
    ];
    let (_, foreign) = case(0x58, schedule, PROOF);
    let mut transfers: Vec<_> = cases
        .iter()
        .map(|(instance, frame)| (instance, frame))
        .collect();
    transfers.insert(1, (&cases[0].0, &foreign));
    let verifier = verifier();
    let single: Vec<_> = transfers
        .iter()
        .map(|(instance, frame)| VerifiedTsp2Proof::verify(&verifier, instance, frame))
        .collect();
    assert!(matches!(
        single[1],
        Err(Tsp2ProofVerificationError::StatementMismatch)
    ));
    assert!(matches!(
        single[2],
        Err(Tsp2ProofVerificationError::Resources(_))
    ));
    assert!(matches!(
        single[3],
        Err(Tsp2ProofVerificationError::Proof(
            Tsp2VerifyError::MalformedProof(_)
        ))
    ));
}
