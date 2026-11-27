use super::*;
use tenrai_auth::{ML_DSA65_SIGNATURE_BYTES, ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_traidag::pos::PendingExitQueue;
use tenrai_traidag::{
    AvailabilityCertificate, AvailabilityCertificateSignature, AvailabilityOutcome,
    AvailabilityOutcomeContext, AvailabilityProposal, AvailabilityVoteBody, AvailabilityVotePhase,
    CertificateSignature, KeyRegistry, ValueRoot, VoteBody,
};

fn availability_limits() -> AvailabilityBatchLimits {
    AvailabilityBatchLimits {
        max_entries: 1,
        max_encoded_bytes: 1,
        max_logical_mass: 1,
        max_authorizations: 1,
    }
}

fn availability_receipt() -> AvailabilityReceipt {
    availability_receipt_with_predecessor_state(Hash384([21; 48]))
}

fn availability_receipt_with_predecessor_state(
    predecessor_state_root: Hash384,
) -> AvailabilityReceipt {
    let context = AvailabilityOutcomeContext::new(
        Hash384([13; 48]),
        1,
        Hash384([12; 48]),
        7,
        Hash384([14; 48]),
        predecessor_state_root,
        Hash384([22; 48]),
        Hash384([17; 48]),
        8,
    );
    let outcome = AvailabilityOutcome::new(context, Vec::new(), availability_limits()).unwrap();
    let certificate = AvailabilityCertificate::new(
        AvailabilityVoteBody::new(
            context.chain_id(),
            context.protocol_version(),
            context.params_hash(),
            context.validator_set_id(),
            context.predecessor_height(),
            context.predecessor_cut_id(),
            context.predecessor_state_root(),
            context.target_height(),
            3,
            AvailabilityVotePhase::Precommit,
            outcome.id(),
        ),
        vec![AvailabilityCertificateSignature {
            signer_index: 0,
            signature: [23; ML_DSA65_SIGNATURE_BYTES],
        }],
    )
    .unwrap();
    let proposal = AvailabilityProposal::sign(
        outcome,
        3,
        0,
        &MlDsa65KeygenSeed::from_bytes([73; 32]),
        [74; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    AvailabilityReceipt::new(proposal, certificate, availability_limits(), 1).unwrap()
}

fn parent_precommit_receipt() -> ParentPrecommitReceipt {
    let certificate = Certificate::new(
        VoteBody::new(
            Hash384([26; 48]),
            1,
            Hash384([27; 48]),
            7,
            3,
            VotePhase::Precommit,
            Hash384([28; 48]),
        ),
        vec![CertificateSignature {
            signer_index: 0,
            signature: [29; 3_309],
        }],
    )
    .unwrap();
    ParentPrecommitReceipt::sampled(certificate, 1).unwrap()
}

fn candidate() -> CutCandidate {
    candidate_with_parent_precommit_receipt(&ParentPrecommitReceipt::not_sampled())
}

fn candidate_with_parent_precommit_receipt(
    parent_precommit_receipt: &ParentPrecommitReceipt,
) -> CutCandidate {
    let availability_receipt = availability_receipt();
    let state = StateCommitment::new(
        1,
        8,
        ValueRoot::new(Hash384([1; 48]), 9),
        Hash384([2; 48]),
        tenrai_traidag::AvailabilityQueue::empty_root(),
        Hash384([3; 48]),
        Hash384([4; 48]),
        KeyRegistry::empty().root(),
        Hash384([5; 48]),
        PendingExitQueue::empty().root(),
        Hash384([6; 48]),
        Hash384([7; 48]),
        Hash384([8; 48]),
        Hash384([9; 48]),
        Hash384([20; 48]),
        Hash384([10; 48]),
        Hash384([11; 48]),
        Hash384([12; 48]),
    );
    CutCandidate::new(
        CutCommitment::new(
            Hash384([13; 48]),
            1,
            8,
            8,
            Hash384([14; 48]),
            Hash384([15; 48]),
            Hash384([16; 48]),
            state.root(),
            Hash384([17; 48]),
            Hash384([12; 48]),
            Hash384([18; 48]),
            availability_receipt.outcome().id(),
            availability_receipt.certificate_id(),
            parent_precommit_receipt.id(),
        ),
        state,
    )
    .unwrap()
}

fn record() -> RawCertifiedCutRecord {
    let parent_precommit_receipt = parent_precommit_receipt();
    let candidate = candidate_with_parent_precommit_receipt(&parent_precommit_receipt);
    let availability_receipt = availability_receipt();
    let commitment = candidate.commitment();
    let certificate = Certificate::new(
        VoteBody::new(
            commitment.chain_id(),
            commitment.protocol_version(),
            commitment.validator_set_id(),
            commitment.height(),
            3,
            VotePhase::Precommit,
            candidate.id(),
        ),
        vec![CertificateSignature {
            signer_index: 0,
            signature: [19; 3_309],
        }],
    )
    .unwrap();
    RawCertifiedCutRecord::new(
        candidate,
        certificate,
        availability_receipt,
        CutTransitionProof::ordinary(),
        parent_precommit_receipt,
    )
    .unwrap()
}

#[test]
fn record_round_trips_in_its_canonical_layout() {
    let record = record();
    let encoded = record.encode();

    assert_eq!(
        &encoded[..CUT_COMMITMENT_BYTES],
        &record.candidate().commitment().encode()
    );
    assert_eq!(
        &encoded[CUT_COMMITMENT_BYTES..RAW_CERTIFIED_CUT_RECORD_PREFIX_BYTES],
        &record.candidate().state().encode()
    );
    let mut offset = RAW_CERTIFIED_CUT_RECORD_PREFIX_BYTES;
    let certificate_length = read_length(&encoded, &mut offset).unwrap();
    assert_eq!(certificate_length, record.certificate().encode().len());
    offset += certificate_length;
    let availability_receipt_length = read_length(&encoded, &mut offset).unwrap();
    assert_eq!(
        availability_receipt_length,
        record.availability_receipt().encode().len()
    );
    offset += availability_receipt_length;
    let transition_proof_length = read_length(&encoded, &mut offset).unwrap();
    assert_eq!(
        transition_proof_length,
        record.transition_proof().encode().unwrap().len()
    );
    offset += transition_proof_length;
    let parent_precommit_receipt_length = read_length(&encoded, &mut offset).unwrap();
    assert_eq!(
        parent_precommit_receipt_length,
        record.parent_precommit_receipt().encode().len()
    );
    assert_eq!(
        &encoded[offset..offset + parent_precommit_receipt_length],
        record.parent_precommit_receipt().encode().as_slice()
    );
    offset += parent_precommit_receipt_length;
    assert_eq!(offset, encoded.len());
    assert_eq!(
        RawCertifiedCutRecord::decode(&encoded, 1, Some(record.cut_id())),
        Ok(record)
    );
}

#[test]
fn truncated_record_is_rejected_before_parsing() {
    let encoded = record().encode();
    assert_eq!(
        RawCertifiedCutRecord::decode(&encoded[..RAW_CERTIFIED_CUT_RECORD_MIN_BYTES - 1], 1, None,),
        Err(RawCertifiedCutRecordError::Truncated)
    );
}

#[test]
fn state_tampering_cannot_form_a_candidate() {
    let mut encoded = record().encode();
    encoded[210] ^= 1;

    assert_eq!(
        RawCertifiedCutRecord::decode(&encoded, 1, None),
        Err(RawCertifiedCutRecordError::Candidate(
            CutValidationError::StateRoot
        ))
    );
}

#[test]
fn database_key_must_match_the_decoded_cut_id() {
    let encoded = record().encode();
    assert_eq!(
        RawCertifiedCutRecord::decode(&encoded, 1, Some(Hash384([99; 48]))),
        Err(RawCertifiedCutRecordError::CutIdMismatch)
    );
}

#[test]
fn signer_limit_bounds_the_stored_certificate() {
    let encoded = record().encode();
    assert_eq!(
        RawCertifiedCutRecord::decode(&encoded, 0, None),
        Err(RawCertifiedCutRecordError::SignerLimit)
    );
}

#[test]
fn transition_proof_length_is_bounded_before_parsing() {
    let mut encoded = record().encode();
    let proof_length_offset = proof_length_offset(&encoded);
    encoded[proof_length_offset..proof_length_offset + RECORD_LENGTH_PREFIX_BYTES].copy_from_slice(
        &u32::try_from(MAX_CUT_TRANSITION_PROOF_BYTES + 1)
            .unwrap()
            .to_be_bytes(),
    );

    assert_eq!(
        RawCertifiedCutRecord::decode(&encoded, 1, None),
        Err(RawCertifiedCutRecordError::TransitionProofLimit)
    );
}

#[test]
fn malformed_transition_proof_is_rejected() {
    let mut encoded = record().encode();
    let proof_offset = proof_length_offset(&encoded) + RECORD_LENGTH_PREFIX_BYTES;
    encoded[proof_offset + 2] = 99;

    assert_eq!(
        RawCertifiedCutRecord::decode(&encoded, 1, None),
        Err(RawCertifiedCutRecordError::TransitionProof(
            CutTransitionProofError::UnsupportedTag
        ))
    );
}

#[test]
fn parent_precommit_receipt_length_is_bounded_before_parsing() {
    let mut encoded = record().encode();
    let receipt_length_offset = parent_precommit_receipt_length_offset(&encoded);
    let maximum = ParentPrecommitReceipt::maximum_encoded_bytes(1).unwrap();
    encoded[receipt_length_offset..receipt_length_offset + RECORD_LENGTH_PREFIX_BYTES]
        .copy_from_slice(&u32::try_from(maximum + 1).unwrap().to_be_bytes());

    assert_eq!(
        RawCertifiedCutRecord::decode(&encoded, 1, None),
        Err(RawCertifiedCutRecordError::SignerLimit)
    );
}

#[test]
fn malformed_parent_precommit_receipt_is_rejected() {
    let mut encoded = record().encode();
    let receipt_offset =
        parent_precommit_receipt_length_offset(&encoded) + RECORD_LENGTH_PREFIX_BYTES;
    encoded[receipt_offset + 2] = 99;

    assert_eq!(
        RawCertifiedCutRecord::decode(&encoded, 1, None),
        Err(RawCertifiedCutRecordError::ParentPrecommitReceipt(
            ParentPrecommitReceiptError::UnsupportedKind
        ))
    );
}

#[test]
fn parent_precommit_receipt_requires_a_canonical_frame() {
    let mut encoded = record().encode();
    let receipt_offset =
        parent_precommit_receipt_length_offset(&encoded) + RECORD_LENGTH_PREFIX_BYTES;
    encoded[receipt_offset + 2] = 0;

    assert_eq!(
        RawCertifiedCutRecord::decode(&encoded, 1, None),
        Err(RawCertifiedCutRecordError::ParentPrecommitReceipt(
            ParentPrecommitReceiptError::NonCanonicalEncoding
        ))
    );
}

#[test]
fn parent_precommit_receipt_must_bind_the_candidate() {
    let candidate = candidate();
    let commitment = candidate.commitment();
    let certificate = Certificate::new(
        VoteBody::new(
            commitment.chain_id(),
            commitment.protocol_version(),
            commitment.validator_set_id(),
            commitment.height(),
            3,
            VotePhase::Precommit,
            candidate.id(),
        ),
        vec![CertificateSignature {
            signer_index: 0,
            signature: [19; 3_309],
        }],
    )
    .unwrap();

    assert_eq!(
        RawCertifiedCutRecord::new(
            candidate,
            certificate,
            availability_receipt(),
            CutTransitionProof::ordinary(),
            parent_precommit_receipt(),
        ),
        Err(RawCertifiedCutRecordError::ParentPrecommitReceiptBinding)
    );
}

#[test]
fn decoded_parent_precommit_receipt_must_bind_the_decoded_candidate() {
    let mut encoded = record().encode();
    let receipt_length_offset = parent_precommit_receipt_length_offset(&encoded);
    let replacement = ParentPrecommitReceipt::not_sampled().encode();
    encoded.truncate(receipt_length_offset);
    append_length(&mut encoded, replacement.len());
    encoded.extend_from_slice(&replacement);

    assert_eq!(
        RawCertifiedCutRecord::decode(&encoded, 1, None),
        Err(RawCertifiedCutRecordError::ParentPrecommitReceiptBinding)
    );
}

#[test]
fn trailing_record_bytes_are_rejected() {
    let mut encoded = record().encode();
    encoded.push(0);

    assert_eq!(
        RawCertifiedCutRecord::decode(&encoded, 1, None),
        Err(RawCertifiedCutRecordError::TrailingBytes)
    );
}

#[test]
fn certificate_must_name_the_decoded_candidate() {
    let candidate = candidate();
    let commitment = candidate.commitment();
    let certificate = Certificate::new(
        VoteBody::new(
            commitment.chain_id(),
            commitment.protocol_version(),
            commitment.validator_set_id(),
            commitment.height(),
            3,
            VotePhase::Precommit,
            Hash384([99; 48]),
        ),
        vec![CertificateSignature {
            signer_index: 0,
            signature: [19; 3_309],
        }],
    )
    .unwrap();

    assert_eq!(
        RawCertifiedCutRecord::new(
            candidate,
            certificate,
            availability_receipt(),
            CutTransitionProof::ordinary(),
            ParentPrecommitReceipt::not_sampled(),
        ),
        Err(RawCertifiedCutRecordError::CertificateBinding)
    );
}

#[test]
fn availability_receipt_must_bind_the_decoded_candidate() {
    let candidate = candidate();
    let commitment = candidate.commitment();
    let certificate = Certificate::new(
        VoteBody::new(
            commitment.chain_id(),
            commitment.protocol_version(),
            commitment.validator_set_id(),
            commitment.height(),
            3,
            VotePhase::Precommit,
            candidate.id(),
        ),
        vec![CertificateSignature {
            signer_index: 0,
            signature: [19; 3_309],
        }],
    )
    .unwrap();

    assert_eq!(
        RawCertifiedCutRecord::new(
            candidate,
            certificate,
            availability_receipt_with_predecessor_state(Hash384([24; 48])),
            CutTransitionProof::ordinary(),
            ParentPrecommitReceipt::not_sampled(),
        ),
        Err(RawCertifiedCutRecordError::AvailabilityReceiptBinding)
    );
}

#[test]
fn availability_certificate_must_bind_the_decoded_candidate() {
    let record = record();
    let mut encoded = record.encode();
    let mut offset = RAW_CERTIFIED_CUT_RECORD_PREFIX_BYTES;
    let certificate_length = read_length(&encoded, &mut offset).unwrap();
    offset += certificate_length;
    let receipt_length = read_length(&encoded, &mut offset).unwrap();
    let receipt_end = offset + receipt_length;
    encoded[receipt_end - 1] ^= 1;
    let receipt =
        AvailabilityReceipt::from_bytes(&encoded[offset..receipt_end], availability_limits(), 1)
            .unwrap();

    assert_ne!(
        receipt.certificate_id(),
        record.availability_receipt().certificate_id()
    );
    assert_eq!(
        RawCertifiedCutRecord::decode(&encoded, 1, None),
        Err(RawCertifiedCutRecordError::AvailabilityReceiptBinding)
    );
}

#[test]
fn decoded_receipt_must_bind_the_decoded_candidate() {
    let record = record();
    let original = record.candidate();
    let commitment = original.commitment();
    let candidate = CutCandidate::new(
        CutCommitment::new(
            commitment.chain_id(),
            commitment.protocol_version(),
            commitment.height(),
            commitment.pacing_slot(),
            commitment.previous_cut_id(),
            commitment.execution_id(),
            commitment.registration_root(),
            commitment.post_state_root(),
            commitment.validator_set_id(),
            commitment.params_hash(),
            commitment.transition_id(),
            Hash384([25; 48]),
            commitment.availability_certificate_id(),
            commitment.parent_precommit_receipt_id(),
        ),
        original.state(),
    )
    .unwrap();
    let certificate = Certificate::new(
        VoteBody::new(
            commitment.chain_id(),
            commitment.protocol_version(),
            commitment.validator_set_id(),
            commitment.height(),
            3,
            VotePhase::Precommit,
            candidate.id(),
        ),
        vec![CertificateSignature {
            signer_index: 0,
            signature: [19; 3_309],
        }],
    )
    .unwrap();
    let mut encoded = record.encode();
    encoded[..CUT_COMMITMENT_BYTES].copy_from_slice(&candidate.commitment().encode());
    let mut offset = RAW_CERTIFIED_CUT_RECORD_PREFIX_BYTES;
    let certificate_length = read_length(&encoded, &mut offset).unwrap();
    assert_eq!(certificate_length, certificate.encode().len());
    encoded[offset..offset + certificate_length].copy_from_slice(&certificate.encode());

    assert_eq!(
        RawCertifiedCutRecord::decode(&encoded, 1, None),
        Err(RawCertifiedCutRecordError::AvailabilityReceiptBinding)
    );
}

#[test]
fn record_layout_without_parent_precommit_receipt_is_not_accepted() {
    let encoded = record().encode();
    let prior_layout = encoded[..parent_precommit_receipt_length_offset(&encoded)].to_vec();

    assert_eq!(
        RawCertifiedCutRecord::decode(&prior_layout, 1, None),
        Err(RawCertifiedCutRecordError::Truncated)
    );
}

fn proof_length_offset(encoded: &[u8]) -> usize {
    let certificate_length = u32::from_be_bytes(
        encoded[RAW_CERTIFIED_CUT_RECORD_PREFIX_BYTES
            ..RAW_CERTIFIED_CUT_RECORD_PREFIX_BYTES + RECORD_LENGTH_PREFIX_BYTES]
            .try_into()
            .unwrap(),
    );
    let receipt_length_offset = RAW_CERTIFIED_CUT_RECORD_PREFIX_BYTES
        + RECORD_LENGTH_PREFIX_BYTES
        + usize::try_from(certificate_length).unwrap();
    let receipt_length = u32::from_be_bytes(
        encoded[receipt_length_offset..receipt_length_offset + RECORD_LENGTH_PREFIX_BYTES]
            .try_into()
            .unwrap(),
    );
    receipt_length_offset + RECORD_LENGTH_PREFIX_BYTES + usize::try_from(receipt_length).unwrap()
}

fn parent_precommit_receipt_length_offset(encoded: &[u8]) -> usize {
    let proof_length_offset = proof_length_offset(encoded);
    let proof_length = u32::from_be_bytes(
        encoded[proof_length_offset..proof_length_offset + RECORD_LENGTH_PREFIX_BYTES]
            .try_into()
            .unwrap(),
    );
    proof_length_offset + RECORD_LENGTH_PREFIX_BYTES + usize::try_from(proof_length).unwrap()
}
