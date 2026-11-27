use super::*;

pub(super) fn descriptor(block: u8) -> AvailabilityDescriptor {
    let mut bytes = [0_u8; AVAILABILITY_DESCRIPTOR_BYTES];
    bytes[0..48].copy_from_slice(Hash384([block; 48]).as_bytes());
    bytes[48..96].copy_from_slice(Hash384([block.wrapping_add(20); 48]).as_bytes());
    bytes[96..104].copy_from_slice(&5_u64.to_be_bytes());
    bytes[104..152].copy_from_slice(Hash384([block.wrapping_add(40); 48]).as_bytes());
    bytes[152..160].copy_from_slice(&6_u64.to_be_bytes());
    bytes[160..168].copy_from_slice(&100_u64.to_be_bytes());
    bytes[168..176].copy_from_slice(&100_u64.to_be_bytes());
    bytes[176..180].copy_from_slice(&1_u32.to_be_bytes());
    AvailabilityDescriptor::from_bytes(&bytes).expect("fixture descriptor is valid")
}

fn candidate_with_parent_precommit_receipt(
    receipt: &AvailabilityReceipt,
    parent_precommit_receipt: &crate::ParentPrecommitReceipt,
) -> CutCandidate {
    let original = candidate(receipt);
    let commitment = original.commitment();
    CutCandidate::new(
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
            commitment.availability_outcome_id(),
            commitment.availability_certificate_id(),
            parent_precommit_receipt.id(),
        ),
        original.state(),
    )
    .expect("fixture candidate is valid")
}

pub(super) fn sampled_parent_precommit_receipt() -> crate::ParentPrecommitReceipt {
    let certificate = Certificate::new(
        VoteBody::new(
            CHAIN_ID,
            PROTOCOL_VERSION,
            VALIDATOR_SET_ID,
            HEIGHT - 1,
            0,
            VotePhase::Precommit,
            Hash384([2; 48]),
        ),
        vec![crate::CertificateSignature {
            signer_index: 0,
            signature: [0; ML_DSA65_SIGNATURE_BYTES],
        }],
    )
    .expect("fixture precommit certificate is canonical");
    crate::ParentPrecommitReceipt::sampled(certificate, 2)
        .expect("fixture parent receipt is well formed")
}

#[test]
fn ordinary_envelope_round_trips_with_a_certified_availability_receipt() {
    let receipt = receipt(vec![descriptor(32), descriptor(33)]);
    let candidate = candidate(&receipt);
    let envelope = ProposalEnvelope::new(
        ProposalEnvelopeParts {
            proposal: proposal(candidate, None, None),
            candidate,
            parent_precommit_receipt: crate::ParentPrecommitReceipt::not_sampled(),
            transition: CutTransitionProof::ordinary(),
            registration_ids: vec![Hash384([31; 48]), Hash384([30; 48])],
            availability_receipt: receipt.clone(),
            polc: None,
        },
        limits(),
    )
    .unwrap();

    let encoded = envelope.encode().unwrap();
    let decoded = ProposalEnvelope::from_bytes(&encoded, limits()).unwrap();
    assert_eq!(
        decoded.registration_ids(),
        &[Hash384([31; 48]), Hash384([30; 48])]
    );
    assert_eq!(decoded.availability_receipt(), &receipt);
    assert_eq!(
        decoded.parent_precommit_receipt(),
        &crate::ParentPrecommitReceipt::not_sampled()
    );
    assert_eq!(decoded, envelope);
}

fn ordinary_envelope() -> ProposalEnvelope {
    let receipt = receipt(vec![descriptor(32), descriptor(33)]);
    let candidate = candidate(&receipt);
    ProposalEnvelope::new(
        ProposalEnvelopeParts {
            proposal: proposal(candidate, None, None),
            candidate,
            parent_precommit_receipt: crate::ParentPrecommitReceipt::not_sampled(),
            transition: CutTransitionProof::ordinary(),
            registration_ids: vec![Hash384([31; 48]), Hash384([30; 48])],
            availability_receipt: receipt,
            polc: None,
        },
        limits(),
    )
    .unwrap()
}

pub(super) fn private_items() -> Tsp2CutItems {
    use crate::tsp2::cut_items::{Tsp2StatementClass, Tsp2StatementId};
    Tsp2CutItems::new(
        vec![Hash384([5; 48])],
        vec![
            Tsp2StatementId {
                class: Tsp2StatementClass::Transfer,
                digest: Hash384([6; 48]),
            },
            Tsp2StatementId {
                class: Tsp2StatementClass::Exit,
                digest: Hash384([7; 48]),
            },
        ],
    )
    .unwrap()
}

#[test]
fn private_items_travel_in_a_section_only_their_cuts_have() {
    let ordinary = ordinary_envelope();
    assert!(ordinary.private().is_empty());
    let ordinary_bytes = ordinary.encode().unwrap();
    assert_eq!(
        ProposalEnvelope::from_bytes(&ordinary_bytes, limits()).unwrap(),
        ordinary,
        "a proposal without private items reads and writes as before"
    );

    let private = ordinary.clone().with_private(private_items());
    let bytes = private.encode().unwrap();
    assert_eq!(bytes[..ordinary_bytes.len()], ordinary_bytes[..]);
    assert_eq!(bytes[ordinary_bytes.len()], PRIVATE_ITEMS);
    assert!(bytes.len() <= limits().max_encoded_bytes().unwrap());
    let decoded = ProposalEnvelope::from_bytes(&bytes, limits()).unwrap();
    assert_eq!(decoded.private(), &private_items());
    assert_eq!(decoded, private);
}

#[test]
fn a_private_section_must_be_canonical() {
    let mut base = ordinary_envelope().encode().unwrap();
    let mut unknown = base.clone();
    unknown.push(PRIVATE_ITEMS + 1);
    unknown.extend_from_slice(&private_items().encode());
    assert_eq!(
        ProposalEnvelope::from_bytes(&unknown, limits()),
        Err(ProposalEnvelopeError::NonCanonicalEncoding)
    );
    let mut empty = base.clone();
    empty.push(PRIVATE_ITEMS);
    empty.extend_from_slice(&Tsp2CutItems::default().encode());
    assert_eq!(
        ProposalEnvelope::from_bytes(&empty, limits()),
        Err(ProposalEnvelopeError::PrivateSection),
        "no items, no section"
    );
    let mut short = base.clone();
    short.push(PRIVATE_ITEMS);
    assert_eq!(
        ProposalEnvelope::from_bytes(&short, limits()),
        Err(ProposalEnvelopeError::PrivateItems(
            Tsp2CutItemsError::Encoding
        ))
    );
    base.push(PRIVATE_ITEMS);
    base.extend_from_slice(&private_items().encode());
    base.push(0);
    assert_eq!(
        ProposalEnvelope::from_bytes(&base, limits()),
        Err(ProposalEnvelopeError::PrivateItems(
            Tsp2CutItemsError::Encoding
        )),
        "nothing follows the items"
    );
}

#[test]
fn decoder_rejects_the_prior_state_commitment_layout() {
    let receipt = receipt(Vec::new());
    let candidate = candidate(&receipt);
    let envelope = ProposalEnvelope::new(
        ProposalEnvelopeParts {
            proposal: proposal(candidate, None, None),
            candidate,
            parent_precommit_receipt: crate::ParentPrecommitReceipt::not_sampled(),
            transition: CutTransitionProof::ordinary(),
            registration_ids: Vec::new(),
            availability_receipt: receipt,
            polc: None,
        },
        limits(),
    )
    .unwrap();
    let mut encoded = envelope.encode().unwrap();
    encoded[..2].copy_from_slice(&1_u16.to_be_bytes());

    assert_eq!(
        ProposalEnvelope::from_bytes(&encoded, limits()),
        Err(ProposalEnvelopeError::UnsupportedVersion)
    );
}

#[test]
fn envelope_round_trips_with_a_polc() {
    let receipt = receipt(Vec::new());
    let candidate = candidate(&receipt);
    let polc = polc(candidate, &[0]);
    let envelope = ProposalEnvelope::new(
        ProposalEnvelopeParts {
            proposal: proposal(candidate, Some(2), Some(&polc)),
            candidate,
            parent_precommit_receipt: crate::ParentPrecommitReceipt::not_sampled(),
            transition: CutTransitionProof::ordinary(),
            registration_ids: vec![Hash384([30; 48])],
            availability_receipt: receipt,
            polc: Some(polc),
        },
        limits(),
    )
    .unwrap();

    let encoded = envelope.encode().unwrap();
    assert_eq!(
        ProposalEnvelope::from_bytes(&encoded, limits()),
        Ok(envelope)
    );
}

#[test]
fn constructor_rejects_a_proposal_for_another_candidate() {
    let receipt = receipt(Vec::new());
    let candidate = candidate(&receipt);
    let other = CutCandidate::new(
        CutCommitment::new(
            CHAIN_ID,
            PROTOCOL_VERSION,
            HEIGHT,
            HEIGHT,
            Hash384([2; 48]),
            Hash384([99; 48]),
            Hash384([4; 48]),
            candidate.state().root(),
            VALIDATOR_SET_ID,
            Hash384([23; 48]),
            no_transition_id(),
            receipt.outcome().id(),
            receipt.certificate_id(),
            crate::ParentPrecommitReceipt::not_sampled().id(),
        ),
        candidate.state(),
    )
    .unwrap();
    assert_eq!(
        ProposalEnvelope::new(
            ProposalEnvelopeParts {
                proposal: proposal(other, None, None),
                candidate,
                parent_precommit_receipt: crate::ParentPrecommitReceipt::not_sampled(),
                transition: CutTransitionProof::ordinary(),
                registration_ids: Vec::new(),
                availability_receipt: receipt,
                polc: None,
            },
            limits(),
        ),
        Err(ProposalEnvelopeError::CandidateMismatch)
    );
}

#[test]
fn constructor_binds_the_parent_precommit_receipt() {
    let availability_receipt = receipt(Vec::new());
    let original = candidate(&availability_receipt);
    let commitment = original.commitment();
    let mismatched = CutCandidate::new(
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
            commitment.availability_outcome_id(),
            commitment.availability_certificate_id(),
            Hash384([0xa7; 48]),
        ),
        original.state(),
    )
    .unwrap();

    assert_eq!(
        ProposalEnvelope::new(
            ProposalEnvelopeParts {
                proposal: proposal(mismatched, None, None),
                candidate: mismatched,
                parent_precommit_receipt: crate::ParentPrecommitReceipt::not_sampled(),
                transition: CutTransitionProof::ordinary(),
                registration_ids: Vec::new(),
                availability_receipt,
                polc: None,
            },
            limits(),
        ),
        Err(ProposalEnvelopeError::ParentPrecommitReceiptMismatch)
    );
}

#[test]
fn a_proposal_carries_the_parent_precommits_its_candidate_binds() {
    let availability_receipt = receipt(Vec::new());
    let parent_precommit_receipt = sampled_parent_precommit_receipt();
    let candidate =
        candidate_with_parent_precommit_receipt(&availability_receipt, &parent_precommit_receipt);

    let envelope = ProposalEnvelope::new(
        ProposalEnvelopeParts {
            proposal: proposal(candidate, None, None),
            candidate,
            parent_precommit_receipt: parent_precommit_receipt.clone(),
            transition: CutTransitionProof::ordinary(),
            registration_ids: Vec::new(),
            availability_receipt,
            polc: None,
        },
        limits(),
    )
    .unwrap();
    assert_eq!(
        envelope.parent_precommit_receipt(),
        &parent_precommit_receipt
    );
    assert_eq!(
        ProposalEnvelope::from_bytes(&envelope.encode().unwrap(), limits()),
        Ok(envelope)
    );
}

#[test]
fn constructor_rejects_a_proposal_at_another_height() {
    let receipt = receipt(Vec::new());
    let candidate = candidate(&receipt);
    let key = MlDsa65KeygenSeed::from_bytes([24; 32]);
    let proposal = Proposal::sign(
        ProposalBody::new(
            CHAIN_ID,
            PROTOCOL_VERSION,
            VALIDATOR_SET_ID,
            HEIGHT + 1,
            4,
            candidate.id(),
            None,
            Hash384::ZERO,
        )
        .expect("fixture proposal body is valid"),
        0,
        &key,
        [25; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .expect("fixture proposal signs");

    assert_eq!(
        ProposalEnvelope::new(
            ProposalEnvelopeParts {
                proposal,
                candidate,
                parent_precommit_receipt: crate::ParentPrecommitReceipt::not_sampled(),
                transition: CutTransitionProof::ordinary(),
                registration_ids: Vec::new(),
                availability_receipt: receipt,
                polc: None,
            },
            limits(),
        ),
        Err(ProposalEnvelopeError::ProposalHeightMismatch)
    );
}

#[test]
fn constructor_rejects_duplicate_registration_ids() {
    let receipt = receipt(Vec::new());
    let candidate = candidate(&receipt);
    assert_eq!(
        ProposalEnvelope::new(
            ProposalEnvelopeParts {
                proposal: proposal(candidate, None, None),
                candidate,
                parent_precommit_receipt: crate::ParentPrecommitReceipt::not_sampled(),
                transition: CutTransitionProof::ordinary(),
                registration_ids: vec![Hash384([30; 48]), Hash384([30; 48])],
                availability_receipt: receipt,
                polc: None,
            },
            limits(),
        ),
        Err(ProposalEnvelopeError::DuplicateRegistration)
    );
}

#[test]
fn a_cut_may_register_work_its_own_availability_receipt_admits() {
    let receipt = receipt(vec![descriptor(30)]);
    let candidate = candidate(&receipt);
    let envelope = ProposalEnvelope::new(
        ProposalEnvelopeParts {
            proposal: proposal(candidate, None, None),
            candidate,
            parent_precommit_receipt: crate::ParentPrecommitReceipt::not_sampled(),
            transition: CutTransitionProof::ordinary(),
            registration_ids: vec![Hash384([30; 48])],
            availability_receipt: receipt,
            polc: None,
        },
        limits(),
    )
    .unwrap();
    let decoded = ProposalEnvelope::from_bytes(&envelope.encode().unwrap(), limits()).unwrap();
    assert_eq!(decoded.registration_ids(), &[Hash384([30; 48])]);
    assert_eq!(decoded, envelope);
}

#[test]
fn constructor_rejects_zero_registration_id() {
    let receipt = receipt(Vec::new());
    let candidate = candidate(&receipt);
    assert_eq!(
        ProposalEnvelope::new(
            ProposalEnvelopeParts {
                proposal: proposal(candidate, None, None),
                candidate,
                parent_precommit_receipt: crate::ParentPrecommitReceipt::not_sampled(),
                transition: CutTransitionProof::ordinary(),
                registration_ids: vec![Hash384::ZERO],
                availability_receipt: receipt,
                polc: None,
            },
            limits(),
        ),
        Err(ProposalEnvelopeError::ZeroRegistration)
    );
}

#[test]
fn constructor_enforces_the_receipt_resource_limits() {
    let permissive = AvailabilityBatchLimits {
        max_entries: 4,
        ..availability_limits()
    };
    let receipt = receipt_with_context(
        HEIGHT - 1,
        HEIGHT,
        vec![descriptor(30), descriptor(31)],
        permissive,
    );
    let candidate = candidate(&receipt);
    let restrictive = ProposalEnvelopeLimits::new(
        3,
        AvailabilityBatchLimits {
            max_entries: 1,
            ..availability_limits()
        },
        2,
        10_000,
        2,
        2,
    );
    assert_eq!(
        ProposalEnvelope::new(
            ProposalEnvelopeParts {
                proposal: proposal(candidate, None, None),
                candidate,
                parent_precommit_receipt: crate::ParentPrecommitReceipt::not_sampled(),
                transition: CutTransitionProof::ordinary(),
                registration_ids: Vec::new(),
                availability_receipt: receipt,
                polc: None,
            },
            restrictive,
        ),
        Err(ProposalEnvelopeError::AvailabilityReceipt(
            AvailabilityReceiptError::EncodingLimit
        ))
    );
}
