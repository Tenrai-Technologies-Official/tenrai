use super::*;

#[test]
fn constructor_binds_the_outcome_and_candidate_context() {
    let certified = receipt(Vec::new());
    let mismatched = receipt(vec![descriptor(31)]);
    let certified_candidate = candidate(&certified);
    assert_eq!(
        ProposalEnvelope::new(
            ProposalEnvelopeParts {
                proposal: proposal(certified_candidate, None, None),
                candidate: certified_candidate,
                parent_precommit_receipt: crate::ParentPrecommitReceipt::not_sampled(),
                transition: CutTransitionProof::ordinary(),
                registration_ids: Vec::new(),
                availability_receipt: mismatched,
                polc: None,
            },
            limits(),
        ),
        Err(ProposalEnvelopeError::AvailabilityOutcomeMismatch)
    );

    let different_height =
        receipt_with_context(HEIGHT, HEIGHT + 1, Vec::new(), availability_limits());
    let candidate = candidate(&different_height);
    assert_eq!(
        ProposalEnvelope::new(
            ProposalEnvelopeParts {
                proposal: proposal(candidate, None, None),
                candidate,
                parent_precommit_receipt: crate::ParentPrecommitReceipt::not_sampled(),
                transition: CutTransitionProof::ordinary(),
                registration_ids: Vec::new(),
                availability_receipt: different_height,
                polc: None,
            },
            limits(),
        ),
        Err(ProposalEnvelopeError::AvailabilityContextMismatch)
    );
}

#[test]
fn constructor_binds_the_exact_availability_certificate() {
    let receipt = receipt(Vec::new());
    let original = candidate(&receipt);

    for certificate_id in [Hash384::ZERO, Hash384([0xa6; 48])] {
        let mismatched = CutCandidate::new(
            CutCommitment::new(
                original.commitment().chain_id(),
                original.commitment().protocol_version(),
                original.commitment().height(),
                original.commitment().pacing_slot(),
                original.commitment().previous_cut_id(),
                original.commitment().execution_id(),
                original.commitment().registration_root(),
                original.commitment().post_state_root(),
                original.commitment().validator_set_id(),
                original.commitment().params_hash(),
                original.commitment().transition_id(),
                original.commitment().availability_outcome_id(),
                certificate_id,
                original.commitment().parent_precommit_receipt_id(),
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
                    availability_receipt: receipt.clone(),
                    polc: None,
                },
                limits(),
            ),
            Err(ProposalEnvelopeError::AvailabilityCertificateMismatch)
        );
    }
}

#[test]
fn profile_limits_bound_registrations_and_polcs() {
    let receipt = receipt(Vec::new());
    let candidate = candidate(&receipt);
    assert_eq!(
        ProposalEnvelope::new(
            ProposalEnvelopeParts {
                proposal: proposal(candidate, None, None),
                candidate,
                parent_precommit_receipt: crate::ParentPrecommitReceipt::not_sampled(),
                transition: CutTransitionProof::ordinary(),
                registration_ids: vec![Hash384([30; 48]), Hash384([31; 48])],
                availability_receipt: receipt.clone(),
                polc: None,
            },
            ProposalEnvelopeLimits::new(1, availability_limits(), 2, 10_000, 2, 2),
        ),
        Err(ProposalEnvelopeError::RegistrationLimit)
    );

    let certificate = polc(candidate, &[0, 1]);
    let proposal = proposal(candidate, Some(2), Some(&certificate));
    assert_eq!(
        ProposalEnvelope::new(
            ProposalEnvelopeParts {
                proposal: proposal.clone(),
                candidate,
                parent_precommit_receipt: crate::ParentPrecommitReceipt::not_sampled(),
                transition: CutTransitionProof::ordinary(),
                registration_ids: Vec::new(),
                availability_receipt: receipt.clone(),
                polc: Some(certificate.clone()),
            },
            ProposalEnvelopeLimits::new(3, availability_limits(), 2, 10_000, 1, 2),
        ),
        Err(ProposalEnvelopeError::PolcSignerLimit)
    );
    assert_eq!(
        ProposalEnvelope::new(
            ProposalEnvelopeParts {
                proposal,
                candidate,
                parent_precommit_receipt: crate::ParentPrecommitReceipt::not_sampled(),
                transition: CutTransitionProof::ordinary(),
                registration_ids: Vec::new(),
                availability_receipt: receipt,
                polc: Some(certificate),
            },
            ProposalEnvelopeLimits::new(3, availability_limits(), 2, 1, 2, 2),
        ),
        Err(ProposalEnvelopeError::PolcByteLimit)
    );
}

#[test]
fn decoder_rejects_malformed_or_trailing_input() {
    let receipt = receipt(vec![descriptor(30)]);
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
    let encoded = envelope.encode().unwrap();

    let mut malformed = encoded.clone();
    *malformed.last_mut().expect("envelope has a POLC tag") = 2;
    assert_eq!(
        ProposalEnvelope::from_bytes(&malformed, limits()),
        Err(ProposalEnvelopeError::PolcTag)
    );

    let mut trailing = encoded.clone();
    trailing.push(0);
    assert_eq!(
        ProposalEnvelope::from_bytes(&trailing, limits()),
        Err(ProposalEnvelopeError::NonCanonicalEncoding)
    );
    assert_eq!(
        ProposalEnvelope::from_bytes(&encoded[..encoded.len() - 1], limits()),
        Err(ProposalEnvelopeError::NonCanonicalEncoding)
    );
}

#[test]
fn decoder_rejects_noncanonical_receipt_framing() {
    let receipt = receipt(vec![descriptor(30)]);
    let candidate = candidate(&receipt);
    let transition = CutTransitionProof::ordinary();
    let transition_bytes = transition.encode().unwrap();
    let envelope = ProposalEnvelope::new(
        ProposalEnvelopeParts {
            proposal: proposal(candidate, None, None),
            candidate,
            parent_precommit_receipt: crate::ParentPrecommitReceipt::not_sampled(),
            transition,
            registration_ids: Vec::new(),
            availability_receipt: receipt,
            polc: None,
        },
        limits(),
    )
    .unwrap();
    let mut encoded = envelope.encode().unwrap();
    let parent_precommit_receipt_bytes = crate::ParentPrecommitReceipt::not_sampled().encode();
    let receipt_length_offset = FIXED_ENVELOPE_BYTES
        + 4
        + parent_precommit_receipt_bytes.len()
        + 4
        + transition_bytes.len()
        + 4;
    let receipt_start = receipt_length_offset + 4;
    let receipt_len = u32::from_be_bytes(
        encoded[receipt_length_offset..receipt_start]
            .try_into()
            .expect("receipt length is fixed"),
    );
    encoded.insert(receipt_start + usize::try_from(receipt_len).unwrap(), 0);
    encoded[receipt_length_offset..receipt_start].copy_from_slice(&(receipt_len + 1).to_be_bytes());

    assert_eq!(
        ProposalEnvelope::from_bytes(&encoded, limits()),
        Err(ProposalEnvelopeError::AvailabilityReceipt(
            AvailabilityReceiptError::NonCanonicalEncoding
        ))
    );
}

#[test]
fn decoder_rejects_noncanonical_parent_precommit_receipt_framing() {
    let availability_receipt = receipt(Vec::new());
    let candidate = candidate(&availability_receipt);
    let envelope = ProposalEnvelope::new(
        ProposalEnvelopeParts {
            proposal: proposal(candidate, None, None),
            candidate,
            parent_precommit_receipt: crate::ParentPrecommitReceipt::not_sampled(),
            transition: CutTransitionProof::ordinary(),
            registration_ids: Vec::new(),
            availability_receipt,
            polc: None,
        },
        limits(),
    )
    .unwrap();
    let mut encoded = envelope.encode().unwrap();
    let receipt_length_offset = FIXED_ENVELOPE_BYTES;
    let receipt_start = receipt_length_offset + 4;
    let receipt_len = u32::from_be_bytes(
        encoded[receipt_length_offset..receipt_start]
            .try_into()
            .expect("parent precommit receipt length is fixed"),
    );
    encoded.insert(receipt_start + usize::try_from(receipt_len).unwrap(), 0);
    encoded[receipt_length_offset..receipt_start].copy_from_slice(&(receipt_len + 1).to_be_bytes());

    assert_eq!(
        ProposalEnvelope::from_bytes(&encoded, limits()),
        Err(ProposalEnvelopeError::ParentPrecommitReceipt(
            crate::ParentPrecommitReceiptError::NonCanonicalEncoding
        ))
    );
}
