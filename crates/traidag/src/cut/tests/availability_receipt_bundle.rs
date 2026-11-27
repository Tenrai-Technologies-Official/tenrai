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

fn descriptor(block: u8) -> AvailabilityDescriptor {
    let mut bytes = [0_u8; AVAILABILITY_DESCRIPTOR_BYTES];
    bytes[0..48].copy_from_slice(hash(block).as_bytes());
    bytes[48..96].copy_from_slice(hash(block.wrapping_add(20)).as_bytes());
    bytes[96..104].copy_from_slice(&7_u64.to_be_bytes());
    bytes[104..152].copy_from_slice(hash(block.wrapping_add(40)).as_bytes());
    bytes[152..160].copy_from_slice(&10_u64.to_be_bytes());
    bytes[160..168].copy_from_slice(&100_u64.to_be_bytes());
    bytes[168..176].copy_from_slice(&200_u64.to_be_bytes());
    bytes[176..180].copy_from_slice(&1_u32.to_be_bytes());
    AvailabilityDescriptor::from_bytes(&bytes).unwrap()
}

fn outcome(queue_root: u8, validator_set_id: Hash384) -> AvailabilityOutcome {
    AvailabilityOutcome::new(
        AvailabilityOutcomeContext::new(
            hash(1),
            1,
            hash(2),
            10,
            hash(3),
            hash(4),
            hash(queue_root),
            validator_set_id,
            11,
        ),
        vec![descriptor(12)],
        limits(),
    )
    .unwrap()
}

fn committee() -> (ActiveCommittee, [MlDsa65KeygenSeed; 2]) {
    let first = MlDsa65KeygenSeed::from_bytes([7; 32]);
    let second = MlDsa65KeygenSeed::from_bytes([8; 32]);
    let committee = ActiveCommittee::new(
        hash(6),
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

fn vote_body(
    committee: &ActiveCommittee,
    outcome: &AvailabilityOutcome,
    target_height: u64,
) -> AvailabilityVoteBody {
    let context = outcome.context();
    AvailabilityVoteBody::new(
        context.chain_id(),
        context.protocol_version(),
        context.params_hash(),
        committee.validator_set_id(),
        context.predecessor_height(),
        context.predecessor_cut_id(),
        context.predecessor_state_root(),
        target_height,
        2,
        AvailabilityVotePhase::Precommit,
        outcome.id(),
    )
}

fn certificate(
    committee: &ActiveCommittee,
    keys: &[MlDsa65KeygenSeed; 2],
    body: AvailabilityVoteBody,
) -> AvailabilityCertificate {
    let first =
        AvailabilityVote::sign(body, 0, &keys[0], [12; ML_DSA65_SIGNING_RANDOMNESS_BYTES]).unwrap();
    let second =
        AvailabilityVote::sign(body, 1, &keys[1], [13; ML_DSA65_SIGNING_RANDOMNESS_BYTES]).unwrap();
    let certificate = AvailabilityCertificate::from_votes(vec![first, second]).unwrap();
    assert_eq!(certificate.verify(committee), Ok(()));
    certificate
}

fn proposal(
    outcome: AvailabilityOutcome,
    proposer_index: u32,
    key: &MlDsa65KeygenSeed,
    view: u64,
) -> AvailabilityProposal {
    AvailabilityProposal::sign(
        outcome,
        view,
        proposer_index,
        key,
        [14; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap()
}

#[test]
fn receipt_round_trips_and_verifies() {
    let (committee, keys) = committee();
    let outcome = outcome(5, committee.validator_set_id());
    let certificate = certificate(&committee, &keys, vote_body(&committee, &outcome, 11));
    let receipt =
        AvailabilityReceipt::new(proposal(outcome, 0, &keys[0], 2), certificate, limits(), 2)
            .unwrap();
    let encoded = receipt.encode();

    assert_eq!(
        AvailabilityReceipt::from_bytes(&encoded, limits(), 2),
        Ok(receipt.clone())
    );
    assert_eq!(receipt.verify(&committee), Ok(()));
    assert_ne!(receipt.id(), Hash384::ZERO);
    assert_eq!(receipt.certificate_id(), receipt.certificate().id());
    assert_ne!(receipt.certificate_id(), Hash384::ZERO);
}

#[test]
fn receipt_binds_the_predecessor_queue_root_through_the_outcome_id() {
    let (committee, keys) = committee();
    let certified = outcome(5, committee.validator_set_id());
    let different_queue = outcome(7, committee.validator_set_id());
    let certificate = certificate(
        &committee,
        &keys,
        vote_body(&committee, &certified, certified.context().target_height()),
    );

    assert_eq!(
        AvailabilityReceipt::new(
            proposal(different_queue, 0, &keys[0], 2),
            certificate,
            limits(),
            2,
        ),
        Err(AvailabilityReceiptError::OutcomeMismatch)
    );
}

#[test]
fn receipt_rejects_a_certificate_for_a_different_context() {
    let (committee, keys) = committee();
    let outcome = outcome(5, committee.validator_set_id());
    let certificate = certificate(&committee, &keys, vote_body(&committee, &outcome, 12));

    assert_eq!(
        AvailabilityReceipt::new(proposal(outcome, 0, &keys[0], 2), certificate, limits(), 2),
        Err(AvailabilityReceiptError::ContextMismatch)
    );
}

#[test]
fn receipt_rejects_a_certificate_for_a_different_view() {
    let (committee, keys) = committee();
    let outcome = outcome(5, committee.validator_set_id());
    let certificate = certificate(&committee, &keys, vote_body(&committee, &outcome, 11));

    assert_eq!(
        AvailabilityReceipt::new(proposal(outcome, 0, &keys[0], 3), certificate, limits(), 2),
        Err(AvailabilityReceiptError::ViewMismatch)
    );
}

#[test]
fn receipt_decoder_enforces_component_bounds_and_exact_framing() {
    let (committee, keys) = committee();
    let outcome = outcome(5, committee.validator_set_id());
    let certificate = certificate(&committee, &keys, vote_body(&committee, &outcome, 11));
    let receipt =
        AvailabilityReceipt::new(proposal(outcome, 0, &keys[0], 2), certificate, limits(), 2)
            .unwrap();
    let encoded = receipt.encode();
    let no_entries = AvailabilityBatchLimits {
        max_entries: 0,
        ..limits()
    };

    assert_eq!(
        AvailabilityReceipt::from_bytes(&encoded, no_entries, 2),
        Err(AvailabilityReceiptError::EncodingLimit)
    );
    assert_eq!(
        AvailabilityReceipt::from_bytes(&encoded, limits(), 1),
        Err(AvailabilityReceiptError::EncodingLimit)
    );

    let mut trailing = encoded;
    trailing.push(0);
    assert_eq!(
        AvailabilityReceipt::from_bytes(&trailing, limits(), 2),
        Err(AvailabilityReceiptError::NonCanonicalEncoding)
    );
}

#[test]
fn receipt_accepts_any_committee_member_signature() {
    let (committee, keys) = committee();
    let outcome = outcome(5, committee.validator_set_id());
    let certificate = certificate(&committee, &keys, vote_body(&committee, &outcome, 11));
    let receipt =
        AvailabilityReceipt::new(proposal(outcome, 1, &keys[1], 2), certificate, limits(), 2)
            .unwrap();

    assert_eq!(receipt.verify(&committee), Ok(()));
}

#[test]
fn receipt_rejects_a_proposer_outside_the_committee() {
    let (committee, keys) = committee();
    let outcome = outcome(5, committee.validator_set_id());
    let certificate = certificate(&committee, &keys, vote_body(&committee, &outcome, 11));
    let receipt =
        AvailabilityReceipt::new(proposal(outcome, 2, &keys[0], 2), certificate, limits(), 2)
            .unwrap();

    assert_eq!(
        receipt.verify(&committee),
        Err(AvailabilityReceiptError::Proposal(
            AvailabilityProposalError::UnknownProposer
        ))
    );
}

#[test]
fn proposal_signature_binds_its_proposer_index() {
    let (committee, keys) = committee();
    let outcome = outcome(5, committee.validator_set_id());
    let proposal = proposal(outcome, 0, &keys[0], 2);
    let mut encoded = proposal.encode();
    let index_start = proposal.body().encode().len();
    encoded[index_start..index_start + 4].copy_from_slice(&1_u32.to_be_bytes());
    let changed = AvailabilityProposal::from_bytes(&encoded, limits()).unwrap();

    assert_eq!(
        changed.verify_member_signature(&committee),
        Err(AvailabilityProposalError::Signature)
    );
}
