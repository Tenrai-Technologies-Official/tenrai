use super::*;
use crate::chain::engine::{
    EngineLock,
    tests::{advance_with_receipt, directory, engine, mine, receipt_for_current_head, seats},
};
use crate::chain::work_pool::WorkPoolError;
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_traidag::{AvailabilityCertificate, AvailabilityProposal};

#[test]
fn a_missing_work_receipt_authenticates_proposal_and_quorum_before_it_is_deferred() {
    let source_path = directory("availability-receipt-auth-before-missing-work-source");
    let follower_path = directory("availability-receipt-auth-before-missing-work-follower");
    let mut source = engine(&source_path);
    advance_with_receipt(&mut source);
    mine(&mut source, 2);
    let receipt = receipt_for_current_head(&source);
    assert_eq!(receipt.outcome().descriptors().len(), 1);
    let mut follower = engine(&follower_path);
    advance_with_receipt(&mut follower);
    assert_eq!(
        source.chain().finalized_head().unwrap(),
        follower.chain().finalized_head().unwrap()
    );
    let config = crate::FinalityConfig::for_rules(follower.chain().rules()).unwrap();
    let mut finality = FinalityActor::new(
        Arc::new(EngineLock::new(follower)),
        seats().remove(0),
        config,
    )
    .unwrap();
    let mut availability = AvailabilityActor::new();
    availability.reconcile(&finality).unwrap();
    receipt.verify(finality.round().committee()).unwrap();
    assert!(matches!(
        finality.with_engine_read(|engine| engine.validate_availability_outcome(receipt.outcome())),
        Err(FinalityError::Engine(CutEngineError::Pool(
            WorkPoolError::MissingArtifact
        )))
    ));
    let rules = source
        .chain()
        .rules()
        .at(receipt.outcome().context().target_height());
    let forged_proposal = AvailabilityProposal::sign(
        receipt.outcome().clone(),
        receipt.proposal().view(),
        receipt.proposal().proposer_index(),
        &MlDsa65KeygenSeed::from_bytes([0xea; 32]),
        [3; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    let forged_proposal = AvailabilityReceipt::new(
        forged_proposal,
        receipt.certificate().clone(),
        rules.availability_batch_limits(),
        rules.committee_limits().max_active_validators,
    )
    .unwrap();
    assert!(
        availability
            .admit_receipt(&mut finality, forged_proposal)
            .is_err()
    );
    assert!(availability.deferred_receipt.is_none());
    let forged_vote = AvailabilityVote::sign(
        receipt.certificate().body(),
        0,
        &MlDsa65KeygenSeed::from_bytes([0xeb; 32]),
        [3; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    let forged_certificate = AvailabilityCertificate::from_votes(vec![forged_vote]).unwrap();
    let forged_receipt = AvailabilityReceipt::new(
        receipt.proposal().clone(),
        forged_certificate,
        rules.availability_batch_limits(),
        rules.committee_limits().max_active_validators,
    )
    .unwrap();
    assert!(
        availability
            .admit_receipt(&mut finality, forged_receipt)
            .is_err()
    );
    assert!(availability.deferred_receipt.is_none());
    availability
        .admit_receipt(&mut finality, receipt.clone())
        .unwrap();
    assert_eq!(
        availability.deferred_receipt.as_ref().unwrap().encode(),
        receipt.encode()
    );
    assert!(finality.availability_receipt.is_none());
    // While work is missing, retain the exact authenticated receipt for retry.
    // The rejected variant must leave that slot available.
    availability.drive(&mut finality).unwrap();
    assert_eq!(
        availability.deferred_receipt.as_ref().unwrap().encode(),
        receipt.encode()
    );
    drop(availability);
    drop(finality);
    drop(source);
    let _ = std::fs::remove_dir_all(source_path);
    let _ = std::fs::remove_dir_all(follower_path);
}
