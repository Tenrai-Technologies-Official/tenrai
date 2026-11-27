use super::tests::{advance_with_receipt, directory, engine, mine, receipt_for_descriptors};
use super::{CutEngine, CutEngineError};
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_traidag::{AvailabilityDescriptor, CutTransitionProof};

fn local_receipt_descriptors(node: &CutEngine) -> Vec<AvailabilityDescriptor> {
    node.local_availability_outcome_for_test()
        .unwrap()
        .descriptors()
        .to_vec()
}

#[test]
fn a_receipt_rebuilds_the_certified_availability_transition() {
    let path = directory("receipt-rebuild");
    let mut node = engine(&path);
    advance_with_receipt(&mut node);
    let block_id = mine(&mut node, 2);
    let receipt = receipt_for_descriptors(
        &node,
        local_receipt_descriptors(&node),
        &MlDsa65KeygenSeed::from_bytes([0x44; 32]),
    );

    let plan = node.rebuild_receipt_availability_plan(&receipt).unwrap();
    assert_eq!(plan.admission_ids(), vec![block_id]);
    assert_eq!(
        plan.transition.admitted()[0].descriptor(),
        receipt.outcome().descriptors()[0]
    );

    drop(node);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_receipt_cannot_replace_verified_work_facts() {
    let path = directory("receipt-descriptor");
    let mut node = engine(&path);
    advance_with_receipt(&mut node);
    mine(&mut node, 2);
    let mut encoded = local_receipt_descriptors(&node)[0].encode();
    encoded[160..168].copy_from_slice(&1_u64.to_be_bytes());
    let descriptor = AvailabilityDescriptor::from_bytes(&encoded).unwrap();
    let receipt = receipt_for_descriptors(
        &node,
        vec![descriptor],
        &MlDsa65KeygenSeed::from_bytes([0x44; 32]),
    );

    assert!(matches!(
        node.rebuild_receipt_availability_plan(&receipt),
        Err(CutEngineError::AvailabilityReceiptDescriptorMismatch)
    ));

    drop(node);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_receipt_requires_the_successor_committee_quorum() {
    let path = directory("receipt-quorum");
    let mut node = engine(&path);
    advance_with_receipt(&mut node);
    mine(&mut node, 2);
    let receipt = receipt_for_descriptors(
        &node,
        local_receipt_descriptors(&node),
        &MlDsa65KeygenSeed::from_bytes([0x99; 32]),
    );

    assert!(matches!(
        node.rebuild_receipt_availability_plan(&receipt),
        Err(CutEngineError::AvailabilityReceipt(_))
    ));

    drop(node);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_receipt_cannot_cross_a_finalized_head_change() {
    let path = directory("receipt-stale-head");
    let mut node = engine(&path);
    advance_with_receipt(&mut node);
    mine(&mut node, 2);
    let receipt = receipt_for_descriptors(
        &node,
        local_receipt_descriptors(&node),
        &MlDsa65KeygenSeed::from_bytes([0x44; 32]),
    );

    advance_with_receipt(&mut node);
    assert!(matches!(
        node.rebuild_receipt_availability_plan(&receipt),
        Err(CutEngineError::AvailabilityReceiptContextMismatch)
    ));

    drop(node);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_candidate_cannot_use_an_unreceipted_local_work_set() {
    let path = directory("receipt-required");
    let node = engine(&path);

    assert!(matches!(
        node.build_uncertified_candidate(CutTransitionProof::ordinary()),
        Err(CutEngineError::AvailabilityReceiptUnavailable)
    ));

    drop(node);
    let _ = std::fs::remove_dir_all(path);
}
