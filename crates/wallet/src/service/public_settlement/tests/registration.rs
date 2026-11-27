//! Funding outputs are insufficient; success requires the exact certified complete private frame.
use super::super::*;
use super::fixture::Basis;
use tenrai_traidag::{
    FinalizedCutProof, UtxoMap, UtxoMemoryNodeStore,
    tsp2::{
        cut_items::{Tsp2CutItems, Tsp2ItemId},
        wallet::{Tsp2VerifiedItemExecution, tsp2_verify_item_execution},
    },
};
fn receipt(sent: &Sent, height: u64) -> Tsp2VerifiedItemExecution {
    let basis = Basis::new();
    let frame = sent.registration_frame().unwrap().unwrap();
    let id = frame.id();
    let state = basis.state(
        height,
        &UtxoMap::empty(),
        &UtxoMemoryNodeStore::default(),
        basis.base.epoch_state_root(),
    );
    let candidate = basis.candidate_private(state, &[id]);
    let proof = FinalizedCutProof::new(
        candidate,
        basis.certificate(candidate),
        basis.witness(basis.base, &basis.snapshot),
    )
    .encode()
    .unwrap();
    tsp2_verify_item_execution(
        FinalityTracker::from_trust_root(basis.trust).unwrap(),
        Tsp2ItemId::Registration(id),
        height,
        &proof,
        vec![],
        &Tsp2CutItems::new(vec![id], vec![]).unwrap(),
    )
    .unwrap()
}
#[test]
fn exact_private_item_receipt_binds_complete_frame_and_signed_validity() {
    let sent = Basis::new().registration();
    let certified = receipt(&sent, 2);
    let closure = VerifiedPublicClosure::registration(&sent, certified).unwrap();
    assert_eq!(closure.sent(), &sent);
    assert_eq!(
        closure.outcome(),
        PublicClosureOutcome::Finalized { height: 2 }
    );
    let mut substitute = sent.clone();
    let last = substitute.wire.len() - 1;
    substitute.wire[last] ^= 1;
    assert_eq!(
        substitute.transaction_id, sent.transaction_id,
        "the unchanged funding body cannot identify its complete frame"
    );
    assert!(VerifiedPublicClosure::registration(&substitute, certified).is_err());
    assert!(
        VerifiedPublicClosure::registration(&sent, receipt(&sent, 9)).is_err(),
        "a genuine receipt outside signed validity cannot release as success"
    );
    let ordinary = Basis::new().sent();
    assert!(VerifiedPublicClosure::registration(&ordinary, certified).is_err());
}
