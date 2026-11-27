use super::*;

#[test]
fn revalidation_preserves_expiry_as_a_distinct_local_status() {
    let expired = CutEngineError::TransactionAdmission(TransactionAdmissionError::Expired);
    let evidence = CutEngineError::TransactionAdmission(TransactionAdmissionError::Stake(
        StakeAdmissionError::Evidence(EvidenceVerificationError::OutsideWindow),
    ));
    let dropped = CutEngineError::TransactionAdmission(TransactionAdmissionError::Stake(
        StakeAdmissionError::MissingPosition,
    ));

    assert_eq!(
        stateful_mempool_disposition(&expired),
        Some(StatefulMempoolDisposition::Expired)
    );
    assert_eq!(
        stateful_mempool_disposition(&evidence),
        Some(StatefulMempoolDisposition::Expired)
    );
    assert_eq!(
        stateful_mempool_disposition(&dropped),
        Some(StatefulMempoolDisposition::Dropped)
    );
    let settled = CutEngineError::TransactionAdmission(TransactionAdmissionError::EvidenceSettled);
    assert_eq!(
        stateful_mempool_disposition(&settled),
        Some(StatefulMempoolDisposition::Dropped),
        "a proof whose signer left after it was pooled goes"
    );
}

#[test]
fn the_pool_holds_a_proof_only_while_its_signer_is_registered() {
    use crate::chain::engine::tests::{directory, engine};

    let path = directory("evidence-target");
    let node = engine(&path);
    let chain = node.chain();
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    let state = view.state();
    let stake = PosState::from_roots(
        state.validator_registry_root(),
        state.stake_state_root(),
        state.pending_exit_root(),
    )
    .unwrap();
    let reader = view.state_nodes();
    let registered = view
        .successor_committee()
        .unwrap()
        .active()
        .first()
        .unwrap()
        .validator_id;

    assert!(require_evidence_target(None, &stake, &reader).is_ok());
    assert!(require_evidence_target(Some(registered), &stake, &reader).is_ok());
    assert!(matches!(
        require_evidence_target(Some(Hash384([0x5e; 48])), &stake, &reader),
        Err(CutEngineError::TransactionAdmission(
            TransactionAdmissionError::EvidenceSettled
        ))
    ));

    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}
