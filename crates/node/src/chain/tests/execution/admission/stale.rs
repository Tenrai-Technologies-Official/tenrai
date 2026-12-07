use super::*;

fn unknown_exit(
    node: &CutEngine,
    valid_from_height: u64,
    valid_until_height: u64,
) -> WireTransaction {
    let rules = node.chain().rules().genesis().execution_rules();
    let body = TransactionBody::new(
        rules.protocol_version(),
        rules.chain_id(),
        rules.ledger().hash(),
        TransactionType::Exit,
        valid_from_height,
        valid_until_height,
        vec![OutPoint {
            transaction_id: Hash384([0xb6; 48]),
            output_index: 0,
        }],
        Vec::new(),
        Some(NativeOperation::Exit {
            validator_id: Hash384([0xc7; 48]),
            expected_owner_nonce: 0,
        }),
        rules.ledger().transaction_limits(),
    )
    .unwrap();
    WireTransaction::new(
        body,
        vec![
            Witness::referenced([0x33; MLDSA65_SIGNATURE_BYTES]),
            Witness::referenced([0x44; MLDSA65_SIGNATURE_BYTES]),
        ],
        rules.ledger().transaction_limits(),
    )
    .unwrap()
}

fn undersized_bond(
    node: &CutEngine,
    valid_from_height: u64,
    valid_until_height: u64,
) -> WireTransaction {
    let rules = node.chain().rules().genesis().execution_rules();
    let policy = node.chain().rules().genesis().stake_admission_policy();
    let body = TransactionBody::new(
        rules.protocol_version(),
        rules.chain_id(),
        rules.ledger().hash(),
        TransactionType::Bond,
        valid_from_height,
        valid_until_height,
        vec![OutPoint {
            transaction_id: Hash384([0xb7; 48]),
            output_index: 0,
        }],
        Vec::new(),
        Some(NativeOperation::Bond {
            validator_id: Hash384([0xc8; 48]),
            owner_lock: SpendLock::key_mldsa65([0x49; 40]).unwrap(),
            reward_lock: SpendLock::key_mldsa65([0x4a; 40]).unwrap(),
            amount: policy.minimum_delegation_atoms() - 1,
        }),
        rules.ledger().transaction_limits(),
    )
    .unwrap();
    WireTransaction::new(
        body,
        vec![
            Witness::referenced([0x35; MLDSA65_SIGNATURE_BYTES]),
            Witness::referenced([0x36; MLDSA65_SIGNATURE_BYTES]),
        ],
        rules.ledger().transaction_limits(),
    )
    .unwrap()
}

#[test]
fn stale_authorized_work_cannot_enter_the_pool() {
    let path = directory("stale-live-work-admission");
    let mut node = engine(&path);
    node.advance().unwrap();
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        Vec::new(),
        node.chain().rules().genesis().execution_rules().work_body(),
    )
    .unwrap();

    let prepared = (0_u32..4_096)
        .find_map(|nonce| {
            let header = header_for_body(&node, &body, nonce);
            match node.prepare_live_work(header, body.clone()) {
                Ok(prepared) => Some(prepared),
                Err(crate::chain::engine::CutEngineError::Pool(WorkPoolError::Registration(_))) => {
                    None
                }
                Err(error) => panic!("unexpected work admission error: {error}"),
            }
        })
        .expect("a nonce must meet the development target");
    assert_eq!(node.pool().cache_count(), 1);
    node.pool_mut().prune_unused_caches();
    assert_eq!(node.pool().cache_count(), 1);
    let authorized = prepared.authorize().unwrap();

    node.advance().unwrap();
    assert!(matches!(
        node.commit_live_work(authorized),
        Err(crate::chain::engine::CutEngineError::LiveWorkAdmissionStale)
    ));
    assert!(node.pool().is_empty());
    node.pool_mut().prune_unused_caches();
    assert_eq!(node.pool().cache_count(), 1);

    let prepared = (0_u32..4_096)
        .find_map(|nonce| {
            let header = header_for_body(&node, &body, nonce);
            match node.prepare_live_work(header, body.clone()) {
                Ok(prepared) => Some(prepared),
                Err(crate::chain::engine::CutEngineError::Pool(WorkPoolError::Registration(_))) => {
                    None
                }
                Err(error) => panic!("unexpected work admission error: {error}"),
            }
        })
        .expect("a fresh nonce must meet the development target");
    node.commit_live_work(prepared.authorize().unwrap())
        .unwrap();
    assert_eq!(node.pool().len(), 1);

    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

/// Tries `attempt` again while the store's expiry job holds the install lock, as the host does.
fn unless_store_busy<T>(
    mut attempt: impl FnMut() -> Result<T, crate::chain::engine::CutEngineError>,
) -> Result<T, crate::chain::engine::CutEngineError> {
    use crate::chain::bootstrap::ChainStoreError;
    use crate::chain::engine::CutEngineError;
    use tenrai_traidag_storage::FinalizedStateStoreError::Busy;
    loop {
        match attempt() {
            Err(
                CutEngineError::FinalizedState(Busy)
                | CutEngineError::Chain(ChainStoreError::FinalizedState(Busy)),
            ) => std::thread::yield_now(),
            result => return result,
        }
    }
}

#[test]
fn live_evidence_is_bound_to_the_block_and_predecessor() {
    use crate::chain::engine::{CutEngineError, LiveWorkEvidence};

    let path = directory("live-work-evidence");
    let mut node = engine(&path);
    node.advance().unwrap();
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        Vec::new(),
        node.chain().rules().genesis().execution_rules().work_body(),
    )
    .unwrap();
    let header = header_for_body(&node, &body, 0);
    let other = header_for_body(&node, &body, 1);
    assert!(matches!(
        unless_store_busy(|| {
            let evidence = LiveWorkEvidence::read(node.chain(), &header)?;
            node.try_prepare_live_work(&other, &body, evidence)
        }),
        Err(CutEngineError::LiveWorkAdmissionStale)
    ));

    assert!(matches!(
        unless_store_busy(|| {
            let evidence = LiveWorkEvidence::read(node.chain(), &header)?;
            node.advance().unwrap();
            node.try_prepare_live_work(&header, &body, evidence)
        }),
        Err(CutEngineError::LiveWorkAdmissionStale)
    ));
    assert!(node.pool().is_empty());
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_structurally_valid_unknown_spend_never_occupies_the_mempool() {
    let path = directory("transaction-admission");
    let mut node = engine(&path);
    node.advance().unwrap();
    let transaction = unknown_payment(&node, 0, MAX_TRANSACTION_VALIDITY_CUTS);

    let error = node
        .admit_transaction_bytes(&transaction.canonical_bytes())
        .expect_err("the input is absent from finalized state");
    assert!(matches!(
        error,
        crate::chain::engine::CutEngineError::TransactionAdmission(
            TransactionAdmissionError::Payment(PaymentError::MissingAnchorInput)
        )
    ));
    assert!(node.mempool().is_empty());
    assert_eq!(node.mempool().wire_bytes(), 0);
    assert_eq!(node.mempool().mass(), 0);
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn transactions_against_one_anchor_resolve_its_finalized_state_once() {
    let path = directory("admission-context");
    let mut node = engine(&path);
    node.advance().unwrap();
    let resolutions = || CONTEXT_RESOLUTIONS.with(std::cell::Cell::get);
    let before = resolutions();
    let refused = |node: &mut CutEngine| {
        let transaction = unknown_payment(node, 0, MAX_TRANSACTION_VALIDITY_CUTS);
        matches!(
            node.admit_transaction_bytes(&transaction.canonical_bytes()),
            Err(crate::chain::engine::CutEngineError::TransactionAdmission(
                TransactionAdmissionError::Payment(PaymentError::MissingAnchorInput)
            ))
        )
    };
    for _ in 0..3 {
        assert!(
            refused(&mut node),
            "each one is checked against the anchor state"
        );
    }
    assert_eq!(resolutions(), before + 1);

    node.advance().unwrap();
    assert!(refused(&mut node));
    assert_eq!(
        resolutions(),
        before + 2,
        "a new anchor resolves its own state"
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn an_expired_transaction_never_reaches_stateful_admission() {
    let path = directory("expired-transaction");
    let mut node = engine(&path);
    node.advance().unwrap();
    let transaction = unknown_payment(&node, 0, 1);

    let error = node
        .admit_transaction_bytes(&transaction.canonical_bytes())
        .expect_err("the next execution height is already outside its interval");
    assert!(matches!(
        error,
        crate::chain::engine::CutEngineError::TransactionAdmission(
            TransactionAdmissionError::Expired
        )
    ));
    assert!(node.mempool().is_empty());
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_future_payment_never_enters_the_mempool() {
    let path = directory("future-payment");
    let mut node = engine(&path);
    node.advance().unwrap();
    let next_height = node.work_anchor().unwrap().finalized_height() + 1;
    let transaction = unknown_payment(
        &node,
        next_height + 1,
        next_height + 1 + MAX_TRANSACTION_VALIDITY_CUTS,
    );

    let error = node
        .admit_transaction_bytes(&transaction.canonical_bytes())
        .expect_err("the validity interval has not opened");
    assert!(matches!(
        error,
        crate::chain::engine::CutEngineError::TransactionAdmission(
            TransactionAdmissionError::NotYetValid
        )
    ));
    assert!(node.mempool().is_empty());
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_future_stake_operation_never_enters_the_mempool() {
    let path = directory("future-stake");
    let mut node = engine(&path);
    node.advance().unwrap();
    let next_height = node.work_anchor().unwrap().finalized_height() + 1;
    let transaction = unknown_exit(
        &node,
        next_height + 1,
        next_height + 1 + MAX_TRANSACTION_VALIDITY_CUTS,
    );

    let error = node
        .admit_transaction_bytes(&transaction.canonical_bytes())
        .expect_err("the validity interval has not opened");
    assert!(matches!(
        error,
        crate::chain::engine::CutEngineError::TransactionAdmission(
            TransactionAdmissionError::NotYetValid
        )
    ));
    assert!(node.mempool().is_empty());
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn the_next_execution_height_is_inside_the_local_validity_boundary() {
    let path = directory("validity-boundary");
    let mut node = engine(&path);
    node.advance().unwrap();
    let next_height = node.work_anchor().unwrap().finalized_height() + 1;

    let payment = unknown_payment(&node, next_height, next_height);
    let payment_error = node
        .admit_transaction_bytes(&payment.canonical_bytes())
        .expect_err("the payment reaches stateful admission");
    assert!(matches!(
        payment_error,
        crate::chain::engine::CutEngineError::TransactionAdmission(
            TransactionAdmissionError::Payment(PaymentError::MissingAnchorInput)
        )
    ));

    let stake = unknown_exit(&node, next_height, next_height);
    let stake_error = node
        .admit_transaction_bytes(&stake.canonical_bytes())
        .expect_err("the stake operation reaches stateful admission");
    assert!(matches!(
        stake_error,
        crate::chain::engine::CutEngineError::TransactionAdmission(
            TransactionAdmissionError::Stake(StakeAdmissionError::MissingValidator)
        )
    ));
    assert!(node.mempool().is_empty());
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn undersized_delegation_never_reaches_anchor_state_admission() {
    let path = directory("undersized-delegation");
    let mut node = engine(&path);
    node.advance().unwrap();
    let next_height = node.work_anchor().unwrap().finalized_height() + 1;
    let transaction = undersized_bond(&node, next_height, next_height);

    let error = node
        .admit_transaction_bytes(&transaction.canonical_bytes())
        .expect_err("the consensus delegation floor rejects the transaction");
    assert!(matches!(
        error,
        crate::chain::engine::CutEngineError::TransactionAdmission(
            TransactionAdmissionError::Stake(StakeAdmissionError::DelegationMinimum)
        )
    ));
    assert!(node.mempool().is_empty());
    assert_eq!(node.mempool().wire_bytes(), 0);
    assert_eq!(node.mempool().mass(), 0);
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_stale_native_operation_is_removed_before_new_templates_are_issued() {
    let path = directory("stale-native-pool-entry");
    let mut node = engine(&path);
    node.advance().unwrap();
    let transaction = unknown_exit(&node, 0, MAX_TRANSACTION_VALIDITY_CUTS);
    let transaction_id = transaction.transaction_id();
    let wire_bytes = transaction.canonical_bytes().len();
    let mass = node
        .chain()
        .rules()
        .genesis()
        .execution_rules()
        .ledger()
        .mass_rules()
        .mass(&transaction)
        .unwrap();
    node.accept_admitted_transaction(
        transaction,
        wire_bytes,
        mass,
        MempoolFee::new(1, mass),
        false,
    )
    .unwrap();
    assert!(node.mempool().get(transaction_id).is_some());

    node.advance().unwrap();

    assert!(node.mempool().get(transaction_id).is_none());
    let template = node
        .work_template(SpendLock::key_mldsa65([0x71; 40]).unwrap(), 10)
        .unwrap();
    let body = WorkBody::from_bytes(
        &hex::decode(template.body_hex).unwrap(),
        node.chain().rules().genesis().execution_rules().work_body(),
    )
    .unwrap();
    assert!(body.transactions().is_empty());
    assert!(matches!(
        node.local_transaction_status(transaction_id),
        Some(status)
            if status.lifecycle == tenrai_client_api::TransactionLifecycle::Failed
                && status.failure == Some(tenrai_client_api::TransactionFailure::Dropped)
    ));

    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}
