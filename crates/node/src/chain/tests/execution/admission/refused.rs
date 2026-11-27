use super::*;

/// Full verifier without a dataset, so anything that reaches TenQ reports DatasetMissing.
fn unmined(node: &CutEngine, marker: u8) -> (WorkHeader, WorkBody) {
    let rules = node.chain().rules().genesis().execution_rules();
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        Vec::new(),
        rules.work_body(),
    )
    .unwrap();
    let header = WorkHeader::new(
        rules.chain_id(),
        node.work_anchor().expect("an anchor").work_ref(),
        body.parents_root(),
        body.payload_root(),
        u32::try_from(body.encode().len()).unwrap(),
        rules.work_mass().payload_mass(&body).unwrap(),
        RewardLock::key_mldsa65([7; 40]).unwrap(),
        [marker; 32],
        [marker.wrapping_add(1); 32],
    )
    .unwrap();
    (header, body)
}

fn blind_pool(node: &mut CutEngine) {
    let anchor = epoch_anchor(node);
    node.pool_mut()
        .prepare_cache(anchor)
        .expect("the epoch cache");
    node.pool_mut().blind();
}

/// The TenQ anchor of work admitted at registration height 2.
fn epoch_anchor(node: &CutEngine) -> TenQAnchor {
    let anchor = node
        .pool()
        .anchors()
        .resolve(node.work_anchor().expect("an anchor").work_ref(), 2)
        .expect("the anchor resolves");
    node.chain()
        .rules()
        .genesis()
        .execution_rules()
        .tenq_anchor(anchor)
        .expect("a TenQ anchor")
}

/// Commitments that do not describe the body. No height makes it admissible.
pub(super) fn malformed(node: &CutEngine, marker: u8) -> (WorkHeader, WorkBody) {
    let (header, body) = unmined(node, marker);
    let header = WorkHeader::new(
        header.chain_id(),
        header.work_ref(),
        header.parents_root(),
        header.payload_root(),
        header.payload_length(),
        header.payload_mass() + 1,
        header.reward_lock(),
        header.nonce(),
        header.extranonce(),
    )
    .unwrap();
    (header, body)
}

#[test]
fn an_epoch_without_its_dataset_is_checked_from_its_cache_until_the_dataset_arrives() {
    let path = directory("verifier-mode");
    let mut node = engine(&path);
    node.advance().unwrap();
    node.pool_mut().set_verifier(TenQVerifier::Full);

    let anchor = epoch_anchor(&node);
    let cache = node.pool_mut().prepare_cache(anchor).unwrap();
    assert_eq!(
        cache.verifier(),
        TenQVerifier::Auto,
        "work of a new epoch must not wait for its dataset"
    );

    let dataset = cache.build_dataset_parallel(2).unwrap();
    node.pool_mut()
        .attach_dataset(TenQCacheKey::from_anchor(anchor), dataset)
        .unwrap();
    assert_eq!(
        node.pool_mut().prepare_cache(anchor).unwrap().verifier(),
        TenQVerifier::Full
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_blind_pool_reports_a_missing_dataset() {
    let path = directory("verifier-blind");
    let mut node = engine(&path);
    node.advance().unwrap();
    blind_pool(&mut node);

    let (header, body) = unmined(&node, 5);
    let error = node
        .pool_mut()
        .admit_raw_at(2, header, body)
        .expect_err("no dataset is resident");
    assert!(
        matches!(
            error,
            WorkPoolError::Registration(WorkRegistrationError::TenQ(TenQError::DatasetMissing))
        ),
        "the probe the tests below rely on no longer works: {error}"
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn an_unknown_anchor_is_refused_before_any_evaluation() {
    let path = directory("cheap-anchor");
    let mut node = engine(&path);
    node.advance().unwrap();
    blind_pool(&mut node);

    let (header, body) = unmined(&node, 6);
    let stranger = WorkHeader::new(
        header.chain_id(),
        tenrai_primitives::Hash384([0xab; 48]),
        header.parents_root(),
        header.payload_root(),
        header.payload_length(),
        header.payload_mass(),
        header.reward_lock(),
        [6; 32],
        [7; 32],
    )
    .unwrap();
    let error = node
        .pool_mut()
        .admit_raw_at(2, stranger, body)
        .expect_err("the anchor is unknown");
    assert!(
        matches!(error, WorkPoolError::Anchor(_)),
        "anchor resolution must come first: {error}"
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_registration_height_outside_the_window_is_refused_before_evaluation() {
    let path = directory("cheap-window");
    let mut node = engine(&path);
    node.advance().unwrap();
    blind_pool(&mut node);

    let (header, body) = unmined(&node, 7);
    let error = node
        .pool_mut()
        .admit_raw_at(1, header, body)
        .expect_err("the height is not in the window");
    assert!(
        !matches!(
            error,
            WorkPoolError::Registration(WorkRegistrationError::TenQ(_))
        ),
        "the window check must come before the hash: {error}"
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_body_that_does_not_match_its_header_is_refused_before_evaluation() {
    let path = directory("cheap-body");
    let mut node = engine(&path);
    node.advance().unwrap();
    blind_pool(&mut node);

    let (header, _) = unmined(&node, 8);
    let rules = node.chain().rules().genesis().execution_rules();
    let other = WorkBody::new(
        ParentSet::new(vec![tenrai_primitives::Hash384([4; 48])]).unwrap(),
        Vec::new(),
        rules.work_body(),
    )
    .unwrap();
    let error = node
        .pool_mut()
        .admit_raw_at(2, header, other)
        .expect_err("the body does not match");
    assert!(
        !matches!(
            error,
            WorkPoolError::Registration(WorkRegistrationError::TenQ(_))
        ),
        "the commitments must be checked before the hash: {error}"
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_locally_unverifiable_block_is_not_remembered_as_invalid() {
    let path = directory("policy-not-defect");
    let mut node = engine(&path);
    node.advance().unwrap();
    blind_pool(&mut node);

    let (header, body) = unmined(&node, 11);
    assert!(node.pool_mut().admit_raw_at(2, header, body).is_err());
    assert_eq!(
        node.pool().rejected(),
        0,
        "a missing dataset is local policy"
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_block_already_held_is_refused_before_evaluation() {
    let path = directory("cheap-duplicate");
    let mut node = engine(&path);
    node.advance().unwrap();
    let block_id = mine_to(&mut node, 2, [7; 40], 0);
    assert!(node.pool().get(block_id).is_some());

    blind_pool(&mut node);
    let held = node.pool().get(block_id).expect("the block is held");
    let (header, body) = (held.header.clone(), held.body.clone());
    assert!(
        matches!(
            node.pool_mut().admit_raw_at(2, header, body),
            Err(WorkPoolError::Duplicate)
        ),
        "a second copy must not be verified again"
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_body_that_cannot_fit_the_pool_is_refused_before_evaluation() {
    let path = directory("cheap-pool-capacity");
    let mut node = engine(&path);
    node.advance().unwrap();
    blind_pool(&mut node);

    let (header, body) = unmined(&node, 12);
    let oversized = WorkHeader::new(
        header.chain_id(),
        header.work_ref(),
        header.parents_root(),
        header.payload_root(),
        u32::MAX,
        header.payload_mass(),
        header.reward_lock(),
        header.nonce(),
        header.extranonce(),
    )
    .unwrap();
    assert!(matches!(
        node.pool_mut().admit_raw_at(2, oversized, body),
        Err(WorkPoolError::ByteBudget)
    ));
    assert_eq!(node.pool().rejected(), 0);

    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_block_that_failed_verification_is_not_verified_twice() {
    let path = directory("rejected-cache");
    let mut node = engine(&path);
    node.advance().unwrap();
    blind_pool(&mut node);

    let (header, body) = malformed(&node, 9);
    assert!(
        node.pool_mut()
            .admit_raw_at(2, header.clone(), body.clone())
            .is_err()
    );
    assert_eq!(node.pool().rejected(), 1, "the failure was remembered");

    assert!(
        matches!(
            node.pool_mut().admit_raw_at(2, header, body),
            Err(WorkPoolError::AlreadyRejected)
        ),
        "resending it must not buy another evaluation"
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_foreign_body_cannot_condemn_the_real_block() {
    let path = directory("rejected-foreign-body");
    let mut node = engine(&path);
    node.advance().unwrap();
    blind_pool(&mut node);

    let (header, body) = unmined(&node, 10);
    let rules = node.chain().rules().genesis().execution_rules();
    let foreign = WorkBody::new(
        ParentSet::new(vec![tenrai_primitives::Hash384([10; 48])]).unwrap(),
        Vec::new(),
        rules.work_body(),
    )
    .unwrap();
    assert!(
        node.pool_mut()
            .admit_raw_at(2, header.clone(), foreign)
            .is_err()
    );
    assert_eq!(node.pool().rejected(), 0);

    let error = node
        .pool_mut()
        .admit_raw_at(2, header, body)
        .expect_err("no dataset is resident");
    assert!(
        matches!(
            error,
            WorkPoolError::Registration(WorkRegistrationError::TenQ(TenQError::DatasetMissing))
        ),
        "the real body must still be evaluated: {error}"
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn the_rejection_memory_is_bounded() {
    let path = directory("rejected-bound");
    let mut node = engine(&path);
    node.advance().unwrap();
    blind_pool(&mut node);

    let limit = node.chain().rules().genesis().queue_limits().max_entries as usize;
    for marker in 0..64_u8 {
        let (header, body) = malformed(&node, marker);
        let _ = node.pool_mut().admit_raw_at(2, header, body);
    }
    assert!(node.pool().rejected() > 1, "the failures were remembered");
    assert!(
        node.pool().rejected() <= limit,
        "a peer must not be able to grow it without bound"
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_dataset_for_an_unknown_epoch_is_refused() {
    let path = directory("dataset-unknown");
    let mut node = engine(&path);
    node.advance().unwrap();

    let key = TenQCacheKey::from_anchor(
        node.chain()
            .rules()
            .genesis()
            .execution_rules()
            .tenq_anchor(
                node.pool()
                    .anchors()
                    .resolve(node.work_anchor().unwrap().work_ref(), 2)
                    .unwrap(),
            )
            .unwrap(),
    );
    assert!(
        node.pool_mut()
            .attach_dataset(key, std::sync::Arc::new(Vec::new()))
            .is_err(),
        "an empty dataset is not a cache"
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn pow_valid_work_with_an_invalid_anchor_spend_is_rejected_before_pooling() {
    let path = directory("raw-work-anchor-authorization");
    let mut node = engine(&path);
    node.advance().unwrap();
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        vec![unknown_payment(&node, 0, MAX_TRANSACTION_VALIDITY_CUTS)],
        node.chain().rules().genesis().execution_rules().work_body(),
    )
    .unwrap();

    for nonce in 0_u32..4_096 {
        let header = header_for_body(&node, &body, nonce);
        match node.admit_live_work(header.clone(), body.clone()) {
            Err(crate::chain::engine::CutEngineError::Pool(WorkPoolError::Registration(_))) => {
                continue;
            }
            Err(crate::chain::engine::CutEngineError::RawWorkAuthorization(error)) => {
                assert!(error.is_invalid());
                assert!(node.pool().is_empty());
                let remembered = node.pool().rejected();
                assert!(remembered > 0);
                assert!(matches!(
                    node.admit_live_work(header, body),
                    Err(crate::chain::engine::CutEngineError::Pool(
                        WorkPoolError::AlreadyRejected
                    ))
                ));
                assert_eq!(node.pool().rejected(), remembered);
                drop(node);
                let _ = std::fs::remove_dir_all(&path);
                return;
            }
            Ok(()) => panic!("a work block with a missing anchored input was admitted"),
            Err(error) => panic!("unexpected work admission error: {error}"),
        }
    }
    panic!("no nonce met the development target within the probe budget");
}

#[test]
fn future_dated_work_within_its_anchor_window_enters_availability() {
    let path = directory("future-dated-work");
    let fixture = funded_manifest();
    let mut node =
        CutEngine::new(ChainStore::open(&path, &fixture.manifest).unwrap(), seats()).unwrap();
    node.advance().unwrap();
    let availability_height = node.work_anchor().unwrap().finalized_height() + 1;
    let transaction = signed_payment_at(
        &node,
        fixture.outpoint,
        fixture.amount,
        &fixture.owner,
        availability_height + 1,
    );
    let transaction_id = transaction.transaction_id();
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        vec![transaction],
        node.chain().rules().genesis().execution_rules().work_body(),
    )
    .unwrap();

    for nonce in 0_u32..4_096 {
        let header = header_for_body(&node, &body, nonce);
        let block_id = header.block_id();
        match node.admit_live_work(header, body.clone()) {
            Err(crate::chain::engine::CutEngineError::Pool(WorkPoolError::Registration(
                WorkRegistrationError::TenQ(_),
            ))) => continue,
            Ok(()) => {
                assert!(node.pool().get(block_id).is_some());
                assert_eq!(
                    node.local_transaction_status(transaction_id)
                        .expect("raw work updates the advisory tracker")
                        .lifecycle,
                    TransactionLifecycle::Receiving
                );

                let available = node.advance_detailed().unwrap();
                assert_eq!(
                    available
                        .payload
                        .availability_admissions
                        .iter()
                        .map(|work| work.header.block_id())
                        .collect::<Vec<_>>(),
                    vec![block_id]
                );

                let registered = node.advance_detailed().unwrap();
                assert_eq!(
                    registered
                        .payload
                        .registrations
                        .iter()
                        .map(|work| work.header.block_id())
                        .collect::<Vec<_>>(),
                    vec![block_id]
                );
                assert_eq!(
                    node.local_transaction_status(transaction_id)
                        .expect("registration keeps the advisory tracker")
                        .lifecycle,
                    TransactionLifecycle::Registered
                );

                node.advance().unwrap();
                assert_eq!(
                    finalized_status_from_store(node.chain(), transaction_id)
                        .unwrap()
                        .expect("execution records the finalized transaction")
                        .lifecycle,
                    TransactionLifecycle::Finalized
                );
                drop(node);
                let _ = std::fs::remove_dir_all(&path);
                return;
            }
            Err(error) => panic!("unexpected work admission error: {error}"),
        }
    }
    panic!("no nonce met the development target within the probe budget");
}

#[test]
fn work_valid_after_its_anchor_window_is_rejected_before_pooling() {
    let path = directory("future-work-after-window");
    let mut node = engine(&path);
    node.advance().unwrap();
    let anchor = node.work_anchor().unwrap();
    let valid_from = anchor.finalized_height() + anchor.registration_window_heights() + 1;
    let transaction = unknown_payment(
        &node,
        valid_from,
        valid_from + MAX_TRANSACTION_VALIDITY_CUTS,
    );
    let transaction_id = transaction.transaction_id();
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        vec![transaction],
        node.chain().rules().genesis().execution_rules().work_body(),
    )
    .unwrap();

    for nonce in 0_u32..4_096 {
        let header = header_for_body(&node, &body, nonce);
        let rejected_before = node.pool().rejected();
        match node.admit_live_work(header.clone(), body.clone()) {
            Err(crate::chain::engine::CutEngineError::Pool(WorkPoolError::Registration(
                WorkRegistrationError::TenQ(_),
            ))) => continue,
            Err(crate::chain::engine::CutEngineError::Pool(WorkPoolError::Availability(
                AvailabilityTransitionError::TransactionValidityAfterWindow,
            ))) => {
                assert!(node.pool().is_empty());
                assert!(node.pool().rejected() > rejected_before);
                assert!(node.local_transaction_status(transaction_id).is_none());
                assert!(matches!(
                    node.admit_live_work(header, body),
                    Err(crate::chain::engine::CutEngineError::Pool(
                        WorkPoolError::AlreadyRejected
                    ))
                ));
                drop(node);
                let _ = std::fs::remove_dir_all(&path);
                return;
            }
            Ok(()) => panic!("unregisterable work was admitted"),
            Err(error) => panic!("unexpected work admission error: {error}"),
        }
    }
    panic!("no nonce met the development target within the probe budget");
}
