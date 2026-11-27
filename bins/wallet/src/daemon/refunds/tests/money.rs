use super::*;

#[tokio::test]
async fn qc_expired_unused_refund_replaces_only_its_original_and_retains_one_global_owner() {
    let harness = harness(9).await;
    let mut session = harness.session().await;
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    let enrolled = enroll(&mut session, &operation).await;
    let original = checkpoint(&session, &enrolled, 1, 2, 8, None);
    remember(&mut session, &operation, &original);
    let first = refund_watch::authority::prepared(&original).unwrap();
    let state = state(session);
    let mut session = state.session.lock().await;
    let mut registry = Store::load(&harness.vault).unwrap();
    let error = process(
        &state,
        &mut session,
        &operation,
        &mut registry,
        &original,
        &mut FinalityPollBudget::default(),
    )
    .await
    .unwrap_err();
    assert!(
        error.is::<transfer::OutcomeUnknown>(),
        "only the deliberately uncertain POST may fail: {error:#}"
    );
    assert!(session.ensure_private_journal_ready().is_ok());
    let latest = registry.find(original.intent_id()).unwrap();
    assert_eq!(latest.record().attempt(), 2);
    assert_ne!(
        latest
            .pending_transaction()
            .unwrap()
            .unwrap()
            .transaction_id(),
        first.transaction_id
    );
    assert_eq!(
        session.public_closed(&first).unwrap().unwrap().outcome,
        ClosedOutcome::ExpiredUnused
    );
    assert_eq!(session.waiting().count(), 1);
    assert_eq!(session.reserved(), BTreeSet::from([point()]));
    assert_eq!(harness.posts(), 1);
    let recovered = session.refund_attempt(latest).unwrap();
    assert_eq!(recovered.number, 2);
}

#[tokio::test]
async fn genuine_current_output_proof_finishes_a_refund_without_status_or_archive_history() {
    let harness = harness(2).await;
    let mut session = harness.session().await;
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    let enrolled = enroll(&mut session, &operation).await;
    let original = checkpoint(&session, &enrolled, 1, 2, 8, None);
    remember(&mut session, &operation, &original);
    let sent = refund_watch::authority::prepared(&original).unwrap();
    let tx = original.pending_transaction().unwrap().unwrap();
    let output = tx.body().outputs()[0];
    harness.switch_source(Proofs::new(3, |_| {
        vec![
            UtxoRecord::new(
                OutPoint {
                    transaction_id: sent.transaction_id,
                    output_index: 0,
                },
                output.amount,
                output.lock,
                3,
                UtxoSource::Regular,
            )
            .unwrap(),
        ]
    }));
    let state = state(session);
    let mut session = state.session.lock().await;
    let mut registry = Store::load(&harness.vault).unwrap();
    process(
        &state,
        &mut session,
        &operation,
        &mut registry,
        &original,
        &mut FinalityPollBudget::default(),
    )
    .await
    .unwrap();
    assert!(session.reserved().is_empty());
    assert!(matches!(
        session.public_closed(&sent).unwrap().unwrap().outcome,
        ClosedOutcome::Finalized { height: 3 }
    ));
    assert_eq!(harness.posts(), 0);
    drop(session);
    drop(state);
    assert!(harness.session().await.reserved().is_empty());
}

#[tokio::test]
async fn uncertain_exact_post_preserves_same_wire_and_global_claim_across_restart() {
    let harness = harness(2).await;
    let mut session = harness.session().await;
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    let enrolled = enroll(&mut session, &operation).await;
    let original = checkpoint(&session, &enrolled, 1, 2, 8, None);
    remember(&mut session, &operation, &original);
    let sent = refund_watch::authority::prepared(&original).unwrap();
    let state = state(session);
    let mut session = state.session.lock().await;
    let mut registry = Store::load(&harness.vault).unwrap();
    assert!(
        process(
            &state,
            &mut session,
            &operation,
            &mut registry,
            &original,
            &mut FinalityPollBudget::default()
        )
        .await
        .is_err()
    );
    assert_eq!(harness.posts(), 1);
    assert_eq!(session.waiting().next().unwrap(), &sent);
    drop(session);
    drop(state);
    let restored = harness.session().await;
    assert_eq!(restored.waiting().next().unwrap(), &sent);
    assert_eq!(restored.refund_attempt(&original).unwrap().number, 1);
}

#[tokio::test]
async fn eight_immutable_unused_originals_exhaust_the_budget_even_after_signed_registry_rollback() {
    let harness = harness(10).await;
    let mut session = harness.session().await;
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    let enrolled = enroll(&mut session, &operation).await;
    let old = std::fs::read(Store::path(&harness.vault)).unwrap();
    for number in 1..=MAX_REFUND_WATCH_ATTEMPTS {
        let from = u64::from(number) + 1;
        let current = checkpoint(&session, &enrolled, number, from, from, None);
        remember(&mut session, &operation, &current);
        let original = refund_watch::authority::prepared(&current).unwrap();
        let mut budget = FinalityPollBudget::default();
        let head = session.refund_head(&mut budget).await.unwrap().unwrap();
        let closure = session
            .refund_closure(&original, head, &mut budget)
            .await
            .unwrap()
            .unwrap();
        session
            .close_refund(&original, &closure, &operation)
            .unwrap();
    }
    std::fs::write(Store::path(&harness.vault), old).unwrap();
    drop(session);
    let state = state(harness.session().await);
    let mut session = state.session.lock().await;
    let mut registry = Store::load(&harness.vault).unwrap();
    process(
        &state,
        &mut session,
        &operation,
        &mut registry,
        &enrolled,
        &mut FinalityPollBudget::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        session.refund_attempt(&enrolled).unwrap().number,
        MAX_REFUND_WATCH_ATTEMPTS
    );
    assert!(session.reserved().is_empty());
    assert_eq!(harness.posts(), 0);
    assert_eq!(
        registry
            .find(enrolled.intent_id())
            .unwrap()
            .record()
            .attempt(),
        0,
        "rollback cannot replenish the sealed budget"
    );
}
#[tokio::test]
async fn certified_absence_after_expiry_closes_unknown_without_history_or_an_automatic_new_payment()
{
    let harness = harness(2).await;
    let mut session = harness.session().await;
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    let enrolled = enroll(&mut session, &operation).await;
    let original = checkpoint(&session, &enrolled, 1, 2, 8, None);
    remember(&mut session, &operation, &original);
    let sent = refund_watch::authority::prepared(&original).unwrap();
    harness.switch_source(Proofs::new(9, |_| vec![]));
    let state = state(session);
    let mut session = state.session.lock().await;
    let mut registry = Store::load(&harness.vault).unwrap();
    process(
        &state,
        &mut session,
        &operation,
        &mut registry,
        &original,
        &mut FinalityPollBudget::default(),
    )
    .await
    .unwrap();
    let receipt = session.public_closed(&sent).unwrap().unwrap();
    assert_eq!(receipt.outcome, ClosedOutcome::Unknown);
    assert_eq!(
        session
            .with_public_account_journal(session.account.account(), |journal| journal
                .public_original(&receipt))
            .unwrap(),
        Some(sent)
    );
    assert!(session.reserved().is_empty());
    assert_eq!(
        registry
            .find(original.intent_id())
            .unwrap()
            .record()
            .attempt(),
        1
    );
    assert_eq!(harness.posts(), 0);
    assert!(
        session.ensure_public_coins_current().is_err(),
        "certified spent floor blocks stale public planning"
    );
}
