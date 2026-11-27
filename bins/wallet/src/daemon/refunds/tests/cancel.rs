use super::*;

#[tokio::test]
async fn durable_cancel_survives_old_signed_checkpoint_restore_and_never_recreates_terminal_holds()
{
    for fail_registry_write in [false, true] {
        let harness = harness(9).await;
        let mut session = harness.session().await;
        let operation = OperationLock::acquire(&harness.vault).unwrap();
        let enrolled = enroll(&mut session, &operation).await;
        let original = checkpoint(&session, &enrolled, 1, 2, 8, None);
        remember(&mut session, &operation, &original);
        let old = std::fs::read(Store::path(&harness.vault)).unwrap();
        if fail_registry_write {
            let cancel = session
                .wallet
                .get()
                .unwrap()
                .authorize_refund_watch(&RefundWatchRecord::Cancel {
                    intent: original.intent().clone(),
                    attempt: 1,
                    wire: original.wire().map(<[u8]>::to_vec),
                })
                .unwrap();
            session
                .with_public_account_journal(0, |journal| journal.stop_refund_watch(&cancel))
                .unwrap();
        } else {
            refund_watch::cancel(&session, &operation, original.intent_id()).unwrap();
            std::fs::write(Store::path(&harness.vault), old).unwrap();
        }
        drop(session);
        let state = state(harness.session().await);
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
        assert_eq!(harness.posts(), 0);
        assert!(session.refund_attempt(&original).unwrap().stop.is_some());
        drop(session);
        drop(state);
        let restored = harness.session().await;
        assert!(
            restored.reserved().is_empty(),
            "signed stale Prepared must not resurrect a closed global claim"
        );
        assert_eq!(harness.posts(), 0);
    }
}

#[tokio::test]
async fn cancellation_after_the_peer_received_a_post_retains_the_exact_original_until_qc_closure() {
    let harness = harness(2).await;
    let mut session = harness.session().await;
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    let enrolled = enroll(&mut session, &operation).await;
    let original = checkpoint(&session, &enrolled, 1, 2, 8, None);
    remember(&mut session, &operation, &original);
    let expected = refund_watch::authority::prepared(&original).unwrap();
    harness.delay_posts();
    let state = state(session);
    let mut session = state.session.lock().await;
    let mut registry = Store::load(&harness.vault).unwrap();
    let mut budget = FinalityPollBudget::default();
    let mut pending = Box::pin(process(
        &state,
        &mut session,
        &operation,
        &mut registry,
        &original,
        &mut budget,
    ));
    tokio::select! {
        result=&mut pending=>panic!("the delayed POST completed before cancellation: {result:?}"),
        ()=harness.post_observed()=>{},
    }
    drop(pending);
    assert_eq!(session.waiting().next().unwrap(), &expected);
    assert_eq!(session.reserved(), BTreeSet::from([point()]));
    drop(session);
    drop(state);
    let restored = harness.session().await;
    assert_eq!(restored.waiting().next().unwrap(), &expected);
    assert_eq!(harness.posts(), 1);
}

#[tokio::test]
async fn restoring_signed_enrollment_after_owner_cancel_never_creates_its_first_refund() {
    let harness = harness(9).await;
    let mut session = harness.session().await;
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    let enrolled = enroll(&mut session, &operation).await;
    let old = std::fs::read(Store::path(&harness.vault)).unwrap();
    refund_watch::cancel(&session, &operation, enrolled.intent_id()).unwrap();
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
    assert!(session.refund_attempt(&enrolled).unwrap().stop.is_some());
    assert!(session.reserved().is_empty());
    assert_eq!(session.refund_attempt(&enrolled).unwrap().number, 0);
    assert_eq!(harness.posts(), 0);
}
