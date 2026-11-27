//! Genuine conflicting QCs must halt before any paid closure becomes financially authoritative.
use super::*;
#[tokio::test]
async fn paid_item_qc_cannot_bypass_the_current_public_head_and_reopen_halt() {
    let first = Proofs::registration(2, false);
    let second = Proofs::registration(2, true);
    assert_ne!(first.head, second.head);
    assert_eq!(first.sent, second.sent);
    let harness = Harness::new(first).await;
    harness.registration_responses(&second, true);
    let mut session = harness.session().await;
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    session
        .remember(vec![harness.source.sent.clone()], &operation)
        .unwrap();
    assert!(session.settle_public(Some(&operation)).await.is_err());
    assert_eq!(session.reserved().len(), 1);
    assert!(session.ensure_private_journal_ready().is_err());
    assert_eq!(harness.posts(), 0);
    drop(session);
    assert!(
        harness.try_session().await.is_err(),
        "a new Session cannot erase the paid/current genuine-QC contradiction"
    );
}
#[tokio::test]
async fn paid_first_publisher_also_observes_genuine_current_qc_before_its_terminal_ack() {
    let first = Proofs::registration(2, false);
    let second = Proofs::registration(2, true);
    let harness = Harness::new(first).await;
    harness.registration_responses(&second, true);
    let mut session = harness.session().await;
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    session
        .remember(vec![harness.source.sent.clone()], &operation)
        .unwrap();
    drop(operation);
    let wallet = crate::private::PrivateWallet::of(&session).unwrap();
    let prepared = crate::private::PreparedRegistration::Funding {
        sent: harness.source.sent.clone(),
        maximum_fee_atoms: 1_000_000,
        dry_run: false,
        trust: harness.source.trust,
        finality: tenrai_traidag::FinalityTracker::from_trust_root(harness.source.trust).unwrap(),
    };
    assert!(
        crate::private::publish_registration(&wallet, prepared, true)
            .await
            .is_err()
    );
    assert!(
        session.reload_public_pending().is_err(),
        "first-publisher contradiction is durably sealed"
    );
    assert_eq!(session.reserved().len(), 1);
    assert_eq!(harness.posts(), 1);
    drop(session);
    assert!(harness.try_session().await.is_err());
}
#[tokio::test]
async fn registration_wrong_genesis_refuses_before_http_and_never_fabricates_a_halt() {
    let source = Proofs::registration(2, true);
    let harness = Harness::new(source).await;
    let session = harness.session().await;
    let other = fixture::Basis::with_validator(24);
    assert_ne!(
        other.trust.descriptor().genesis_id(),
        harness.source.trust.descriptor().genesis_id()
    );
    let mut public = tenrai_wallet::PublicSendVerifier::new(harness.source.trust).unwrap();
    let mut private = tenrai_wallet::RegistrationExecutionVerifier::new(other.trust).unwrap();
    assert!(
        private
            .poll_public_with_budget(
                &mut public,
                &session.service,
                &harness.source.sent,
                &mut tenrai_wallet::FinalityPollBudget::default()
            )
            .await
            .is_err()
    );
    assert!(public.conflict().is_none());
    assert_eq!(harness.cuts(), 0);
    assert_eq!(harness.posts(), 0);
    assert!(
        tenrai_wallet::PublicSendVerifier::from_finality(
            harness.source.trust,
            tenrai_traidag::FinalityTracker::from_trust_root(other.trust).unwrap()
        )
        .is_err()
    );
    assert!(session.ensure_private_journal_ready().is_ok());
}

#[tokio::test]
async fn a_resigned_malformed_item_qc_never_halts_a_later_honest_peer() {
    let first = Proofs::registration(2, false);
    let mut malformed = Proofs::registration(2, true);
    let mut proof = hex::decode(malformed.cut["proof"].as_str().unwrap()).unwrap();
    let last = proof.len() - 1;
    proof[last] ^= 1;
    malformed.cut["proof"] = serde_json::json!(hex::encode(proof));
    let harness = Harness::new(first).await;
    harness.registration_responses(&malformed, true);
    let mut session = harness.session().await;
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    session
        .remember(vec![harness.source.sent.clone()], &operation)
        .unwrap();
    assert!(
        session
            .settle_public(Some(&operation))
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        session
            .public_state
            .verifier
            .as_ref()
            .unwrap()
            .conflict()
            .is_none()
    );
    assert!(session.ensure_private_journal_ready().is_ok());
    assert_eq!(session.reserved().len(), 1);
    drop(operation);
    harness.registration_responses(&harness.source, false);
    let lock = hex::encode(SpendLock::key_mldsa65([9; 40]).unwrap().as_bytes());
    assert!(
        session
            .work_reward_evidence(&Hash384([77; 48]).to_hex(), Some(&lock), None, 0)
            .await
            .is_ok()
    );
    assert!(session.ensure_private_journal_ready().is_ok());
    assert_eq!(harness.posts(), 0);
}
