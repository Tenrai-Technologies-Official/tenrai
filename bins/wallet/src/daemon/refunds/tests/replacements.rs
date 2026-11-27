//! Real signed originals, QC/source proofs and SQLite/marker faults. No consensus execution mock.
use super::*;
use crate::private_pending::Journal;

async fn unused(
    session: &mut Session,
    operation: &OperationLock,
    enrolled: &SignedRefundWatchRecord,
) -> SignedRefundWatchRecord {
    let original = checkpoint(session, enrolled, 1, 2, 8, None);
    remember(session, operation, &original);
    let sent = refund_watch::authority::prepared(&original).unwrap();
    let mut budget = FinalityPollBudget::default();
    let head = session.refund_head(&mut budget).await.unwrap().unwrap();
    let proof = session
        .refund_closure(&sent, head, &mut budget)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        proof.outcome(),
        tenrai_wallet::PublicClosureOutcome::ExpiredUnused
    ));
    session.close_refund(&sent, &proof, operation).unwrap();
    original
}

#[tokio::test]
async fn ordinary_request_cannot_append_after_a_genuine_unused_original() {
    let harness = harness(9).await;
    let mut session = harness.session().await;
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    let enrolled = enroll(&mut session, &operation).await;
    let original = checkpoint(&session, &enrolled, 1, 2, 8, None);
    let mut sent = refund_watch::authority::prepared(&original).unwrap();
    sent.kind = "native_sweep".into();
    let id = "ordinary-refund-looking-wire";
    let fingerprint = Hash384([79; 48]).to_hex();
    session
        .with_public_account_journal(0, |journal| {
            journal.bind_public_request(id, &fingerprint, &[])?;
            journal.append_public_request(id, &fingerprint, std::slice::from_ref(&sent))?;
            Ok(())
        })
        .unwrap();
    let mut budget = FinalityPollBudget::default();
    let head = session.refund_head(&mut budget).await.unwrap().unwrap();
    let proof = session
        .refund_closure(&sent, head, &mut budget)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        proof.outcome(),
        tenrai_wallet::PublicClosureOutcome::ExpiredUnused
    ));
    session.close_refund(&sent, &proof, &operation).unwrap();
    let next = checkpoint(&session, &enrolled, 2, 10, 20, None);
    let mut next_sent = refund_watch::authority::prepared(&next).unwrap();
    next_sent.kind = "native_sweep".into();
    let error = session
        .with_public_account_journal(0, |journal| {
            journal.append_public_request(id, &fingerprint, &[next_sent])
        })
        .unwrap_err();
    assert!(format!("{error:#}").contains("unknown/failed original prefix"));
    drop(session);
    let reopened = harness.session().await;
    assert!(reopened.reserved().is_empty());
    assert_eq!(harness.posts(), 0);
}

#[tokio::test]
async fn unused_replacement_rejects_overlapping_validity_without_reactivating_closed_input() {
    let harness = harness(9).await;
    let mut session = harness.session().await;
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    let enrolled = enroll(&mut session, &operation).await;
    unused(&mut session, &operation, &enrolled).await;
    let overlapping = checkpoint(&session, &enrolled, 2, 8, 20, None);
    let trust = session.operations_trust().unwrap();
    let error = session
        .with_public_account_journal(0, |journal| {
            journal.append_refund_original(&overlapping, trust, session.wallet.get()?)
        })
        .unwrap_err();
    assert!(format!("{error:#}").contains("nonoverlapping"));
    drop(session);
    let reopened = harness.session().await;
    assert_eq!(reopened.refund_attempt(&enrolled).unwrap().number, 1);
    assert!(reopened.reserved().is_empty());
    assert_eq!(harness.posts(), 0);
}

#[tokio::test]
async fn cancellation_committed_after_a_stale_history_read_blocks_atomic_replacement() {
    let harness = harness(9).await;
    let mut session = harness.session().await;
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    let enrolled = enroll(&mut session, &operation).await;
    let original = unused(&mut session, &operation, &enrolled).await;
    let stale = session.refund_attempt(&original).unwrap();
    assert_eq!(stale.number, 1);
    assert!(stale.stop.is_none());
    let replacement = checkpoint(&session, &enrolled, 2, 10, 20, None);
    refund_watch::cancel(&session, &operation, original.intent_id()).unwrap();
    let trust = session.operations_trust().unwrap();
    let error = session
        .with_public_account_journal(0, |journal| {
            journal.append_refund_original(&replacement, trust, session.wallet.get()?)
        })
        .unwrap_err();
    assert!(format!("{error:#}").contains("cancellation"));
    drop(session);
    let reopened = harness.session().await;
    let current = reopened.refund_attempt(&original).unwrap();
    assert_eq!(current.number, 1);
    assert!(current.stop.is_some());
    assert!(reopened.reserved().is_empty());
    assert_eq!(harness.posts(), 0);
}

#[tokio::test]
async fn lost_replacement_marker_ack_keeps_one_exact_original_and_recovers_once_after_reopen() {
    let harness = harness(9).await;
    let mut session = harness.session().await;
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    let enrolled = enroll(&mut session, &operation).await;
    unused(&mut session, &operation, &enrolled).await;
    let replacement = checkpoint(&session, &enrolled, 2, 10, 20, None);
    let expected = refund_watch::authority::prepared(&replacement).unwrap();
    let mut registry = Store::load(&harness.vault).unwrap();
    registry.replace(replacement.clone()).unwrap();
    registry.save(&operation).unwrap();
    let trust = session.operations_trust().unwrap();
    let error = session
        .with_public_account_journal(0, |journal| {
            journal.fail_next_refund_ack();
            journal.append_refund_original(&replacement, trust, session.wallet.get()?)
        })
        .unwrap_err();
    assert!(format!("{error:#}").contains("post-commit marker failure"));
    assert!(session.ensure_private_journal_ready().is_err());
    assert_eq!(harness.posts(), 0);
    drop(session);
    let reopened = harness.session().await;
    let current = reopened.refund_attempt(&replacement).unwrap();
    assert_eq!(current.number, 2);
    let Some(PublicRecovery::Active(sent)) = current.latest else {
        panic!("lost original")
    };
    assert_eq!(sent, expected);
    assert_eq!(reopened.waiting().count(), 1);
    assert_eq!(reopened.reserved(), BTreeSet::from([point()]));
    assert_eq!(reopened.refund_attempt(&replacement).unwrap().number, 2);
    assert_eq!(reopened.waiting().next(), Some(&expected));
    assert_eq!(harness.posts(), 0);
}

#[tokio::test]
async fn caller_trust_or_another_wallet_cannot_authorize_this_journal() {
    let harness = harness(9).await;
    let mut session = harness.session().await;
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    let enrolled = enroll(&mut session, &operation).await;
    let original = checkpoint(&session, &enrolled, 1, 2, 8, None);
    let trust = session.operations_trust().unwrap();
    let owner = session.wallet.get().unwrap();
    let key = session.operations_key().unwrap();
    let fresh_poison = || Arc::new(std::sync::atomic::AtomicBool::new(false));
    let wrong_account = Journal::new(&harness.vault, 1, &key, fresh_poison()).unwrap();
    assert!(
        wrong_account
            .check_refund_owner(&original, trust, owner)
            .is_err()
    );
    let wrong_key = owner
        .operations_key(session.chain_id(), Hash384([81; 48]))
        .unwrap();
    let wrong_genesis = Journal::new(&harness.vault, 0, &wrong_key, fresh_poison()).unwrap();
    assert!(
        wrong_genesis
            .check_refund_owner(&original, trust, owner)
            .is_err()
    );
    let wrong_key = owner
        .operations_key(Hash384([82; 48]), trust.descriptor().genesis_id())
        .unwrap();
    let wrong_chain = Journal::new(&harness.vault, 0, &wrong_key, fresh_poison()).unwrap();
    assert!(
        wrong_chain
            .check_refund_owner(&original, trust, owner)
            .is_err()
    );
    let foreign = Wallet::create(
        harness.vault.with_file_name("unrelated-test.vault"),
        b"unrelated-test-password",
        tenrai_wallet::MnemonicWords::TwentyFour,
        "",
    )
    .unwrap()
    .into_wallet();
    let journal = Journal::new(&harness.vault, 0, &key, fresh_poison()).unwrap();
    assert!(
        journal
            .check_refund_owner(&original, trust, &foreign)
            .is_err()
    );
    let foreign_key = foreign
        .operations_key(session.chain_id(), trust.descriptor().genesis_id())
        .unwrap();
    let foreign_journal = Journal::new(&harness.vault, 0, &foreign_key, fresh_poison()).unwrap();
    assert!(
        foreign_journal
            .check_refund_owner(&original, trust, owner)
            .is_err(),
        "matching owner signature alone cannot replace the journal's full-wallet key"
    );
    let other_trust = tenrai_traidag::compiled_trusted_genesis_finality_bundle(
        tenrai_traidag::Network::Development,
    )
    .unwrap();
    assert!(
        journal
            .check_refund_owner(&original, other_trust, owner)
            .is_err()
    );
    assert!(journal.check_refund_owner(&original, trust, owner).is_ok());
    assert_eq!(session.refund_attempt(&enrolled).unwrap().number, 0);
    assert!(session.reserved().is_empty());
    assert_eq!(harness.posts(), 0);
}

#[tokio::test]
async fn unknown_or_finalized_original_can_never_be_refund_replacement_authority() {
    for finalized in [false, true] {
        let harness = harness(2).await;
        let mut session = harness.session().await;
        let operation = OperationLock::acquire(&harness.vault).unwrap();
        let enrolled = enroll(&mut session, &operation).await;
        let original = checkpoint(&session, &enrolled, 1, 2, 8, None);
        remember(&mut session, &operation, &original);
        let sent = refund_watch::authority::prepared(&original).unwrap();
        let tx = original.pending_transaction().unwrap().unwrap();
        let output = tx.body().outputs()[0];
        harness.switch_source(Proofs::new(if finalized { 3 } else { 9 }, |_| {
            if finalized {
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
            } else {
                vec![]
            }
        }));
        let mut budget = FinalityPollBudget::default();
        let head = session.refund_head(&mut budget).await.unwrap().unwrap();
        let proof = session
            .refund_closure(&sent, head, &mut budget)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            proof.outcome(),
            if finalized {
                tenrai_wallet::PublicClosureOutcome::Finalized { height: 3 }
            } else {
                tenrai_wallet::PublicClosureOutcome::Unknown
            }
        );
        session.close_refund(&sent, &proof, &operation).unwrap();
        let replacement = checkpoint(&session, &enrolled, 2, 10, 20, None);
        let trust = session.operations_trust().unwrap();
        let error = session
            .with_public_account_journal(0, |journal| {
                journal.append_refund_original(&replacement, trust, session.wallet.get()?)
            })
            .unwrap_err();
        assert!(format!("{error:#}").contains("QC-unused"));
        drop(session);
        let reopened = harness.session().await;
        assert_eq!(reopened.refund_attempt(&original).unwrap().number, 1);
        assert!(reopened.reserved().is_empty());
        assert_eq!(harness.posts(), 0);
    }
}

#[tokio::test]
async fn exact_repeat_has_no_new_ack_but_active_aliases_and_sequence_gaps_are_refused() {
    for variant in 0..3 {
        let harness = harness(2).await;
        let mut session = harness.session().await;
        let operation = OperationLock::acquire(&harness.vault).unwrap();
        let enrolled = enroll(&mut session, &operation).await;
        let original = checkpoint(&session, &enrolled, 1, 2, 8, None);
        remember(&mut session, &operation, &original);
        let expected = refund_watch::authority::prepared(&original).unwrap();
        let trust = session.operations_trust().unwrap();
        session
            .with_public_account_journal(0, |journal| {
                let (_, marker) = journal.fixture_paths();
                let old = std::fs::read(&marker)?;
                journal.append_refund_original(&original, trust, session.wallet.get()?)?;
                assert_eq!(
                    std::fs::read(marker)?,
                    old,
                    "exact repeat must not advance metadata"
                );
                Ok(())
            })
            .unwrap();
        let next = checkpoint(
            &session,
            &enrolled,
            if variant == 2 {
                3
            } else {
                if variant == 0 { 1 } else { 2 }
            },
            10,
            20,
            None,
        );
        let error = session
            .with_public_account_journal(0, |journal| {
                journal.append_refund_original(&next, trust, session.wallet.get()?)
            })
            .unwrap_err();
        assert!(format!("{error:#}").contains(match variant {
            0 => "aliases",
            1 => "remains active",
            _ => "skips",
        }));
        drop(session);
        let reopened = harness.session().await;
        assert_eq!(reopened.waiting().next(), Some(&expected));
        assert_eq!(reopened.waiting().count(), 1);
        assert_eq!(reopened.reserved(), BTreeSet::from([point()]));
        assert_eq!(reopened.refund_attempt(&original).unwrap().number, 1);
        assert_eq!(harness.posts(), 0);
    }
}
