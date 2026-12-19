use super::*;
pub(crate) mod fixture;
pub(crate) mod harness;
use fixture::{Basis, Proofs, input, output, point};
use harness::Harness;

#[tokio::test]
async fn executable_compound_count_requires_a_current_scope_and_certified_expiry() {
    let basis = Basis::new();
    let compound = basis.compound(SpendLock::key_mldsa65([42; 40]).unwrap());
    let payment = basis.sent_with_inputs([point(6), point(7)]);
    let expiry = compound.valid_until;
    let harness = Harness::new(Proofs::with_sent(basis, compound.clone(), expiry, |_| {
        Vec::new()
    }))
    .await;
    let mut session = harness.session().await;
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    session
        .remember(vec![compound.clone(), payment], &operation)
        .unwrap();

    session.observe(expiry + 1);
    assert!(session.public_verifier().unwrap());
    assert_eq!(session.pending_executable_compounds(), 1);
    for (height, executable) in [(expiry, 1), (expiry + 1, 0)] {
        harness.switch_source(Proofs::new(height, |_| Vec::new()));
        assert!(
            session
                .public_state
                .verifier
                .as_mut()
                .unwrap()
                .head_with_budget(&session.service, height, &mut FinalityPollBudget::default())
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(session.pending_executable_compounds(), executable);
        assert_eq!(session.waiting().count(), 2);
        let reserved = session.reserved();
        assert!(compound.spends.iter().all(|point| reserved.contains(point)));
    }

    session.public_state.key = Some((session.chain_id(), session.account.account() + 1));
    assert_eq!(session.pending_executable_compounds(), 1);
    session.public_state.key = Some((Hash384([255; 48]), session.account.account()));
    assert_eq!(session.pending_executable_compounds(), 1);

    let restored = harness.session().await;
    assert_eq!(restored.pending_executable_compounds(), 1);
    assert!(restored.waiting().any(|sent| sent == &compound));
    assert_eq!(harness.posts(), 0);
}

fn intent() -> crate::transfer::PublicIntent {
    let signer = tenrai_auth::MlDsa65KeygenSeed::from_bytes([41; 32]);
    let address =
        tenrai_primitives::Address::new(SpendLock::for_mldsa65(signer.public_key().as_bytes()))
            .to_text(AddressNetwork::Development);
    crate::transfer::PublicIntent::send(
        AddressNetwork::Development,
        &address,
        "0.9",
        "0.2",
        &[],
        false,
        false,
    )
    .unwrap()
}
#[tokio::test]
async fn malformed_or_vanished_plaintext_outbox_cannot_erase_sealed_public_holds() {
    let source = Proofs::new(9, |sent| vec![input(sent, 0), input(sent, 1)]);
    let harness = Harness::new(source).await;
    let mut session = harness.session().await;
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    session
        .remember(vec![harness.source.sent.clone()], &operation)
        .unwrap();
    std::fs::write(&session.outbox_path, b"untrusted broken advisory cache").unwrap();
    drop(session);
    let mut restored = harness.session().await;
    assert_eq!(restored.waiting().count(), 1);
    assert_eq!(restored.reserved().len(), 2);
    let closed = restored.settle_public(Some(&operation)).await.unwrap();
    assert_eq!(closed.len(), 1);
    assert_eq!(closed[0].1, Settlement::Expired);
    assert!(restored.reserved().is_empty());
    assert!(
        restored
            .with_public_journal(|journal| journal.public_pending())
            .unwrap()
            .is_empty()
    );
    assert_eq!(harness.posts(), 0);
}

pub(crate) async fn settlement_batch() -> (Harness, [Sent; 2], Sent) {
    let basis = Basis::new();
    let second = basis.sent_with_inputs([point(6), point(7)]);
    let held = basis.sent_with_inputs([point(8), point(9)]);
    let proofs = Proofs::new(7, |first| {
        vec![
            output(first, 0),
            output(&second, 0),
            input(&held, 0),
            input(&held, 1),
        ]
    });
    let finalized = [proofs.sent.clone(), second];
    (Harness::new(proofs).await, finalized, held)
}

#[tokio::test]
async fn settlement_batch_updates_the_advisory_outbox_and_keeps_unsettled_inputs() {
    let (harness, finalized, held) = settlement_batch().await;
    let mut session = harness.session().await;
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    let mut originals = finalized.to_vec();
    originals.push(held.clone());
    session.remember(originals, &operation).unwrap();

    let mut done = session.settle_public(Some(&operation)).await.unwrap();
    let mut expected = finalized.map(|sent| (sent, Settlement::Finalized));
    done.sort_by_key(|(sent, _)| sent.transaction_id);
    expected.sort_by_key(|(sent, _)| sent.transaction_id);
    assert_eq!(done, expected);
    assert_eq!(session.public_spend_floor, 4);
    assert_eq!(
        Outbox::load(&session.outbox_path).unwrap().ids(),
        [held.transaction_id].into()
    );

    let restored = harness.session().await;
    assert_eq!(restored.public_spend_floor, 4);
    assert_eq!(restored.waiting().collect::<Vec<_>>(), vec![&held]);
    assert_eq!(restored.reserved(), held.spends.iter().copied().collect());
    assert_eq!(harness.posts(), 0);
}

#[tokio::test]
async fn awaited_sends_settle_and_go_out_again_while_the_caller_holds_the_operation_lock() {
    let (harness, [first, second], held) = settlement_batch().await;
    let mut session = harness.session().await;
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    session
        .remember(
            vec![first.clone(), second.clone(), held.clone()],
            &operation,
        )
        .unwrap();

    assert!(session.settle().await.unwrap().done.is_empty());
    let settled = session.settle_awaited(&operation).await.unwrap();
    assert_eq!(settled.done.len(), 2);
    assert_eq!(session.waiting().collect::<Vec<_>>(), vec![&held]);
    assert_eq!(harness.payment_wires(), vec![hex::encode(&held.wire)]);

    for sent in [&first, &second] {
        session
            .wait_public(sent, crate::output::Format::Json, &operation)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn failed_advisory_batch_save_poisons_the_session_but_preserves_all_certified_closures() {
    let (harness, finalized, held) = settlement_batch().await;
    let mut session = harness.session().await;
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    let mut originals = finalized.to_vec();
    originals.push(held.clone());
    session.remember(originals, &operation).unwrap();
    let mut staging = session.outbox_path.as_os_str().to_owned();
    staging.push(".tmp");
    let staging = PathBuf::from(staging);
    std::fs::create_dir(&staging).unwrap();

    assert!(session.settle_public(Some(&operation)).await.is_err());
    assert!(session.ensure_private_journal_ready().is_err());
    assert_eq!(Outbox::load(&session.outbox_path).unwrap().ids().len(), 3);
    std::fs::remove_dir(&staging).unwrap();
    drop(session);

    let restored = harness.session().await;
    for sent in &finalized {
        let receipt = restored.public_closed(sent).unwrap().unwrap();
        assert_eq!(receipt.outcome, ClosedOutcome::Finalized { height: 4 });
    }
    assert_eq!(restored.public_spend_floor, 4);
    assert_eq!(restored.waiting().collect::<Vec<_>>(), vec![&held]);
    assert_eq!(harness.posts(), 0);
}

#[tokio::test]
async fn certified_unknown_retains_the_request_identity_and_never_posts_or_replans_its_original() {
    let source = Proofs::new(9, |sent| vec![input(sent, 0)]);
    let harness = Harness::new(source).await;
    let mut session = harness.session().await;
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    session
        .begin_public_request(Some("original"), intent(), None)
        .unwrap();
    session
        .remember(vec![harness.source.sent.clone()], &operation)
        .unwrap();
    let done = session.settle_public(Some(&operation)).await.unwrap();
    assert_eq!(done.len(), 1);
    assert_eq!(done[0].1, Settlement::Unknown);
    assert!(session.reserved().is_empty());
    session.tip = 0; // An adversarial/stale locator must not resurrect a cryptographically closed artifact.
    let error = crate::transfer::earlier(&mut session, Some("original"), &operation)
        .await
        .unwrap_err();
    assert!(
        error
            .downcast_ref::<crate::transfer::OutcomeUnknown>()
            .is_some()
    );
    assert_eq!(harness.posts(), 0);
    assert!(
        session
            .public_request_recovery("original")
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn full_unknown_archive_retains_the_original_and_settles_other_sends() {
    let other = Basis::new().sent_with_inputs([point(6), point(7)]);
    let source = Proofs::new(9, |first| {
        let (unknown, finalized) = if first.transaction_id < other.transaction_id {
            (first, &other)
        } else {
            (&other, first)
        };
        vec![input(unknown, 0), output(finalized, 0)]
    });
    let mut originals = [source.sent.clone(), other];
    originals.sort_unstable_by_key(|sent| sent.transaction_id);
    let [unknown, finalized] = originals;
    let harness = Harness::new(source).await;
    let mut session = harness.session().await;
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    session
        .remember(vec![unknown.clone(), finalized.clone()], &operation)
        .unwrap();
    session
        .with_public_journal(|journal| journal.fill_unknown_public_index_for_test())
        .unwrap();

    let done = session.settle_public(Some(&operation)).await.unwrap();
    assert_eq!(done, vec![(finalized, Settlement::Finalized)]);
    assert!(session.ensure_private_journal_ready().is_ok());
    assert_eq!(session.reserved(), unknown.spends.iter().copied().collect());
    assert!(session.public_closed(&unknown).unwrap().is_none());
    assert_eq!(
        session
            .with_public_journal(|journal| journal.public_pending())
            .unwrap(),
        vec![unknown]
    );
    assert_eq!(harness.posts(), 0);
}

#[tokio::test]
async fn changed_payment_intent_or_recovery_only_absence_never_leaves_a_post() {
    let source = Proofs::new(9, |_| vec![]);
    let harness = Harness::new(source).await;
    let mut session = harness.session().await;
    let _operation = OperationLock::acquire(&harness.vault).unwrap();
    session
        .begin_public_request(Some("same"), intent(), None)
        .unwrap();
    let conflict = session
        .begin_public_request(
            Some("same"),
            crate::transfer::PublicIntent::burn("2", "minimum").unwrap(),
            None,
        )
        .unwrap_err();
    assert!(conflict.is::<crate::journal::RequestIntentMismatch>());
    session
        .begin_public_request(Some("same"), intent(), None)
        .unwrap();
    let identity = session.public_archive_identity().unwrap();
    let scope = crate::journal::RequestScope::from_fields(
        Some("missing"),
        Some(identity),
        Some(0),
        Some(session.chain_id().to_hex()),
        Some(true),
    )
    .unwrap()
    .unwrap();
    assert!(
        session
            .begin_public_request(Some("missing"), intent(), Some(&scope))
            .is_err()
    );
    assert_eq!(harness.posts(), 0);
}
#[tokio::test]
async fn a_real_operation_lease_prevents_a_second_native_sender() {
    let source = Proofs::new(9, |_| vec![]);
    let harness = Harness::new(source).await;
    let _first = OperationLock::acquire(&harness.vault).unwrap();
    assert!(OperationLock::acquire(&harness.vault).is_err());
    assert_eq!(harness.posts(), 0);
}

#[tokio::test]
async fn a_missing_sealed_original_blob_refuses_recovery_and_preserves_existing_holds() {
    let source = Proofs::new(9, |_| vec![]);
    let harness = Harness::new(source).await;
    let mut session = harness.session().await;
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    session
        .begin_public_request(Some("original"), intent(), None)
        .unwrap();
    session
        .remember(vec![harness.source.sent.clone()], &operation)
        .unwrap();
    let (db, _) = session
        .with_public_journal(|journal| Ok(journal.fixture_paths()))
        .unwrap();
    let connection = rusqlite::Connection::open(&db).unwrap();
    assert_eq!(
        connection
            .execute("DELETE FROM private_artifacts", [])
            .unwrap(),
        1
    );
    drop(connection);
    assert!(session.public_request_recovery("original").is_err());
    assert_eq!(session.reserved().len(), 2);
    assert!(
        crate::transfer::earlier(&mut session, Some("original"), &operation)
            .await
            .is_err()
    );
    assert_eq!(harness.posts(), 0);
}
#[tokio::test]
async fn operational_database_rollback_is_detected_before_recovery_or_another_post() {
    let source = Proofs::new(9, |_| vec![]);
    let harness = Harness::new(source).await;
    let mut session = harness.session().await;
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    session.public_archive_identity().unwrap();
    let (db, _) = session
        .with_public_journal(|journal| Ok(journal.fixture_paths()))
        .unwrap();
    let previous = std::fs::read(&db).unwrap();
    session
        .begin_public_request(Some("original"), intent(), None)
        .unwrap();
    session
        .remember(vec![harness.source.sent.clone()], &operation)
        .unwrap();
    std::fs::write(&db, previous).unwrap();
    assert!(session.public_request_recovery("original").is_err());
    assert_eq!(session.reserved().len(), 2);
    assert_eq!(harness.posts(), 0);
}

#[tokio::test]
async fn thin_finalized_and_unused_receipts_survive_reopen_without_original_wire_or_another_post() {
    use crate::private_pending::PublicRecovery;
    for finalized in [false, true] {
        let source = Proofs::new(9, |sent| {
            if finalized {
                vec![fixture::output(sent, 0)]
            } else {
                vec![input(sent, 0), input(sent, 1)]
            }
        });
        let harness = Harness::new(source).await;
        let mut session = harness.session().await;
        let operation = OperationLock::acquire(&harness.vault).unwrap();
        session
            .begin_public_request(Some("original"), intent(), None)
            .unwrap();
        session
            .remember(vec![harness.source.sent.clone()], &operation)
            .unwrap();
        let done = session.settle_public(Some(&operation)).await.unwrap();
        assert_eq!(done.len(), 1);
        assert_eq!(
            done[0].1,
            if finalized {
                Settlement::Finalized
            } else {
                Settlement::Expired
            }
        );
        let (db, _) = session
            .with_public_journal(|journal| Ok(journal.fixture_paths()))
            .unwrap();
        let connection = rusqlite::Connection::open(db).unwrap();
        let blobs: i64 = connection
            .query_row("SELECT COUNT(*) FROM private_artifacts", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(
            blobs, 0,
            "known terminal originals are compacted atomically"
        );
        drop(connection);
        drop(session);
        let mut restored = harness.session().await;
        assert!(restored.reserved().is_empty());
        restored
            .begin_public_request(Some("original"), intent(), None)
            .unwrap();
        let originals = restored
            .public_request_recovery("original")
            .unwrap()
            .unwrap();
        let PublicRecovery::Closed(receipt) = &originals[0] else {
            panic!("thin terminal receipt expected")
        };
        receipt.matches(&harness.source.sent).unwrap();
        assert!(
            restored
                .with_public_journal(|journal| journal.public_original(receipt))
                .unwrap()
                .is_none()
        );
        let recovered = crate::transfer::earlier(&mut restored, Some("original"), &operation).await;
        if finalized {
            let docs = recovered.unwrap().unwrap();
            assert_eq!(docs.len(), 1);
            let value = serde_json::to_value(&docs[0]).unwrap();
            assert_eq!(
                value["transaction"],
                harness.source.sent.transaction_id.to_hex()
            );
            assert_eq!(value["outcome"], "finalized");
        } else {
            assert!(
                recovered
                    .unwrap_err()
                    .downcast_ref::<crate::transfer::RequestExpiredUnused>()
                    .is_some()
            );
        }
        assert_eq!(harness.posts(), 0);
    }
}
#[tokio::test]
async fn unknown_keeps_forensic_original_and_authenticated_floor_blocks_a_stale_public_cache() {
    let source = Proofs::new(9, |sent| vec![input(sent, 0)]);
    let harness = Harness::new(source).await;
    let mut session = harness.session().await;
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    session
        .begin_public_request(Some("original"), intent(), None)
        .unwrap();
    session
        .remember(vec![harness.source.sent.clone()], &operation)
        .unwrap();
    assert_eq!(
        session.settle_public(Some(&operation)).await.unwrap()[0].1,
        Settlement::Unknown
    );
    let receipt = session
        .public_closed(&harness.source.sent)
        .unwrap()
        .unwrap();
    assert_eq!(
        session
            .with_public_journal(|journal| journal.public_original(&receipt))
            .unwrap(),
        Some(harness.source.sent.clone())
    );
    assert_eq!(
        session
            .with_public_journal(|journal| journal.public_spend_floor())
            .unwrap(),
        9
    );
    let lock = session.wallet.get().unwrap().lock();
    let owner = Address::new(lock).to_text(session.network());
    let record = tenrai_traidag::UtxoRecord::new(
        point(43),
        100_000_000,
        lock,
        1,
        tenrai_traidag::UtxoSource::Regular,
    )
    .unwrap();
    drop(session);
    harness.switch_source(Proofs::new(5, |_| vec![record]));
    let mut stale = harness.session().await;
    harness.coin_snapshot(&stale.account.addresses(), &owner, record);
    stale.account.refresh(&stale.service).await.unwrap();
    assert_eq!(stale.account.total().unwrap(), record.amount());
    assert_eq!(stale.account.indexed_height(), 5);
    assert_eq!(stale.public_spend_floor, 9);
    let behind = stale.ensure_public_coins_current().unwrap_err();
    assert!(behind.is::<crate::session::PublicCoinIndexBehind>());
    let balance = stale.balance_doc(false).unwrap_err();
    let fault = crate::daemon::methods::Fault::from(balance).to_json();
    assert_eq!(fault["code"], -32001);
    assert_eq!(fault["data"]["retryable"], true);
    assert_eq!(fault["data"]["reason"], "public_coin_index_behind");
    assert!(stale.spendable().is_err());
    assert!(stale.coin_source().is_err());
    stale.poison_public();
    let poisoned = stale.balance_doc(false).unwrap_err();
    let fault = crate::daemon::methods::Fault::from(poisoned).to_json();
    assert_eq!(fault["code"], -32000);
    assert_eq!(fault["data"]["retryable"], false);
    assert!(fault["data"].get("reason").is_none());
    assert_eq!(harness.posts(), 0);
}
#[tokio::test]
async fn only_preparatory_compounds_cannot_be_reported_as_a_primary_payment_or_replanned() {
    let source = Proofs::new(9, |_| vec![]);
    let harness = Harness::new(source).await;
    let mut session = harness.session().await;
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    session
        .begin_public_request(Some("original"), intent(), None)
        .unwrap();
    let mut compound = harness.source.sent.clone();
    compound.kind = "compound".into();
    session.remember(vec![compound], &operation).unwrap();
    let error = crate::transfer::earlier(&mut session, Some("original"), &operation)
        .await
        .unwrap_err();
    assert!(
        error
            .downcast_ref::<crate::transfer::OutcomeUnknown>()
            .is_some()
    );
    assert_eq!(session.reserved().len(), 2);
    assert_eq!(harness.posts(), 0);
}
#[tokio::test]
async fn a_genuine_same_height_quorum_conflict_is_durable_across_a_new_native_session() {
    let first = Proofs::new(9, |sent| vec![input(sent, 0)]);
    let harness = Harness::new(first).await;
    let mut session = harness.session().await;
    let block = Hash384([77; 48]).to_hex();
    let lock = hex::encode(SpendLock::key_mldsa65([9; 40]).unwrap().as_bytes());
    session
        .work_reward_evidence(&block, Some(&lock), None, 0)
        .await
        .unwrap();
    harness.switch_source(Proofs::new(9, |sent| vec![input(sent, 1)]));
    assert!(
        session
            .work_reward_evidence(&block, Some(&lock), None, 0)
            .await
            .is_err()
    );
    assert!(session.ensure_private_journal_ready().is_err());
    drop(session);
    assert!(
        harness.try_session().await.is_err(),
        "a new endpoint/session must not erase a genuine recorded fork"
    );
    assert_eq!(harness.posts(), 0);
}

mod registration_conflict;

#[tokio::test]
async fn a_slow_inventory_cohort_does_not_pin_financial_closure_to_an_old_point_root() {
    let harness = Harness::new(Proofs::new(2, |sent| vec![input(sent, 0), input(sent, 1)])).await;
    let mut session = harness.session().await;
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    session
        .remember(vec![harness.source.sent.clone()], &operation)
        .unwrap();
    harness.switch_source(Proofs::new(9, |sent| vec![input(sent, 0)]));
    let closed = session.settle_public(Some(&operation)).await.unwrap();
    assert_eq!(closed[0].1, Settlement::Unknown);
    assert_eq!(session.account.indexed_height(), 2);
    assert!(session.reserved().is_empty());
    assert_eq!(session.public_spend_floor, 9);
    assert!(session.ensure_public_coins_current().is_err());
    assert_eq!(harness.posts(), 0);
}

mod selected_inputs;

pub(crate) mod quotes;

#[test]
fn open_sends_are_checked_at_once_first_then_ever_less_often_up_to_five_minutes() {
    for open in 1..PROMPT_CHECKS {
        assert_eq!(super::wait_after(open), Duration::ZERO);
    }
    assert_eq!(super::wait_after(PROMPT_CHECKS), FIRST_WAIT);
    assert_eq!(super::wait_after(PROMPT_CHECKS + 1), FIRST_WAIT * 2);
    assert_eq!(super::wait_after(PROMPT_CHECKS + 5), FIRST_WAIT * 32);
    assert_eq!(super::wait_after(PROMPT_CHECKS + 7), LONGEST_WAIT);
    assert_eq!(super::wait_after(u32::MAX), LONGEST_WAIT);
}
