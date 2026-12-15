//! Genuine current QC, Patricia membership and nonce-signed HTTP, without a consensus-transition claim.
use super::*;
use crate::daemon::methods::quote::{QuoteManyParams, quote_for_session};
use tenrai_traidag::{UtxoRecord, UtxoSource};
use tenrai_wallet::Rules;

pub(crate) async fn fixture() -> (Harness, Session, Rules, String) {
    let harness = Harness::with_wallet(|wallet| {
        Proofs::new(9, |sent| {
            vec![
                UtxoRecord::new(
                    sent.spends[0],
                    100_000_000,
                    wallet.lock(),
                    1,
                    UtxoSource::Regular,
                )
                .unwrap(),
            ]
        })
    })
    .await;
    let mut session = harness.session().await;
    refresh_coins(&harness, &mut session).await;
    let rules = Rules::from_profile(fixture::Basis::new().rules.at(9), 9).unwrap();
    let recipient = tenrai_primitives::Address::new(SpendLock::key_mldsa65([76; 40]).unwrap())
        .to_text(session.network());
    (harness, session, rules, recipient)
}

pub(crate) async fn refresh_coins(harness: &Harness, session: &mut Session) {
    let owner = tenrai_primitives::Address::new(session.wallet.get().unwrap().lock())
        .to_text(session.network());
    let record = UtxoRecord::new(
        harness.source.sent.spends[0],
        100_000_000,
        session.wallet.get().unwrap().lock(),
        1,
        UtxoSource::Regular,
    )
    .unwrap();
    harness.coin_snapshot(&session.account.addresses(), &owner, record);
    session.account.refresh(&session.service).await.unwrap();
}

fn params(recipient: &str, subtract: bool) -> QuoteManyParams {
    serde_json::from_value(
        serde_json::json!({"recipients":[{"address":recipient,"amount":"0.5"}],
        "fee":"minimum","subtract_fee":subtract}),
    )
    .unwrap()
}

#[tokio::test]
async fn repeated_unsigned_quotes_create_no_original_or_hold_and_leave_inputs_available_to_send() {
    let (harness, mut session, rules, recipient) = fixture().await;
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    for subtract in [false, true, false] {
        let doc = quote_for_session(&mut session, &rules, params(&recipient, subtract))
            .await
            .unwrap_or_else(|fault| panic!("{}", fault.message));
        let value = serde_json::to_value(doc).unwrap();
        assert_eq!(value["unsigned"], true);
        assert_eq!(value["submitted"], false);
        assert!(value.get("wire_hex").is_none() && value.get("transaction").is_none());
        assert_eq!(session.waiting().count(), 0);
        assert!(session.reserved().is_empty());
        assert!(
            session
                .with_public_journal(|journal| journal.public_pending())
                .unwrap()
                .is_empty()
        );
        assert_eq!(harness.posts(), 0);
        let amount =
            tenrai_primitives::parse_trai_amount(value["amount"].as_str().unwrap()).unwrap();
        let fee = tenrai_primitives::parse_trai_amount(value["fee"].as_str().unwrap()).unwrap();
        assert_eq!(amount + if subtract { fee } else { 0 }, 50_000_000);
    }
    let (payments, payloads, outgoing) =
        crate::transfer::many_payments(&session, &rules, &[format!("{recipient}=0.5")], None)
            .unwrap();
    let (plan, outgoing) = crate::transfer::pay(
        &session,
        &rules,
        payments,
        crate::transfer::batch_payload(vec![], &payloads).unwrap(),
        "minimum",
        outgoing,
        false,
    )
    .await
    .unwrap();
    let prepared = crate::transfer::prepare(&session, &rules, &plan, outgoing).unwrap();
    crate::transfer::reserve(&mut session, std::slice::from_ref(&prepared), &operation)
        .await
        .unwrap();
    assert_eq!(session.waiting().count(), 1);
    assert_eq!(session.reserved().len(), 1);
    assert!(
        crate::transfer::send_reserved(&mut session, &prepared, &operation)
            .await
            .is_err()
    );
    assert_eq!(
        harness.posts(),
        1,
        "the real original reaches POST after repeated quotes"
    );
}
#[tokio::test]
async fn a_signed_dry_run_still_holds_its_original_across_reopen_and_blocks_second_selection() {
    let (harness, mut session, rules, recipient) = fixture().await;
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    let (payments, payloads, outgoing) =
        crate::transfer::many_payments(&session, &rules, &[format!("{recipient}=0.5")], None)
            .unwrap();
    let (plan, outgoing) = crate::transfer::pay(
        &session,
        &rules,
        payments,
        crate::transfer::batch_payload(vec![], &payloads).unwrap(),
        "minimum",
        outgoing,
        false,
    )
    .await
    .unwrap();
    let prepared = crate::transfer::prepare(&session, &rules, &plan, outgoing).unwrap();
    let documents =
        crate::transfer::export_signed(&mut session, std::slice::from_ref(&prepared), &operation)
            .await
            .unwrap();
    assert_eq!(
        serde_json::to_value(&documents[0]).unwrap()["wire_hex"],
        hex::encode(&prepared.bytes)
    );
    assert_eq!(harness.posts(), 0);
    drop(session);
    let mut restored = harness.session().await;
    assert_eq!(restored.waiting().next().unwrap().wire, prepared.bytes);
    assert_eq!(restored.reserved().len(), 1);
    assert!(
        quote_for_session(&mut restored, &rules, params(&recipient, false))
            .await
            .is_err()
    );
    assert_eq!(restored.waiting().count(), 1);
    assert_eq!(harness.posts(), 0);
}
#[tokio::test]
async fn an_unsigned_quote_refuses_toxic_current_input_facts_without_creating_holds() {
    let (harness, mut session, rules, recipient) = fixture().await;
    harness.poison_presence(|value| {
        let record = UtxoRecord::decode(
            &hex::decode(value["proofs"][0]["record"].as_str().unwrap()).unwrap(),
        )
        .unwrap();
        let poisoned = UtxoRecord::new(
            record.outpoint(),
            record.amount() - 1,
            record.lock(),
            record.created_finalized_height(),
            record.source(),
        )
        .unwrap();
        value["proofs"][0]["record"] = serde_json::json!(hex::encode(poisoned.encode()));
    });
    assert!(
        quote_for_session(&mut session, &rules, params(&recipient, false))
            .await
            .is_err()
    );
    assert!(session.reserved().is_empty());
    assert_eq!(session.waiting().count(), 0);
    assert_eq!(harness.posts(), 0);
}

#[tokio::test]
async fn a_real_planned_fee_above_the_budget_cannot_reach_sign_export_or_post() {
    let (harness, mut session, rules, recipient) = fixture().await;
    let (payments, payloads, outgoing) =
        crate::transfer::many_payments(&session, &rules, &[format!("{recipient}=0.5")], None)
            .unwrap();
    let (plan, outgoing) = crate::transfer::pay(
        &session,
        &rules,
        payments,
        crate::transfer::batch_payload(vec![], &payloads).unwrap(),
        "minimum",
        outgoing,
        false,
    )
    .await
    .unwrap();
    // The real current membership/control is checked before exercising the fee boundary.
    session.verify_public_coins(&plan.inputs).await.unwrap();
    assert!(plan.fee > 0);
    let check = crate::daemon::methods::fee_cap::check_planned_fee;
    assert!(check(&plan, Some(plan.fee - 1)).is_err());
    assert!(session.reserved().is_empty());
    assert_eq!(session.waiting().count(), 0);
    assert_eq!(harness.posts(), 0);
    check(&plan, Some(plan.fee)).unwrap_or_else(|e| panic!("{}", e.message));
    let prepared = crate::transfer::prepare(&session, &rules, &plan, outgoing).unwrap();
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    crate::transfer::export_signed(&mut session, std::slice::from_ref(&prepared), &operation)
        .await
        .unwrap();
    assert_eq!(session.reserved().len(), 1);
    assert_eq!(harness.posts(), 0);
}

#[tokio::test]
async fn managed_online_preparation_checks_genuine_selected_evidence_before_returning_a_signature()
{
    let (harness, mut session, rules, recipient) = fixture().await;
    let (payments, payloads, outgoing) =
        crate::transfer::many_payments(&session, &rules, &[format!("{recipient}=0.5")], None)
            .unwrap();
    let (plan, outgoing) = crate::transfer::pay(
        &session,
        &rules,
        payments,
        crate::transfer::batch_payload(vec![], &payloads).unwrap(),
        "minimum",
        outgoing,
        false,
    )
    .await
    .unwrap();
    let prepared = crate::transfer::prepare_verified(&mut session, &rules, &plan, outgoing.clone())
        .await
        .unwrap();
    assert!(!prepared.bytes.is_empty());
    assert!(
        session.reserved().is_empty(),
        "preparation alone does not publish or reserve an original"
    );
    harness.poison_presence(|value| value["proofs"][0]["record"] = serde_json::Value::Null);
    assert!(
        crate::transfer::prepare_verified(&mut session, &rules, &plan, outgoing)
            .await
            .is_err()
    );
    assert_eq!(session.waiting().count(), 0);
    assert!(session.reserved().is_empty());
    assert_eq!(harness.posts(), 0);
}
#[tokio::test]
async fn managed_batch_preparation_rejects_an_unverified_input_before_exporting_any_step() {
    let (harness, mut session, rules, recipient) = fixture().await;
    let (payments, payloads, outgoing) =
        crate::transfer::many_payments(&session, &rules, &[format!("{recipient}=0.5")], None)
            .unwrap();
    let (mut plan, outgoing) = crate::transfer::pay(
        &session,
        &rules,
        payments,
        crate::transfer::batch_payload(vec![], &payloads).unwrap(),
        "minimum",
        outgoing,
        false,
    )
    .await
    .unwrap();
    plan.inputs[0].amount -= 1;
    assert!(
        crate::transfer::prepare_verified_steps(&mut session, &rules, vec![(plan, outgoing)])
            .await
            .is_err()
    );
    assert!(session.reserved().is_empty());
    assert_eq!(harness.posts(), 0);
    assert_eq!(session.waiting().count(), 0);
}

#[tokio::test]
async fn owned_over_budget_outcome_is_durable_terminal_and_never_replans_or_signs_after_reopen() {
    let (harness, mut session, rules, recipient) = fixture().await;
    let spec = format!("{recipient}=0.5");
    let (payments, payloads, outgoing) =
        crate::transfer::many_payments(&session, &rules, std::slice::from_ref(&spec), None)
            .unwrap();
    let (plan, _) = crate::transfer::pay(
        &session,
        &rules,
        payments,
        crate::transfer::batch_payload(vec![], &payloads).unwrap(),
        "minimum",
        outgoing,
        false,
    )
    .await
    .unwrap();
    session.verify_public_coins(&plan.inputs).await.unwrap();
    assert!(plan.fee > 0);
    let cap = plan.fee - 1;
    let original_intent = crate::transfer::PublicIntent::many(
        session.network(),
        std::slice::from_ref(&spec),
        "minimum",
        &[],
        false,
        false,
    )
    .unwrap()
    .with_fee_cap(Some(cap));
    session
        .begin_public_request(Some("over-budget"), original_intent.clone(), None)
        .unwrap();
    let receipt = crate::daemon::methods::fee_cap::finish_budget(
        &session,
        Some("over-budget"),
        &plan,
        Some(cap),
    )
    .unwrap_or_else(|e| panic!("{}", e.message))
    .unwrap();
    let expected = serde_json::to_value(receipt).unwrap();
    assert_eq!(expected["outcome"], "never_signed");
    assert_eq!(expected["request_id"], "over-budget");
    assert_eq!(expected["maximum_fee_atoms"], cap.to_string());
    assert!(expected.get("wire_hex").is_none() && expected.get("transaction").is_none());
    assert!(session.reserved().is_empty());
    assert_eq!(session.waiting().count(), 0);
    assert_eq!(harness.posts(), 0);
    drop(session);
    let mut restored = harness.session().await;
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    restored
        .begin_public_request(Some("over-budget"), original_intent, None)
        .unwrap();
    assert_eq!(
        serde_json::to_value(
            restored
                .public_budget_outcome(Some("over-budget"), Some(cap))
                .unwrap()
                .unwrap()
        )
        .unwrap(),
        expected
    );
    assert!(
        crate::transfer::earlier(&mut restored, Some("over-budget"), &operation)
            .await
            .is_err()
    );
    assert!(restored.reserved().is_empty());
    assert_eq!(harness.posts(), 0);
    let changed = crate::transfer::PublicIntent::many(
        restored.network(),
        &[spec],
        "minimum",
        &[],
        false,
        false,
    )
    .unwrap()
    .with_fee_cap(Some(cap + 1));
    assert!(
        restored
            .begin_public_request(Some("over-budget"), changed, None)
            .is_err()
    );
}
