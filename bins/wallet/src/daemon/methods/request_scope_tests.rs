use super::*;

#[test]
fn guarded_send_many_rpc_fields_are_typed_complete_and_never_silently_ignored() {
    let base = json!({"recipients":[{"address":"test-only","amount":"1"}],
        "request_id":"bound-payment","expected_request_archive_id":"ab".repeat(32),
        "expected_account":0,"expected_chain_id":"07".repeat(48),"recovery_only":true});
    let parsed: SendManyParams =
        params(base.clone()).unwrap_or_else(|fault| panic!("{}", fault.message));
    assert!(
        RequestScope::from_fields(
            parsed.request_id.as_deref(),
            parsed.expected_request_archive_id,
            parsed.expected_account,
            parsed.expected_chain_id,
            parsed.recovery_only
        )
        .unwrap()
        .is_some()
    );
    for field in [
        "request_id",
        "expected_request_archive_id",
        "expected_account",
        "expected_chain_id",
    ] {
        let mut damaged = base.clone();
        damaged.as_object_mut().unwrap().remove(field);
        let parsed: SendManyParams =
            params(damaged).unwrap_or_else(|fault| panic!("{}", fault.message));
        assert!(
            RequestScope::from_fields(
                parsed.request_id.as_deref(),
                parsed.expected_request_archive_id,
                parsed.expected_account,
                parsed.expected_chain_id,
                parsed.recovery_only
            )
            .is_err()
        );
    }
    for (field, bad) in [
        ("expected_account", json!(4294967296_u64)),
        ("recovery_only", json!("true")),
        ("expected_request_archive_id", json!(true)),
    ] {
        let mut damaged = base.clone();
        damaged[field] = bad;
        assert!(params::<SendManyParams>(damaged).is_err());
    }
    let mut unknown = base.clone();
    unknown["expected_archive_typo"] = json!("ab".repeat(32));
    assert!(params::<SendManyParams>(unknown).is_err());
    let parsed: SendManyParams = params(json!({"recipients":[],"recovery_only":false}))
        .unwrap_or_else(|fault| panic!("{}", fault.message));
    assert!(
        RequestScope::from_fields(
            parsed.request_id.as_deref(),
            parsed.expected_request_archive_id,
            parsed.expected_account,
            parsed.expected_chain_id,
            parsed.recovery_only
        )
        .is_err()
    );
}

#[test]
fn missing_archived_receipts_have_a_typed_reason_distinct_from_transient_unknown_results() {
    let missing =
        Fault::from(anyhow::Error::new(crate::journal::RequestNotArchived).context(OutcomeUnknown))
            .to_json();
    assert_eq!(missing["code"], -32002);
    assert_eq!(missing["data"]["retryable"], false);
    assert_eq!(missing["data"]["reason"], "request_not_archived");
    let unknown =
        Fault::from(anyhow::anyhow!("controlled transport uncertainty").context(OutcomeUnknown))
            .to_json();
    assert_eq!(unknown["code"], -32002);
    assert_eq!(unknown["data"]["retryable"], false);
    assert!(unknown["data"].get("reason").is_none());
    let busy = Fault::new(-32003, "busy").to_json();
    assert!(busy["data"].get("reason").is_none());
}

#[test]
fn only_the_typed_public_index_error_is_retryable_for_the_certified_floor() {
    let message = "public coins are behind a certified spend; refresh from an up-to-date node before planning";
    let fault = Fault::from(anyhow::Error::new(PublicCoinIndexBehind)).to_json();
    assert_eq!(
        fault,
        json!({"code":-32001,"message":message,
            "data":{"retryable":true,"reason":"public_coin_index_behind"}})
    );
    let untyped = Fault::from(anyhow::anyhow!(message)).to_json();
    assert_eq!(untyped["code"], -32000);
    assert_eq!(untyped["data"], json!({"retryable":false}));
    assert!(sync_deferral(&anyhow::anyhow!(message)).is_none());
    let unknown = anyhow::Error::new(PublicCoinIndexBehind).context(OutcomeUnknown);
    assert!(sync_deferral(&unknown).is_none());
    let unknown = Fault::from(unknown).to_json();
    assert_eq!(unknown["code"], -32002);
    assert_eq!(unknown["data"], json!({"retryable":false}));
}

#[tokio::test]
async fn a_coin_index_lag_repeats_the_scoped_deferral_without_reauthorizing_recovery() {
    use crate::session::{
        OperationLock,
        public_settlement::tests::{fixture::Proofs, harness::Harness},
    };
    use tenrai_primitives::Hash384;
    use tenrai_traidag::{UtxoRecord, UtxoSource};
    use tenrai_wire::OutPoint;

    let harness = Harness::new(Proofs::new(9, |_| Vec::new())).await;
    let mut session = harness.session().await;
    let request_id = "payout-after-index-lag";
    let archive_id = session.public_archive_identity().unwrap();
    let account = session.account.account();
    let chain_id = session.chain_id();
    let scope = |recovery_only| {
        RequestScope::from_fields(
            Some(request_id),
            Some(archive_id.clone()),
            Some(account),
            Some(chain_id.to_hex()),
            Some(recovery_only),
        )
        .unwrap()
        .unwrap()
    };
    let recipient = session.receive_address().unwrap();
    let intent = transfer::PublicIntent::send(
        session.network(),
        &recipient.address,
        "1",
        "minimum",
        &[],
        false,
        false,
    )
    .unwrap();
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    session
        .begin_public_request(Some(request_id), intent.clone(), Some(&scope(false)))
        .unwrap();
    let expected = json!({
        "outcome": "deferred",
        "reason": "node_sync",
        "request_id": request_id,
        "request_archive_id": archive_id,
        "account": account,
        "chain_id": chain_id.to_hex(),
    });
    let cause = sync_deferral(&NotSynced("catching up".to_owned()).into()).unwrap();
    let answer = defer_payment(&mut session, request_id, cause)
        .unwrap_or_else(|fault| panic!("{}", fault.message));
    assert_eq!(serde_json::to_value(answer).unwrap(), expected);
    session
        .begin_public_request(None, intent.clone(), None)
        .unwrap();
    session
        .remember(vec![harness.source.sent.clone()], &operation)
        .unwrap();
    drop(operation);
    let settled = session.settle().await.unwrap();
    assert_eq!(settled.done[0].1, tenrai_wallet::Settlement::Unknown);
    drop(session);

    let coin = UtxoRecord::new(
        OutPoint {
            transaction_id: Hash384([43; 48]),
            output_index: 0,
        },
        100_000_000,
        recipient.lock,
        1,
        UtxoSource::Regular,
    )
    .unwrap();
    harness.switch_source(Proofs::new(5, |_| vec![coin]));
    let mut retry = harness.session().await;
    harness.coin_snapshot(&retry.account.addresses(), &recipient.address, coin);
    let _operation = retry.begin(false).await.unwrap();
    retry
        .begin_public_request(Some(request_id), intent.clone(), Some(&scope(false)))
        .unwrap();
    let error = retry.ensure_public_coins_current().unwrap_err();
    let cause = sync_deferral(&error).unwrap();
    assert_eq!(
        cause,
        crate::private_pending::PublicDeferral::CoinIndexBehind
    );
    let answer = defer_payment(&mut retry, request_id, cause)
        .unwrap_or_else(|fault| panic!("{}", fault.message));
    assert_eq!(serde_json::to_value(answer).unwrap(), expected);
    assert_eq!(harness.posts(), 0);

    retry
        .begin_public_request(Some(request_id), intent, Some(&scope(true)))
        .unwrap();
    let error = retry.public_request_recovery(request_id).unwrap_err();
    assert!(error.is::<crate::journal::RequestNotArchived>());
    assert_eq!(
        retry.recover_public_deferral(request_id).unwrap(),
        Some(crate::private_pending::PublicDeferral::CoinIndexBehind)
    );
}

#[test]
fn send_many_fee_cap_is_typed_and_cannot_be_ignored_as_a_number() {
    let base = json!({"recipients":[],"max_fee":"0.00000010"});
    let parsed: SendManyParams = params(base).unwrap_or_else(|e| panic!("{}", e.message));
    assert_eq!(
        fee_cap::parse_maximum(parsed.max_fee.as_deref())
            .unwrap_or_else(|e| panic!("{}", e.message)),
        Some(10)
    );
    assert!(params::<SendManyParams>(json!({"recipients":[],"max_fee":10})).is_err());
    assert!(fee_cap::parse_maximum(Some("-0.1")).is_err());
}
