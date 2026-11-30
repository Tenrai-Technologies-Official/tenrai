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
    let unknown =
        Fault::from(anyhow::Error::new(PublicCoinIndexBehind).context(OutcomeUnknown)).to_json();
    assert_eq!(unknown["code"], -32002);
    assert_eq!(unknown["data"], json!({"retryable":false}));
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
