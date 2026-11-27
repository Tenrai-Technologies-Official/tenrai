use super::*;

#[test]
fn error_document_is_strict_and_retry_aware() {
    let error = ApiError::new(ApiErrorCode::RateLimited, "request limit reached".into())
        .unwrap()
        .with_retry_after(250)
        .unwrap();
    let value = serde_json::to_value(&error).unwrap();

    assert_eq!(value["code"], "rate_limited");
    assert_eq!(value["retry_after_millis"], 250);
    assert_eq!(
        serde_json::from_value::<ApiError>(value.clone()).unwrap(),
        error
    );

    let mut with_unknown = value;
    with_unknown["unexpected"] = serde_json::Value::Bool(true);
    assert!(serde_json::from_value::<ApiError>(with_unknown).is_err());
}

#[test]
fn a_refused_transaction_names_its_reason_and_other_errors_carry_none() {
    let refused = ApiError::new(
        ApiErrorCode::Conflict,
        "the transaction is already pooled".into(),
    )
    .unwrap()
    .with_reason(ApiErrorReason::AlreadyPooled)
    .unwrap();
    let value = serde_json::to_value(&refused).unwrap();
    assert_eq!(value["reason"], "already_pooled");
    assert_eq!(serde_json::from_value::<ApiError>(value).unwrap(), refused);

    let plain = ApiError::new(
        ApiErrorCode::Conflict,
        "this work block was already rejected".into(),
    )
    .unwrap();
    let value = serde_json::to_value(&plain).unwrap();
    assert!(value.get("reason").is_none(), "{value}");
    assert_eq!(serde_json::from_value::<ApiError>(value).unwrap(), plain);

    assert_eq!(
        ApiError::new(ApiErrorCode::InvalidRequest, "invalid request".into())
            .unwrap()
            .with_reason(ApiErrorReason::InputMissing),
        Err(ApiErrorValidationError::ReasonForOtherCode)
    );
}

#[test]
fn error_rejects_invalid_messages_and_retry_metadata() {
    assert_eq!(
        ApiErrorMessage::new(String::new()),
        Err(ApiErrorMessageError::Empty)
    );
    assert_eq!(
        ApiErrorMessage::new("line\nbreak".into()),
        Err(ApiErrorMessageError::ControlCharacter)
    );
    assert_eq!(
        ApiError::new(ApiErrorCode::InvalidRequest, "invalid request".into())
            .unwrap()
            .with_retry_after(1),
        Err(ApiErrorValidationError::RetryDelayForNonRetryable)
    );
}
