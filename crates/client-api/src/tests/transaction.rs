use super::*;
use tenrai_primitives::Hash384;

fn id(marker: u8) -> Hash384Hex {
    Hash384Hex::new(Hash384([marker; 48]))
}

fn cut(marker: u8) -> FinalizedCut {
    FinalizedCut {
        height: 6,
        cut_id: id(marker),
        state_root: id(marker + 1),
        validator_set_id: id(marker + 2),
    }
}

#[test]
fn finalized_status_requires_a_committed_cut() {
    let status = TransactionStatus {
        api_version: ApiVersion::V1,
        transaction_id: id(1),
        lifecycle: TransactionLifecycle::Finalized,
        observed_work: None,
        registered_cut: None,
        finalized_cut: None,
        failure: None,
    };

    assert_eq!(
        status.validate(),
        Err(TransactionStatusError::FinalizedMissingCut)
    );
}

#[test]
fn no_effect_with_an_execution_cut_remains_watchable() {
    let status = TransactionStatus {
        api_version: ApiVersion::V1,
        transaction_id: id(1),
        lifecycle: TransactionLifecycle::Failed,
        observed_work: Some(ObservedWork { block_id: id(2) }),
        registered_cut: Some(cut(3)),
        finalized_cut: Some(cut(6)),
        failure: Some(TransactionFailure::NoEffect),
    };

    status.validate().unwrap();
    assert!(!status.is_terminal());
    assert!(status.is_advisory());
    assert!(!status.is_finalized());
    assert_eq!(
        serde_json::to_value(&status).unwrap()["failure"],
        "no_effect"
    );
}

#[test]
fn finalized_conflict_and_expiration_are_terminal() {
    for failure in [TransactionFailure::Conflict, TransactionFailure::Expired] {
        let status = TransactionStatus {
            api_version: ApiVersion::V1,
            transaction_id: id(1),
            lifecycle: TransactionLifecycle::Failed,
            observed_work: Some(ObservedWork { block_id: id(2) }),
            registered_cut: Some(cut(3)),
            finalized_cut: Some(cut(6)),
            failure: Some(failure),
        };

        status.validate().unwrap();
        assert!(status.is_terminal());
        assert!(!status.is_advisory());
    }
}

#[test]
fn a_local_failure_is_not_a_final_outcome() {
    let status = TransactionStatus {
        api_version: ApiVersion::V1,
        transaction_id: id(1),
        lifecycle: TransactionLifecycle::Failed,
        observed_work: None,
        registered_cut: None,
        finalized_cut: None,
        failure: Some(TransactionFailure::Expired),
    };

    status.validate().unwrap();
    assert!(!status.is_terminal());
    assert!(status.is_advisory());
}

#[test]
fn no_effect_without_an_execution_cut_is_rejected() {
    let status = TransactionStatus {
        api_version: ApiVersion::V1,
        transaction_id: id(1),
        lifecycle: TransactionLifecycle::Failed,
        observed_work: None,
        registered_cut: None,
        finalized_cut: None,
        failure: Some(TransactionFailure::NoEffect),
    };

    assert_eq!(
        status.validate(),
        Err(TransactionStatusError::NoEffectMissingCut)
    );
}

#[test]
fn deserialization_rejects_a_failed_status_without_a_reason() {
    let document = serde_json::json!({
        "api_version": 1,
        "transaction_id": id(1),
        "lifecycle": "failed",
        "observed_work": null,
        "registered_cut": null,
        "finalized_cut": null,
        "failure": null
    });

    assert!(serde_json::from_value::<TransactionStatus>(document).is_err());
}

#[test]
fn deserialization_rejects_impossible_speculative_progress() {
    let processing_with_work = serde_json::json!({
        "api_version": 1,
        "transaction_id": id(1),
        "lifecycle": "processing",
        "observed_work": { "block_id": id(2) },
        "registered_cut": null,
        "finalized_cut": null,
        "failure": null
    });
    let receiving_without_work = serde_json::json!({
        "api_version": 1,
        "transaction_id": id(1),
        "lifecycle": "receiving",
        "observed_work": null,
        "registered_cut": null,
        "finalized_cut": null,
        "failure": null
    });
    let registered_without_cut = serde_json::json!({
        "api_version": 1,
        "transaction_id": id(1),
        "lifecycle": "registered",
        "observed_work": { "block_id": id(2) },
        "registered_cut": null,
        "finalized_cut": null,
        "failure": null
    });

    for document in [
        processing_with_work,
        receiving_without_work,
        registered_without_cut,
    ] {
        assert!(serde_json::from_value::<TransactionStatus>(document).is_err());
    }
}

#[test]
fn dropped_results_cannot_claim_finality() {
    let status = TransactionStatus {
        api_version: ApiVersion::V1,
        transaction_id: id(1),
        lifecycle: TransactionLifecycle::Failed,
        observed_work: None,
        registered_cut: None,
        finalized_cut: Some(cut(2)),
        failure: Some(TransactionFailure::Dropped),
    };

    assert_eq!(
        status.validate(),
        Err(TransactionStatusError::DroppedHasCut)
    );
}
