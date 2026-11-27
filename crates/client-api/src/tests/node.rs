use super::*;
use crate::{Hash384Hex, StorageInfo};
use tenrai_primitives::Hash384;

fn id(marker: u8) -> Hash384Hex {
    Hash384Hex::new(Hash384([marker; 48]))
}

#[test]
fn status_rejects_unknown_json_fields() {
    let document = serde_json::json!({
        "api_version": 1,
        "network": "testnet100",
        "chain_id": id(1),
        "protocol_version": 1,
        "params_hash": id(2),
        "finalized": {
            "height": 8,
            "cut_id": id(3),
            "state_root": id(4),
            "validator_set_id": id(5)
        },
        "unexpected": true
    });

    assert!(serde_json::from_value::<NodeStatus>(document).is_err());
}

fn legacy_storage_info() -> serde_json::Value {
    serde_json::json!({
        "api_version": 1,
        "mode": "full",
        "finalized_height": 100,
        "body_history_floor": 91,
        "state_history_floor": 95,
        "archive_capable": false,
        "complete_history": false,
        "history_days": 7,
        "started_from_snapshot": 90,
        "private_notes_from": 0,
        "private_spends_from_height": 0,
        "history_check": null
    })
}

#[test]
fn legacy_storage_info_has_unknown_tier_availability() {
    let document = legacy_storage_info();
    let info: StorageInfo = serde_json::from_value(document.clone()).unwrap();
    assert_eq!(info.compact_history_floor, None);
    assert_eq!(info.canonical_history_days, None);
    assert_eq!(info.compact_history_days, None);
    assert_eq!(serde_json::to_value(info).unwrap(), document);
}

#[test]
fn storage_info_reports_actual_floors_separately_from_requested_horizons() {
    let mut document = legacy_storage_info();
    document["compact_history_floor"] = serde_json::json!(91);
    document["canonical_history_days"] = serde_json::json!(2);
    document["compact_history_days"] = serde_json::json!(7);
    let info: StorageInfo = serde_json::from_value(document.clone()).unwrap();
    assert_eq!(info.body_history_floor, 91);
    assert_eq!(info.compact_history_floor, Some(91));
    assert_eq!(info.canonical_history_days, Some(2));
    assert_eq!(info.compact_history_days, Some(7));
    assert_eq!(serde_json::to_value(info).unwrap(), document);
}

#[test]
fn manifest_returns_wire_limits_without_platform_sized_fields() {
    let limits = TransactionLimits {
        max_wire_bytes: 100_000,
        max_inputs: 128,
        max_outputs: 256,
        max_operation_bytes: 16_000,
        max_witnesses: 132,
        max_signature_checks: 132,
    };
    let dto = TransactionLimitsDto::try_from_wire(limits).unwrap();

    assert_eq!(dto.to_wire().unwrap(), limits);
}

#[test]
fn manifest_rejects_zero_transaction_limits() {
    let limits = TransactionLimitsDto {
        max_wire_bytes: 0,
        max_inputs: 1,
        max_outputs: 1,
        max_operation_bytes: 1,
        max_witnesses: 1,
        max_signature_checks: 1,
    };

    assert!(matches!(
        limits.to_wire(),
        Err(ManifestError::ZeroTransactionLimit)
    ));

    let signature_limited = TransactionLimitsDto {
        max_wire_bytes: 1,
        max_inputs: 1,
        max_outputs: 1,
        max_operation_bytes: 1,
        max_witnesses: 1,
        max_signature_checks: 0,
    };
    assert!(matches!(
        signature_limited.to_wire(),
        Err(ManifestError::ZeroTransactionLimit)
    ));
}

#[test]
fn manifest_binds_rules_to_a_complete_finalized_cut() {
    let document = serde_json::json!({
        "api_version": 1,
        "network": "mainnet",
        "chain_id": id(1),
        "protocol_version": 1,
        "params_hash": id(2),
        "ledger_rules_hash": id(3),
        "finalized": {
            "height": 11,
            "cut_id": id(4),
            "state_root": id(5),
            "validator_set_id": id(6)
        },
        "transaction_limits": {
            "max_wire_bytes": 1024,
            "max_inputs": 4,
            "max_outputs": 4,
            "max_operation_bytes": 256,
            "max_witnesses": 4,
            "max_signature_checks": 4
        },
        "transaction_mass_rules": {
            "wire_byte_mass": 1,
            "input_mass": 1,
            "output_mass": 1,
            "witness_mass": 1,
            "operation_byte_mass": 1,
            "payload_byte_mass": 1
        },
        "minimum_fee_per_mass": "1",
        "max_transaction_mass": 1024,
        "max_transparent_payload_bytes": 256,
        "max_validity_cuts": 1800
    });

    let manifest = serde_json::from_value::<TransactionManifest>(document.clone()).unwrap();
    assert_eq!(manifest.finalized.height, 11);
    assert_eq!(manifest.finalized.state_root, id(5));

    let mut missing_finalized = document;
    missing_finalized
        .as_object_mut()
        .unwrap()
        .remove("finalized");
    missing_finalized["finalized_height"] = serde_json::json!(11);
    assert!(serde_json::from_value::<TransactionManifest>(missing_finalized).is_err());
}

#[test]
fn manifest_deserialization_rejects_invalid_rules() {
    let document = serde_json::json!({
        "api_version": 1,
        "network": "mainnet",
        "chain_id": id(1),
        "protocol_version": 1,
        "params_hash": id(2),
        "ledger_rules_hash": id(3),
        "finalized": {
            "height": 11,
            "cut_id": id(4),
            "state_root": id(5),
            "validator_set_id": id(6)
        },
        "transaction_limits": {
            "max_wire_bytes": 0,
            "max_inputs": 4,
            "max_outputs": 4,
            "max_operation_bytes": 256,
            "max_witnesses": 4,
            "max_signature_checks": 4
        },
        "transaction_mass_rules": {
            "wire_byte_mass": 1,
            "input_mass": 1,
            "output_mass": 1,
            "witness_mass": 1,
            "operation_byte_mass": 1,
            "payload_byte_mass": 1
        },
        "minimum_fee_per_mass": "1",
        "max_transaction_mass": 1024,
        "max_transparent_payload_bytes": 256,
        "max_validity_cuts": 1800
    });

    assert!(serde_json::from_value::<TransactionManifest>(document).is_err());
}
