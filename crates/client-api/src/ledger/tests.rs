use super::*;

#[test]
fn threshold_authorization_never_serializes_member_material() {
    let authorization = InputAuthorizationView::ThresholdMldsa65 {
        input_index: 2,
        threshold: 2,
        member_count: 3,
        signature_count: 2,
        lock_commitment: SpendLockCommitmentHex::from_bytes([7; 40]),
    };
    let document = serde_json::to_value(&authorization).unwrap();

    assert_eq!(document["profile"], "threshold_mldsa65");
    assert_eq!(document["threshold"], 2);
    assert_eq!(document["member_count"], 3);
    assert_eq!(document["signature_count"], 2);
    assert_eq!(document["lock_commitment"], "07".repeat(40));
    assert!(document.get("members").is_none());
    assert!(document.get("public_key").is_none());
    assert!(document.get("signature").is_none());
}

#[test]
fn authorization_documents_reject_extra_fields() {
    let document = serde_json::json!({
        "profile": "direct_mldsa65",
        "input_index": 0,
        "signature_count": 1,
        "lock_commitment": "08".repeat(40),
        "public_key": "not allowed"
    });
    assert!(serde_json::from_value::<InputAuthorizationView>(document).is_err());
}
