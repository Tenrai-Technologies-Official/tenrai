use crate::{OperationView, PrivateFundingView, TransactionKind};

#[test]
fn registration_transaction_and_operation_follow_the_node_wire_tags() {
    assert_eq!(
        serde_json::to_value(TransactionKind::PrivateRegister).unwrap(),
        "private_register"
    );
    let value =
        serde_json::json!({"type":"private_register","data":{"authorization_id":"ab".repeat(48)}});
    let decoded: OperationView = serde_json::from_value(value.clone()).unwrap();
    assert!(matches!(decoded, OperationView::PrivateRegister { .. }));
    assert_eq!(serde_json::to_value(decoded).unwrap(), value);
    assert!(
        serde_json::from_value::<OperationView>(
            serde_json::json!({"kind":"private_register","authorization_id":"ab".repeat(48)})
        )
        .is_err()
    );
}

#[test]
fn compact_private_funding_tags_do_not_masquerade_as_work_blocks_or_operations() {
    let value = serde_json::json!({"kind":"registration","registration_id":"ab".repeat(48),"authorization_id":"cd".repeat(48),"owner_lock_hex":format!("01{}","ef".repeat(40))});
    let decoded: PrivateFundingView = serde_json::from_value(value.clone()).unwrap();
    assert!(matches!(decoded, PrivateFundingView::Registration { .. }));
    assert_eq!(serde_json::to_value(decoded).unwrap(), value);
    let mut invalid = value;
    invalid["wire_hex"] = "00".into();
    assert!(serde_json::from_value::<PrivateFundingView>(invalid).is_err());
}
