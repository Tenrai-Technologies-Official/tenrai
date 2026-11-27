use super::*;
use tenrai_primitives::Hash384;

fn id(marker: u8) -> Hash384Hex {
    Hash384Hex::new(Hash384([marker; 48]))
}

#[test]
fn event_envelope_rejects_unknown_fields() {
    let document = serde_json::json!({
        "type": "checkpoint",
        "data": {
            "api_version": 1,
            "finalized": {
                "height": 8,
                "cut_id": id(2),
                "state_root": id(3),
                "validator_set_id": id(4)
            }
        },
        "unexpected": true
    });

    assert!(serde_json::from_value::<NodeEvent>(document).is_err());
}

#[test]
fn status_stream_uses_a_separate_envelope() {
    let frame = TransactionStatusStreamFrame::ResyncRequired(TransactionStatusResyncRequired {
        api_version: ApiVersion::V1,
        transaction_id: id(7),
        reason: EventResyncReason::StreamLagged,
    });

    let document = serde_json::to_value(&frame).unwrap();
    assert_eq!(document["type"], "resync_required");
    assert_eq!(
        serde_json::from_value::<TransactionStatusStreamFrame>(document).unwrap(),
        frame
    );
}
