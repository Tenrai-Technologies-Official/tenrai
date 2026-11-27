use crate::{
    AtomAmount, BalanceEntry, ClientFrame, CutSummary, FinalizedCut, Hash384Hex, MAX_ADDRESS_BATCH,
    MempoolRemovalReason, MempoolTxRemoved, MempoolTxSeen, PendingOutput, ServerFrame, SocketEvent,
    SocketNotification, SocketRequest, SocketTopic, SubscribeRequest, SubscribeRequestError,
};
use tenrai_primitives::Hash384;

fn id(marker: u8) -> Hash384Hex {
    Hash384Hex::new(Hash384([marker; 48]))
}

#[test]
fn request_frames_use_the_node_event_envelope() {
    let frame = ClientFrame::Request(SocketRequest {
        id: 3,
        path: "/v1/chain/head".into(),
    });
    let value = serde_json::to_value(&frame).unwrap();

    assert_eq!(value["type"], "request");
    assert_eq!(value["data"]["path"], "/v1/chain/head");
    assert_eq!(
        serde_json::from_value::<ClientFrame>(value.clone()).unwrap(),
        frame
    );

    let mut unknown = value;
    unknown["data"]["extra"] = serde_json::Value::Bool(true);
    assert!(serde_json::from_value::<ClientFrame>(unknown).is_err());

    let other_shape = serde_json::json!({
        "type": "request",
        "data": { "id": 3, "method": "GET", "path": "/v1/chain/head" }
    });
    assert!(serde_json::from_value::<ClientFrame>(other_shape).is_err());
}

#[test]
fn subscriptions_carry_only_their_topic_parameters() {
    let base = SubscribeRequest {
        id: 1,
        topic: SocketTopic::Cuts,
        transaction_id: None,
        addresses: Vec::new(),
    };
    assert_eq!(base.validate(), Ok(()));

    let with_address = SubscribeRequest {
        addresses: vec!["trai1example".into()],
        ..base.clone()
    };
    assert_eq!(
        with_address.validate(),
        Err(SubscribeRequestError::UnexpectedParameters)
    );

    let transaction = SubscribeRequest {
        topic: SocketTopic::Transaction,
        ..base.clone()
    };
    assert_eq!(
        transaction.validate(),
        Err(SubscribeRequestError::TransactionId)
    );
    assert_eq!(
        SubscribeRequest {
            transaction_id: Some(id(4)),
            ..transaction
        }
        .validate(),
        Ok(())
    );

    let too_many = SubscribeRequest {
        topic: SocketTopic::Addresses,
        addresses: vec!["trai1example".into(); MAX_ADDRESS_BATCH + 1],
        ..base
    };
    assert_eq!(too_many.validate(), Err(SubscribeRequestError::Addresses));
}

#[test]
fn notifications_nest_a_typed_event() {
    let frame = ServerFrame::Notification(SocketNotification {
        subscription: 9,
        event: SocketEvent::CutFinalized(CutSummary {
            cut: FinalizedCut {
                height: 12,
                cut_id: id(1),
                state_root: id(2),
                validator_set_id: id(3),
            },
            registered_blocks: 4,
            executed_blocks: 3,
            rewards: Some(AtomAmount::new(250)),
            stake_rewards: Some(AtomAmount::new(250)),
            finalized_at_millis: None,
        }),
    });
    let value = serde_json::to_value(&frame).unwrap();

    assert_eq!(value["type"], "notification");
    assert_eq!(value["data"]["event"]["type"], "cut_finalized");
    assert_eq!(value["data"]["event"]["data"]["rewards"], "250");
    assert_eq!(serde_json::from_value::<ServerFrame>(value).unwrap(), frame);
}

#[test]
fn balances_keep_atoms_as_decimal_strings() {
    let entry = BalanceEntry {
        address: "trai1example".into(),
        balance: AtomAmount::new(u128::from(u64::MAX) + 1),
        utxos: 2,
    };
    let value = serde_json::to_value(&entry).unwrap();

    assert_eq!(value["balance"], "18446744073709551616");
    assert_eq!(
        serde_json::from_value::<BalanceEntry>(value).unwrap(),
        entry
    );
}

#[test]
fn pending_payments_travel_as_their_own_event_types() {
    let seen = SocketEvent::MempoolTxSeen(MempoolTxSeen {
        address: "ttrai1example".into(),
        transaction_id: id(4),
        outputs: vec![PendingOutput {
            output_index: 1,
            amount: AtomAmount::new(250),
        }],
        seen_at_millis: 9,
    });
    let value = serde_json::to_value(&seen).unwrap();
    assert_eq!(value["type"], "mempool_tx_seen");
    assert_eq!(value["data"]["outputs"][0]["amount"], "250");

    let removed = SocketEvent::MempoolTxRemoved(MempoolTxRemoved {
        address: "ttrai1example".into(),
        transaction_id: id(4),
        reason: MempoolRemovalReason::Evicted,
        finalized_height: None,
    });
    let value = serde_json::to_value(&removed).unwrap();
    assert_eq!(value["type"], "mempool_tx_removed");
    assert_eq!(value["data"]["reason"], "evicted");
    assert_eq!(
        serde_json::from_value::<SocketEvent>(value).unwrap(),
        removed
    );

    let topic = serde_json::to_value(SocketTopic::MempoolTransactions).unwrap();
    assert_eq!(topic, "mempool_transactions");
}
