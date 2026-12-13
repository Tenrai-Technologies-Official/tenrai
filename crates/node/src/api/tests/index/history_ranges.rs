use super::*;
use crate::chain::{bootstrap::ChainStore, engine::SharedCutEngine};
use tenrai_primitives::Hash384;
use tenrai_traidag::{OutPoint, UtxoRecord, UtxoSource};
use tenrai_traidag_storage::{LockIndexHead, LockIndexUpdate};

fn head(height: u64) -> LockIndexHead {
    LockIndexHead {
        height,
        cut_id: Hash384([height as u8; 48]),
        state_root: Hash384([7; 48]),
    }
}
fn coin(id: u8, atoms: u128, height: u64, owner: SpendLock) -> UtxoRecord {
    UtxoRecord::new(
        OutPoint {
            transaction_id: Hash384([id; 48]),
            output_index: 0,
        },
        atoms,
        owner,
        height,
        UtxoSource::Regular,
    )
    .unwrap()
}
struct Case {
    path: std::path::PathBuf,
    router: Router,
    node: NodeHost,
    chain: ChainStore,
    shared: SharedCutEngine,
    locks: [SpendLock; 2],
    addresses: [String; 3],
}
impl Case {
    fn new(label: &str) -> Self {
        let path = directory(label);
        let mut engine = engine(&path);
        for _ in 0..3 {
            engine.advance().unwrap();
        }
        let chain = engine.chain().clone();
        let locks = [
            SpendLock::key_mldsa65([19; 40]).unwrap(),
            SpendLock::key_mldsa65([20; 40]).unwrap(),
        ];
        let network = chain
            .rules()
            .genesis()
            .execution_rules()
            .network()
            .address_network();
        let addresses = [
            locks[0],
            SpendLock::key_mldsa65([21; 40]).unwrap(),
            locks[1],
        ]
        .map(|lock| Address::new(lock).to_text(network));
        let rows = [
            coin(1, 100, 0, locks[0]),
            coin(2, 60, 1, locks[0]),
            coin(3, 40, 1, locks[1]),
            coin(4, 60, 2, locks[1]),
            coin(5, 40, 3, locks[0]),
        ];
        chain
            .store()
            .seed_lock_index(head(0), &[rows[0]], true)
            .unwrap();
        for (height, spent, created) in [
            (1, rows[0], vec![rows[1], rows[2]]),
            (2, rows[1], vec![rows[3]]),
            (3, rows[2], vec![rows[4]]),
        ] {
            chain
                .store()
                .apply_lock_index(
                    head(height),
                    &LockIndexUpdate {
                        spent: vec![(spent, Some(Hash384([9; 48])))],
                        created,
                    },
                )
                .unwrap();
        }
        let shared = Arc::new(EngineLock::new(engine));
        let node = NodeHost::new(Arc::clone(&shared));
        let signer = Arc::new(ResponseSigner::new(MlDsa65KeygenSeed::from_bytes([7; 32])));
        let (router, feed) = build(node.clone(), signer, RpcLimits::default()).unwrap();
        feed.store_snapshot(snapshot::build(&chain, None).unwrap());
        feed.set_address_index_height(3);
        Self {
            path,
            router,
            node,
            chain,
            shared,
            locks,
            addresses,
        }
    }
    fn request(&self) -> Value {
        serde_json::json!({"api_version":1,"at_height":3,"addresses":[
            {"address":self.addresses[0],"after_height":0},
            {"address":self.addresses[1],"after_height":3},
            {"address":self.addresses[2],"after_height":0}],"limit":4})
    }
    fn close(self) {
        let Self {
            path,
            router,
            node,
            chain,
            shared,
            ..
        } = self;
        drop(router);
        drop(node);
        drop(shared);
        drop(chain);
        let _ = std::fs::remove_dir_all(path);
    }
}

#[tokio::test]
async fn batched_history_keeps_fixed_target_flat_events_and_cumulative_prefix_across_advancing_heads()
 {
    let case = Case::new("api-batch-forward");
    let mut request = case.request();
    let (status, first) = post(&case.router, "/v1/address/history-range", request.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(first["at_height"], 3);
    assert_eq!(first["indexed_height"], 3);
    assert_eq!(
        first["completed"],
        serde_json::json!([case.addresses[0], case.addresses[1]])
    );
    assert_eq!(first["events"].as_array().unwrap().len(), 4);
    assert_eq!(first["events"][0]["kind"], "received");
    assert_eq!(first["events"][1]["kind"], "spent");
    assert_eq!(first["events"][0]["address"], case.addresses[0]);
    assert!(first["events"][0].get("event").is_none());
    let cursor = first["next_cursor"].as_str().unwrap();
    assert_eq!(cursor.len(), 224);
    let raw = hex::decode(cursor).unwrap();
    assert_eq!((raw[49], raw[50]), (2, 0));
    case.shared.write().unwrap().advance().unwrap();
    case.chain
        .store()
        .apply_lock_index(
            head(4),
            &LockIndexUpdate {
                spent: vec![(coin(4, 60, 2, case.locks[1]), None)],
                created: vec![coin(6, 60, 4, case.locks[1])],
            },
        )
        .unwrap();
    request["limit"] = 1.into();
    request["cursor"] = cursor.into();
    let mut events = first["events"].as_array().unwrap().clone();
    loop {
        let (status, page) = post(&case.router, "/v1/address/history-range", request.clone()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(page["at_height"], 3);
        assert_eq!(page["indexed_height"], 4);
        events.extend(page["events"].as_array().unwrap().iter().cloned());
        if page["next_cursor"].is_null() {
            assert_eq!(page["completed"], serde_json::json!(case.addresses));
            break;
        }
        request["cursor"] = page["next_cursor"].clone();
    }
    assert_eq!(events.len(), 7);
    assert!(
        events
            .iter()
            .all(|event| event["finalized_height"].as_u64().unwrap() <= 3)
    );
    assert_eq!(events[4]["address"], case.addresses[2]);
    assert_eq!(events[4]["kind"], "received");
    case.close();
}

#[tokio::test]
async fn completed_owner_gaps_are_typed_and_empty64_finish_without_tip_chasing_or_false_missing_history()
 {
    let case = Case::new("api-batch-gap");
    let mut request = case.request();
    request["addresses"][2]["after_height"] = 1.into();
    let (status, first) = post(&case.router, "/v1/address/history-range", request.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(first["completed"].as_array().unwrap().len(), 2);
    request["cursor"] = first["next_cursor"].clone();
    for variant in ["scope", "duplicate", "garbage"] {
        let mut invalid = request.clone();
        match variant {
            "scope" => invalid["addresses"][0]["after_height"] = 1.into(),
            "duplicate" => invalid["addresses"][1] = invalid["addresses"][0].clone(),
            "garbage" => invalid["cursor"] = "g".repeat(224).into(),
            _ => unreachable!(),
        }
        assert_eq!(
            post(&case.router, "/v1/address/history-range", invalid)
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
    }
    let mut future = case.request();
    future["at_height"] = 4.into();
    assert_eq!(
        post(&case.router, "/v1/address/history-range", future)
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    case.chain
        .store()
        .retire_lock_history_below(2, 512)
        .unwrap();
    let (status, gap) = post(&case.router, "/v1/address/history-range", request).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(gap["reason"], "history_not_held");
    let network = case
        .chain
        .rules()
        .genesis()
        .execution_rules()
        .network()
        .address_network();
    let addresses = (1..=64).map(|owner| serde_json::json!({"address":Address::new(SpendLock::key_mldsa65([owner;40]).unwrap()).to_text(network),"after_height":0})).collect::<Vec<_>>();
    let (status, empty) = post(
        &case.router,
        "/v1/address/history-range",
        serde_json::json!({"api_version":1,"at_height":0,"addresses":addresses,"limit":1}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(empty["completed"].as_array().unwrap().len(), 64);
    assert_eq!(empty["events"], serde_json::json!([]));
    assert!(empty["next_cursor"].is_null());
    case.close();
}
