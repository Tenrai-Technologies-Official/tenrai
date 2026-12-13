use super::*;
use tenrai_primitives::Hash384;
use tenrai_traidag::{OutPoint, UtxoRecord, UtxoSource};
use tenrai_traidag_storage::{LockIndexHead, LockIndexUpdate};

// Index fixtures exercise the production HTTP/index reader without fabricating execution proofs.
fn indexed_head(height: u64) -> LockIndexHead {
    LockIndexHead {
        height,
        cut_id: Hash384([height as u8; 48]),
        state_root: Hash384([7; 48]),
    }
}
fn coin(marker: u8, height: u64, owner: SpendLock) -> UtxoRecord {
    UtxoRecord::new(
        OutPoint {
            transaction_id: Hash384([marker; 48]),
            output_index: 0,
        },
        10,
        owner,
        height,
        UtxoSource::Regular,
    )
    .unwrap()
}
fn point(marker: u8) -> String {
    format!("{}00000000", hex::encode([marker; 48]))
}

#[tokio::test]
async fn moving_utxos_and_finite_history_continue_while_pinned_pages_still_refuse_new_heads() {
    let path = directory("api-forward-history");
    let mut engine = engine(&path);
    engine.advance().unwrap();
    let chain = engine.chain().clone();
    let owner = SpendLock::key_mldsa65([19; 40]).unwrap();
    let address = Address::new(owner).to_text(
        chain
            .rules()
            .genesis()
            .execution_rules()
            .network()
            .address_network(),
    );
    let first = coin(1, 0, owner);
    chain
        .store()
        .seed_lock_index(indexed_head(0), &[first], true)
        .unwrap();
    chain
        .store()
        .apply_lock_index(
            indexed_head(1),
            &LockIndexUpdate {
                spent: vec![(first, Some(Hash384([2; 48])))],
                created: vec![coin(2, 1, owner), coin(3, 1, owner)],
            },
        )
        .unwrap();
    let shared = Arc::new(EngineLock::new(engine));
    let node = NodeHost::new(Arc::clone(&shared));
    let signer = Arc::new(ResponseSigner::new(MlDsa65KeygenSeed::from_bytes([7; 32])));
    let (router, feed) = build(node.clone(), signer, RpcLimits::default()).unwrap();
    feed.store_snapshot(snapshot::build(&chain, None).unwrap());
    feed.set_address_index_height(1);
    let base = format!("/v1/address/{address}");
    let (status, first_page) = get(&router, &format!("{base}/utxos?limit=1")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(first_page["anchor"]["height"], 1);
    let pinned = first_page["next_cursor"].as_str().unwrap();
    let (status, first_event) = get(
        &router,
        &format!("{base}/history?after_height=0&at_height=1&limit=1"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(first_event["events"][0]["kind"], "received");
    let forward = first_event["next_cursor"].as_str().unwrap();
    assert_eq!(forward.len(), 238);
    shared.write().unwrap().advance().unwrap();
    chain
        .store()
        .apply_lock_index(
            indexed_head(2),
            &LockIndexUpdate {
                spent: vec![(coin(2, 1, owner), None)],
                created: vec![coin(4, 2, owner)],
            },
        )
        .unwrap();
    let (status, _) = get(&router, &format!("{base}/utxos?cursor={pinned}")).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, rest) = get(
        &router,
        &format!("{base}/utxos?after={}&limit=256", point(2)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rest["anchor"]["height"], 2);
    assert_eq!(rest["utxos"].as_array().unwrap().len(), 2);
    let (status, page) = get(
        &router,
        &format!("{base}/history?after_height=0&at_height=1&cursor={forward}&limit=256"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["indexed_height"], 2);
    assert_eq!(page["events"].as_array().unwrap().len(), 2);
    assert_eq!(page["events"][0]["kind"], "received");
    assert_eq!(page["events"][1]["kind"], "spent");
    assert!(page["next_cursor"].is_null());
    for query in [
        format!("cursor={forward}"),
        format!("after_height=0&at_height=2&cursor={forward}"),
        "after_height=0".into(),
        "after_height=2&at_height=1".into(),
        format!("cursor={pinned}&after={}", point(2)),
    ] {
        let route = if query.starts_with(&format!("cursor={pinned}")) {
            "utxos"
        } else {
            "history"
        };
        assert_eq!(
            get(&router, &format!("{base}/{route}?{query}")).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        get(
            &router,
            &format!("{base}/history?after_height=2&at_height=3")
        )
        .await
        .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    chain.store().retire_lock_history_below(2, 1).unwrap();
    let (status, missing) = get(
        &router,
        &format!("{base}/history?after_height=0&at_height=1&cursor={forward}"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(missing["reason"], "history_not_held");
    let (status, empty) = get(
        &router,
        &format!("{base}/history?after_height=0&at_height=0"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(empty["events"], serde_json::json!([]));
    assert!(empty["next_cursor"].is_null());
    let (status, batch) = post(
        &router,
        "/v1/address/balances",
        serde_json::json!({"api_version":1,"addresses":[address, GENESIS_ADDRESS]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(batch["indexed_height"], 2);
    let (status, batch) = post(
        &router,
        "/v1/address/utxos",
        serde_json::json!({"api_version":1,"addresses":[address, GENESIS_ADDRESS]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(batch["indexed_height"], 2);
    drop(router);
    drop(node);
    drop(shared);
    drop(chain);
    let _ = std::fs::remove_dir_all(path);
}
