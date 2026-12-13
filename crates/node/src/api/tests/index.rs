use crate::api::{build, indexer, snapshot};
use crate::chain::engine::EngineLock;
use crate::chain::{
    api_limits::RpcLimits,
    engine::tests::{REGISTRATION_WINDOW_PROBE, TEST_MINER_TAG, directory, engine, mine_to},
};
use crate::p2p::host::NodeHost;
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use serde_json::Value;
use std::sync::Arc;
use tenrai_auth::{MlDsa65KeygenSeed, api_envelope::ResponseSigner};
use tenrai_primitives::{Address, SpendLock};
use tower::ServiceExt;

const GENESIS_ADDRESS: &str =
    "dtrai1qyqjyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3qzwefng";

async fn get(router: &Router, path: &str) -> (StatusCode, Value) {
    answer(router, Request::get(path).body(Body::empty()).unwrap()).await
}

async fn post(router: &Router, path: &str, body: Value) -> (StatusCode, Value) {
    let request = Request::post(path)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    answer(router, request).await
}

async fn answer(router: &Router, request: Request<Body>) -> (StatusCode, Value) {
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

#[tokio::test]
async fn the_address_index_follows_finality_from_genesis_to_rewards() {
    let path = directory("api-index");
    let mut engine = engine(&path);
    engine.advance().unwrap();
    let chain = engine.chain().clone();
    let shared = Arc::new(EngineLock::new(engine));
    let node = NodeHost::new(Arc::clone(&shared));
    let signer = Arc::new(ResponseSigner::new(MlDsa65KeygenSeed::from_bytes([7; 32])));
    let (router, feed) = build(node.clone(), signer, RpcLimits::default()).unwrap();
    feed.store_snapshot(snapshot::build(&chain, None).unwrap());

    let (status, _) = get(&router, &format!("/v1/address/{GENESIS_ADDRESS}/balance")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    indexer::catch_up(&node, &feed).unwrap();
    assert_eq!(feed.address_index_height(), Some(1));
    let (status, genesis) = get(&router, &format!("/v1/address/{GENESIS_ADDRESS}/balance")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(genesis["balance"], "1900000000000000");
    assert_eq!(genesis["utxos"], 1);

    let miner = [0x5a; 40];
    let block;
    {
        let mut engine = shared.write().unwrap();
        block = mine_to(&mut engine, 2, miner, 0);
        let mut paid = Vec::new();
        for _ in 0..REGISTRATION_WINDOW_PROBE {
            paid.extend(engine.advance_detailed().unwrap().paid);
            if !paid.is_empty() {
                break;
            }
        }
        assert_eq!(paid.len(), 1, "the mined block must be paid");
    }
    indexer::catch_up(&node, &feed).unwrap();
    let head = shared.read().unwrap().chain().finalized_head().unwrap();
    assert_eq!(feed.address_index_height(), Some(head.height()));
    let (_, view) = get(&router, &format!("/v1/blocks/{}", block.to_hex())).await;
    assert_eq!(view["miner_tag"], TEST_MINER_TAG);

    let address = Address::new(SpendLock::key_mldsa65(miner).unwrap()).to_text(
        chain
            .rules()
            .genesis()
            .execution_rules()
            .network()
            .address_network(),
    );
    let (_, balance) = get(&router, &format!("/v1/address/{address}/balance")).await;
    assert_ne!(balance["balance"], "0");
    assert_eq!(balance["utxos"], 1);

    let (_, page) = get(&router, &format!("/v1/address/{address}/utxos")).await;
    assert_eq!(page["utxos"][0]["source"], "work_reward");
    assert_eq!(page["anchor"]["height"], head.height());

    let (_, history) = get(&router, &format!("/v1/address/{address}/history")).await;
    assert_eq!(history["events"][0]["kind"], "received");
    assert_eq!(history["events"].as_array().unwrap().len(), 1);

    let (status, changes) = post(
        &router,
        "/v1/address/changes",
        serde_json::json!({
            "api_version": 1,
            "addresses": [address, GENESIS_ADDRESS],
            "after_height": 1
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(changes["indexed_height"], head.height());
    let listed = changes["changes"].as_array().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["address"], address);
    assert_eq!(listed[0]["balance"], balance["balance"]);
    assert_eq!(listed[0]["received"][0]["source"], "work_reward");
    assert_eq!(listed[0]["spent"].as_array().unwrap().len(), 0);

    let (status, changed) = get(&router, &format!("/v1/cuts/{}/addresses", head.height())).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        changed["addresses"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry == &Value::String(address.clone()))
    );
    let (status, genesis) = get(&router, "/v1/cuts/0/changes").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        genesis["changes"].as_array().unwrap().iter().any(|change| {
            change["address"] == GENESIS_ADDRESS && change["source"] == "genesis"
        })
    );
    let (status, _) = get(&router, "/v1/cuts/1/addresses").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = get(
        &router,
        &format!("/v1/cuts/{}/addresses", head.height() + 1),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    let (status, changes) = get(&router, &format!("/v1/cuts/{}/changes", head.height())).await;
    assert_eq!(status, StatusCode::OK);
    let reward = changes["changes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|change| change["address"] == Value::String(address.clone()))
        .expect("the reward is a change of this cut");
    assert_eq!(reward["kind"], "received");
    assert_eq!(reward["source"], "work_reward");
    let held = feed.changes_at(head.height()).unwrap();
    let recomputed = indexer::changes_at(&chain, head.height()).unwrap();
    assert_eq!(held.len(), recomputed.len());
    assert!(
        held.iter()
            .zip(recomputed.iter())
            .all(|(left, right)| left.record == right.record && left.kind == right.kind)
    );

    feed.store_snapshot(snapshot::build(&chain, None).unwrap());
    for height in 1..=head.height() {
        let (_, cut) = get(&router, &format!("/v1/cuts/{height}")).await;
        let (status, blocks) = get(&router, &format!("/v1/cuts/{height}/blocks")).await;
        assert_eq!(status, StatusCode::OK);
        let executed = blocks["blocks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|block| {
                assert_eq!(block["execution_height"], height);
                block["block_id"].clone()
            })
            .collect::<Vec<_>>();
        for block_id in &executed {
            let (_, block) = get(
                &router,
                &format!("/v1/blocks/{}", block_id.as_str().unwrap()),
            )
            .await;
            assert_eq!(
                block["state"], "executed",
                "an empty block still reports its execution"
            );
            assert_eq!(block["execution_height"], height);
        }
        assert_eq!(Value::Array(executed), cut["executed_blocks"]);
    }

    let (status, transactions) =
        get(&router, &format!("/v1/cuts/{}/transactions", head.height())).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(transactions["next_cursor"], Value::Null);

    let (_, settled) = post(
        &router,
        "/v1/address/changes",
        serde_json::json!({
            "api_version": 1,
            "addresses": [address],
            "after_height": head.height()
        }),
    )
    .await;
    assert_eq!(settled["changes"].as_array().unwrap().len(), 0);

    let (status, _) = get(&router, "/v1/address/not-an-address/balance").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Only addresses with retained outputs need a rescan.
    let unused = Address::new(SpendLock::key_mldsa65([0x77; 40]).unwrap())
        .to_text(tenrai_primitives::AddressNetwork::Development);
    // The index began at the state of cut 1: its changes start with the next cut.
    let (_, whole) = get(&router, &format!("/v1/address/{address}/history")).await;
    assert_eq!(whole["history_from"], 2);
    let scan = |after: u64| {
        serde_json::json!({
            "api_version": 1,
            "addresses": [address, GENESIS_ADDRESS, unused],
            "after_height": after
        })
    };
    let (_, nothing_gone) = post(&router, "/v1/address/changes", scan(1)).await;
    assert_eq!(nothing_gone["resync"], serde_json::json!([]));
    // Retire the only indexed event, a reward at the current head.
    // The history floor must advance with it.
    let retired = chain
        .store()
        .retire_lock_history_below(head.height() + 1, 1 << 20)
        .unwrap();
    assert!(retired > 0);
    let (_, cut_short) = get(&router, &format!("/v1/address/{address}/history")).await;
    assert_eq!(cut_short["history_from"], head.height() + 1);
    assert_eq!(
        cut_short["next_cursor"],
        Value::Null,
        "a page ends, and says where"
    );
    let (status, read_anew) = post(&router, "/v1/address/changes", scan(0)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(read_anew["changes"], serde_json::json!([]));
    assert_eq!(
        read_anew["resync"],
        serde_json::json!([address, GENESIS_ADDRESS])
    );
    let (_, still_whole) = post(&router, "/v1/address/changes", scan(head.height())).await;
    assert_eq!(
        still_whole["resync"],
        serde_json::json!([]),
        "nothing gone since that cut"
    );
    drop(router);
    drop(node);
    drop(shared);
    let _ = std::fs::remove_dir_all(&path);
}

#[tokio::test]
async fn address_reads_wait_for_a_checked_index_anchor() {
    let path = directory("api-index-resume");
    let mut engine = engine(&path);
    let head = engine.advance().unwrap();
    let chain = engine.chain().clone();
    let mut wrong_root = head.state_root();
    wrong_root.0[0] ^= 1;
    let stale = tenrai_traidag_storage::LockIndexHead {
        height: head.height(),
        cut_id: head.cut_id(),
        state_root: wrong_root,
    };
    chain.store().seed_lock_index(stale, &[], true).unwrap();
    let shared = Arc::new(EngineLock::new(engine));
    let node = NodeHost::new(Arc::clone(&shared));
    let signer = Arc::new(ResponseSigner::new(MlDsa65KeygenSeed::from_bytes([7; 32])));
    let (router, feed) = build(node.clone(), signer, RpcLimits::default()).unwrap();
    feed.store_snapshot(snapshot::build(&chain, None).unwrap());
    let route = format!("/v1/address/{GENESIS_ADDRESS}/utxos");
    assert_eq!(
        get(&router, &route).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );

    indexer::catch_up(&node, &feed).unwrap();
    let (status, page) = get(&router, &route).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["anchor"]["state_root"], head.state_root().to_hex());
    assert_eq!(page["utxos"].as_array().unwrap().len(), 1);

    chain.store().reset_lock_index().unwrap();
    chain.store().seed_lock_index(stale, &[], true).unwrap();
    feed.push_changes(head.height(), vec![]);
    let next = shared.write().unwrap().advance().unwrap();
    indexer::catch_up(&node, &feed).unwrap();
    assert!(feed.changes_at(head.height()).is_none());
    assert_eq!(feed.address_index_height(), Some(next.height()));
    assert_eq!(
        chain.store().lock_changes_from().unwrap(),
        Some(next.height() + 1)
    );
    let (status, page) = get(&router, &route).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["anchor"]["state_root"], next.state_root().to_hex());
    assert_eq!(page["utxos"].as_array().unwrap().len(), 1);

    feed.invalidate_address_index();
    assert_eq!(feed.address_index_height(), None);
    assert_eq!(
        get(&router, &route).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    drop((router, node, shared, chain));
    let _ = std::fs::remove_dir_all(path);
}

#[path = "index/forward_history.rs"]
mod forward_history;

#[path = "index/history_ranges.rs"]
mod history_ranges;

#[tokio::test]
async fn a_cut_request_waits_a_moment_for_the_address_index() {
    let path = directory("api-index-wait");
    let mut engine = engine(&path);
    engine.advance().unwrap();
    let chain = engine.chain().clone();
    let shared = Arc::new(EngineLock::new(engine));
    let node = NodeHost::new(Arc::clone(&shared));
    let signer = Arc::new(ResponseSigner::new(MlDsa65KeygenSeed::from_bytes([7; 32])));
    let (router, feed) = build(node.clone(), signer, RpcLimits::default()).unwrap();
    indexer::catch_up(&node, &feed).unwrap();
    for _ in 0..2 {
        shared.write().unwrap().advance().unwrap();
    }
    feed.store_snapshot(snapshot::build(&chain, None).unwrap());
    let head = chain.finalized_head().unwrap().height();
    assert!(feed.address_index_height() < Some(head));

    let (status, unavailable) = get(&router, &format!("/v1/cuts/{head}/transactions")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        unavailable["message"],
        "the address index has not reached this cut yet"
    );

    let indexing = {
        let (node, feed) = (node.clone(), Arc::clone(&feed));
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            tokio::task::spawn_blocking(move || indexer::catch_up(&node, &feed))
                .await
                .unwrap()
                .unwrap();
        })
    };
    let (status, answered) = get(&router, &format!("/v1/cuts/{head}/transactions")).await;
    indexing.await.unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answered["height"], head);

    drop(router);
    drop(node);
    drop(shared);
    let _ = std::fs::remove_dir_all(path);
}

/// A run without the address index answers every address read that it is off, also where an
/// earlier run left an index behind, and holds nothing for it.
#[tokio::test]
async fn a_node_without_the_address_index_says_so_and_never_answers_from_an_old_one() {
    let path = directory("api-index-off");
    let mut engine = engine(&path);
    engine.advance().unwrap();
    let chain = engine.chain().clone();
    let shared = Arc::new(EngineLock::new(engine));
    let node = NodeHost::new(Arc::clone(&shared));
    let signer = Arc::new(ResponseSigner::new(MlDsa65KeygenSeed::from_bytes([7; 32])));
    let (router, feed) = build(node.clone(), Arc::clone(&signer), RpcLimits::default()).unwrap();
    feed.store_snapshot(snapshot::build(&chain, None).unwrap());
    indexer::catch_up(&node, &feed).unwrap();
    let balance = format!("/v1/address/{GENESIS_ADDRESS}/balance");
    assert_eq!(get(&router, &balance).await.0, StatusCode::OK);

    let public = crate::api::PublicApi {
        address_index: false,
        ..crate::api::PublicApi::default()
    };
    let (router, _, feed) =
        crate::api::build_with_mining_control(node, signer, RpcLimits::default(), public).unwrap();
    feed.store_snapshot(snapshot::build(&chain, None).unwrap());
    assert!(feed.address_index_is_off());
    for path in [
        balance,
        format!("/v1/address/{GENESIS_ADDRESS}/utxos"),
        format!("/v1/address/{GENESIS_ADDRESS}/history"),
    ] {
        let (status, body) = get(&router, &path).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}");
        assert!(body.to_string().contains("turned off"), "{path}: {body}");
    }
    let (status, body) = post(
        &router,
        "/v1/address/balances",
        serde_json::to_value(tenrai_client_api::AddressBatchRequest {
            api_version: tenrai_client_api::ApiVersion::V1,
            addresses: vec![GENESIS_ADDRESS.to_owned()],
        })
        .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(body.to_string().contains("turned off"), "{body}");
    assert!(chain.store().held_cut_spenders(1).is_none());
    drop(router);
    let _ = std::fs::remove_dir_all(path);
}
