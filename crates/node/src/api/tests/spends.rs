use crate::api::{build, feed::Feed, indexer, snapshot};
use crate::chain::engine::EngineLock;
use crate::chain::{
    api_limits::RpcLimits,
    engine::{
        CutEngine,
        tests::{REGISTRATION_WINDOW_PROBE, directory, mine_to},
    },
    restart_tests::{funded_manifest, mine_body, reopen_with_manifest, signed_payment},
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
use tenrai_client_api::{FinalizedCut, FinalizedKeyRegistryProofResponse, Hash384Hex};
use tenrai_primitives::{Address, AddressNetwork, SpendLock, mldsa65_commitment};
use tenrai_traidag::{
    WorkBody, verify_finalized_key_registry_absence, verify_finalized_key_registry_membership,
};
use tower::ServiceExt;

async fn get(router: &Router, path: &str) -> (StatusCode, Value) {
    let request = Request::get(path).body(Body::empty()).unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

async fn post(router: &Router, path: &str, body: Value) -> (StatusCode, Value) {
    let request = Request::post(path)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

fn router(engine: CutEngine) -> Router {
    let (router, _, _, _) = mounted(engine);
    router
}

fn mounted(engine: CutEngine) -> (Router, NodeHost, Arc<EngineLock<CutEngine>>, Arc<Feed>) {
    let chain = engine.chain().clone();
    let shared = Arc::new(EngineLock::new(engine));
    let node = NodeHost::new(Arc::clone(&shared));
    let signer = Arc::new(ResponseSigner::new(MlDsa65KeygenSeed::from_bytes([7; 32])));
    let (router, feed) = build(node.clone(), signer, RpcLimits::default()).unwrap();
    feed.store_snapshot(snapshot::build(&chain, None).unwrap());
    indexer::catch_up(&node, &feed).unwrap();
    (router, node, shared, feed)
}

#[tokio::test]
async fn key_references_only_report_the_finalized_registry() {
    let path = directory("api-key-references");
    let fixture = funded_manifest();
    let owner = Address::from_mldsa65_public_key(fixture.owner.public_key().as_bytes())
        .to_text(AddressNetwork::Development);
    let unknown = Address::new(SpendLock::key_mldsa65([0x6d; 40]).unwrap())
        .to_text(AddressNetwork::Development);
    let engine = {
        let mut node = reopen_with_manifest(&path, &fixture.manifest).unwrap();
        node.advance().unwrap();
        let payment = signed_payment(&node, fixture.outpoint, fixture.amount, &fixture.owner);
        node.admit_transaction_bytes(&payment.canonical_bytes())
            .unwrap();
        let template = node
            .work_template(SpendLock::key_mldsa65([0x72; 40]).unwrap(), 1)
            .unwrap();
        let rules = node.chain().rules().genesis().execution_rules();
        let body =
            WorkBody::from_bytes(&hex::decode(template.body_hex).unwrap(), rules.work_body())
                .unwrap();
        mine_body(&mut node, template.registration_height, body);
        node.advance().unwrap();
        node
    };
    let registered_head = engine.chain().finalized_head().unwrap();
    let (router, node, shared, feed) = mounted(engine);

    let (status, registered) = post(
        &router,
        "/v1/keys/registered",
        serde_json::json!({
            "api_version": 1,
            "addresses": [owner, unknown, owner]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(registered["api_version"], 1);
    assert_eq!(
        registered["admission_anchor"]["height"],
        registered_head.height()
    );
    assert_eq!(
        registered["admission_anchor"]["state_root"],
        registered_head.state_root().to_hex()
    );
    assert_eq!(
        registered["registrations"][0]["usable_at_admission_anchor"],
        false
    );
    assert_eq!(
        registered["registrations"][1]["usable_at_admission_anchor"],
        false
    );

    let head = {
        let mut engine = shared.write().unwrap();
        engine.advance().unwrap();
        engine.chain().finalized_head().unwrap()
    };
    let chain = shared.read().unwrap().chain().clone();
    feed.store_snapshot(snapshot::build(&chain, None).unwrap());
    let (status, finalized) = post(
        &router,
        "/v1/keys/registered",
        serde_json::json!({
            "api_version": 1,
            "addresses": [owner, unknown, owner]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(finalized["api_version"], 1);
    assert_eq!(finalized["admission_anchor"]["height"], head.height());
    assert_eq!(
        finalized["admission_anchor"]["cut_id"],
        head.cut_id().to_hex()
    );
    assert_eq!(
        finalized["admission_anchor"]["state_root"],
        head.state_root().to_hex()
    );
    assert_eq!(finalized["registrations"].as_array().unwrap().len(), 2);
    assert_eq!(
        finalized["registrations"][0]["usable_at_admission_anchor"],
        true
    );
    assert_eq!(
        finalized["registrations"][1]["usable_at_admission_anchor"],
        false
    );

    drop(router);
    drop(node);
    drop(shared);
    let _ = std::fs::remove_dir_all(&path);
}

#[tokio::test]
async fn key_registry_proofs_cover_finalized_membership_and_absence() {
    let path = directory("api-key-registry-proofs");
    let fixture = funded_manifest();
    let owner_lock = SpendLock::for_mldsa65(fixture.owner.public_key().as_bytes());
    let missing_lock = SpendLock::key_mldsa65([0x6d; 40]).unwrap();
    let engine = {
        let mut node = reopen_with_manifest(&path, &fixture.manifest).unwrap();
        node.advance().unwrap();
        let payment = signed_payment(&node, fixture.outpoint, fixture.amount, &fixture.owner);
        node.admit_transaction_bytes(&payment.canonical_bytes())
            .unwrap();
        let template = node
            .work_template(SpendLock::key_mldsa65([0x72; 40]).unwrap(), 1)
            .unwrap();
        let rules = node.chain().rules().genesis().execution_rules();
        let body =
            WorkBody::from_bytes(&hex::decode(template.body_hex).unwrap(), rules.work_body())
                .unwrap();
        mine_body(&mut node, template.registration_height, body);
        node.advance().unwrap();
        node.advance().unwrap();
        node
    };
    let head = engine.chain().finalized_head().unwrap();
    let anchor = FinalizedCut {
        height: head.height(),
        cut_id: Hash384Hex::new(head.cut_id()),
        state_root: Hash384Hex::new(head.state_root()),
        validator_set_id: Hash384Hex::new(head.validator_set_id()),
    };
    let (router, node, shared, _) = mounted(engine);
    let mut locks = vec![owner_lock, missing_lock];
    locks.sort_unstable();
    let body = serde_json::json!({
        "api_version": 1,
        "anchor": anchor,
        "lock_commitments": locks.iter().map(|lock| hex::encode(lock.commitment())).collect::<Vec<_>>(),
    });

    let (status, value) = post(&router, "/v1/proofs/keys", body).await;
    assert_eq!(status, StatusCode::OK);
    let response: FinalizedKeyRegistryProofResponse = serde_json::from_value(value).unwrap();
    assert_eq!(response.anchor, anchor);
    assert_eq!(response.proofs.len(), locks.len());
    for (entry, lock) in response.proofs.iter().zip(&locks) {
        assert_eq!(entry.lock_commitment.as_bytes(), &lock.commitment());
        if *lock == owner_lock {
            let record = entry.record.as_ref().expect("registered owner key");
            let verified = verify_finalized_key_registry_membership(
                anchor.state_root.hash(),
                anchor.height,
                response.state_commitment.as_bytes(),
                *lock,
                record.as_bytes(),
                &entry.proof.decode(),
            )
            .unwrap();
            assert_eq!(verified.public_key().as_slice(), record.as_bytes());
        } else {
            assert!(entry.record.is_none());
            verify_finalized_key_registry_absence(
                anchor.state_root.hash(),
                anchor.height,
                response.state_commitment.as_bytes(),
                *lock,
                &entry.proof.decode(),
            )
            .unwrap();
        }
    }

    drop(router);
    drop(node);
    drop(shared);
    let _ = std::fs::remove_dir_all(&path);
}

#[tokio::test]
async fn a_spent_work_reward_keeps_its_amount_block_and_fee_across_a_restart() {
    let path = directory("api-spent-reward");
    let fixture = funded_manifest();
    let public_key = fixture.owner.public_key();
    let owner = Address::from_mldsa65_public_key(public_key.as_bytes())
        .to_text(AddressNetwork::Development);
    let (transaction_id, block, reward, paid_height, fee) = {
        let mut node = reopen_with_manifest(&path, &fixture.manifest).unwrap();
        node.advance().unwrap();
        let block = mine_to(&mut node, 2, mldsa65_commitment(public_key.as_bytes()), 0);
        let mut paid = Vec::new();
        for _ in 0..REGISTRATION_WINDOW_PROBE {
            paid.extend(node.advance_detailed().unwrap().paid);
            if !paid.is_empty() {
                break;
            }
        }
        let reward = paid.pop().expect("the mined block is paid");
        let paid_height = node.chain().finalized_head().unwrap().height();

        let payment = signed_payment(&node, reward.outpoint, reward.amount, &fixture.owner);
        let fee = reward.amount - payment.body().outputs()[0].amount;
        node.admit_transaction_bytes(&payment.canonical_bytes())
            .unwrap();
        let template = node
            .work_template(SpendLock::key_mldsa65([0x72; 40]).unwrap(), 1)
            .unwrap();
        let rules = node.chain().rules().genesis().execution_rules();
        let body =
            WorkBody::from_bytes(&hex::decode(template.body_hex).unwrap(), rules.work_body())
                .unwrap();
        mine_body(&mut node, template.registration_height, body);
        for _ in 0..REGISTRATION_WINDOW_PROBE {
            if node.advance_detailed().unwrap().fees.total_atoms > 0 {
                break;
            }
        }
        (payment.transaction_id(), block, reward, paid_height, fee)
    };

    let router = router(reopen_with_manifest(&path, &fixture.manifest).unwrap());
    let (status, view) = get(
        &router,
        &format!("/v1/transactions/{}", transaction_id.to_hex()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view["status"]["lifecycle"], "finalized");
    let paying_block = view["status"]["observed_work"]["block_id"]
        .as_str()
        .unwrap();
    let (_, paying) = get(&router, &format!("/v1/blocks/{paying_block}")).await;
    let registered = paying["registration_height"].as_u64().unwrap();
    let (_, registration_cut) = get(&router, &format!("/v1/cuts/{registered}")).await;
    assert_eq!(view["status"]["registered_cut"], registration_cut["cut"]);
    assert!(registered < view["status"]["finalized_cut"]["height"].as_u64().unwrap());
    let (_, single) = get(
        &router,
        &format!("/v1/transactions/{}/status", transaction_id.to_hex()),
    )
    .await;
    assert_eq!(single["registered_cut"], registration_cut["cut"]);
    let (_, batch) = post(
        &router,
        "/v1/transactions/status",
        serde_json::json!({ "api_version": 1, "transaction_ids": [transaction_id.to_hex()] }),
    )
    .await;
    assert_eq!(
        batch["statuses"][0]["registered_cut"],
        registration_cut["cut"]
    );
    let spends = &view["inputs"][0]["spends"];
    assert_eq!(spends["source"], "work_reward");
    assert_eq!(spends["block_id"], block.to_hex());
    assert_eq!(spends["address"], owner);
    assert_eq!(spends["amount"], reward.amount.to_string());
    assert_eq!(spends["created_finalized_height"], paid_height);
    assert_eq!(view["input_total"], reward.amount.to_string());
    assert_eq!(view["output_total"], (reward.amount - fee).to_string());
    assert_eq!(view["fee"], fee.to_string());
    assert_eq!(view["authorizations"][0]["profile"], "direct_mldsa65");
    assert_eq!(view["authorizations"][0]["input_index"], 0);
    assert_eq!(view["authorizations"][0]["signature_count"], 1);
    assert_eq!(
        view["authorizations"][0]["lock_commitment"],
        hex::encode(mldsa65_commitment(public_key.as_bytes()))
    );
    assert!(view["authorizations"][0].get("public_key").is_none());
    assert!(view["authorizations"][0].get("signature").is_none());

    let (_, rewarded) = get(&router, &format!("/v1/blocks/{}", block.to_hex())).await;
    let earned = &rewarded["reward"];
    assert_eq!(earned["state"], "paid");
    let fees: u128 = earned["fees"].as_str().unwrap().parse().unwrap();
    let subsidy: u128 = earned["subsidy"].as_str().unwrap().parse().unwrap();
    assert_eq!((fees + subsidy).to_string(), reward.amount.to_string());
    assert!(earned["payable_from_height"].as_u64().unwrap() <= paid_height);
    assert_eq!(paying["reward"]["state"], "pending");
    assert_eq!(paying["reward"]["subsidy"], Value::Null);
    let (_, executed) = get(
        &router,
        &format!("/v1/cuts/{}/blocks", paying["execution_height"]),
    )
    .await;
    let listed = executed["blocks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|listed| listed["block_id"] == paying["block_id"])
        .unwrap();
    assert_eq!(listed["reward"], paying["reward"]);

    let (_, cut) = get(&router, &format!("/v1/cuts/{paid_height}")).await;
    assert_eq!(cut["rewards"][0]["block_id"], block.to_hex());
    assert!(cut["finalized_at_millis"].as_u64().is_some());
    let (_, page) = get(
        &router,
        &format!("/v1/cuts?before={}&limit=1", paid_height + 1),
    )
    .await;
    assert_eq!(page["cuts"][0]["rewards"], reward.amount.to_string());

    let (_, genesis) = get(&router, "/v1/cuts/0").await;
    assert_eq!(
        genesis["rewards"],
        Value::Null,
        "unknown history is not reported as zero"
    );
    assert_eq!(genesis["finalized_at_millis"], Value::Null);
    drop(router);
    let _ = std::fs::remove_dir_all(&path);
}

/// A cut install or a crowded mempool can hold the engine past the wait of a read. What the store
/// holds final is answered all the same; only what the engine alone knows has to wait.
#[tokio::test]
async fn a_final_transaction_is_answered_while_the_engine_is_held() {
    let path = directory("api-held-engine-status");
    let fixture = funded_manifest();
    let (engine, transaction_id) = {
        let mut node = reopen_with_manifest(&path, &fixture.manifest).unwrap();
        node.advance().unwrap();
        let payment = signed_payment(&node, fixture.outpoint, fixture.amount, &fixture.owner);
        node.admit_transaction_bytes(&payment.canonical_bytes())
            .unwrap();
        let template = node
            .work_template(SpendLock::key_mldsa65([0x72; 40]).unwrap(), 1)
            .unwrap();
        let rules = node.chain().rules().genesis().execution_rules();
        let body =
            WorkBody::from_bytes(&hex::decode(template.body_hex).unwrap(), rules.work_body())
                .unwrap();
        mine_body(&mut node, template.registration_height, body);
        for _ in 0..REGISTRATION_WINDOW_PROBE {
            if node.advance_detailed().unwrap().fees.total_atoms > 0 {
                break;
            }
        }
        (node, payment.transaction_id().to_hex())
    };
    let (router, node, shared, _) = mounted(engine);
    let unknown = "55".repeat(48);

    let engine = Arc::clone(&shared);
    let (held, holding) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn(move || {
        let _engine = engine.write().unwrap();
        held.send(()).unwrap();
        let _ = released.recv();
    });
    holding.recv().unwrap();
    let (single_status, single) = get(
        &router,
        &format!("/v1/transactions/{transaction_id}/status"),
    )
    .await;
    let (batch_status, batch) = post(
        &router,
        "/v1/transactions/status",
        serde_json::json!({ "api_version": 1, "transaction_ids": [transaction_id] }),
    )
    .await;
    let (view_status, view) = get(&router, &format!("/v1/transactions/{transaction_id}")).await;
    let (unknown_status, _) = get(&router, &format!("/v1/transactions/{unknown}/status")).await;
    release.send(()).unwrap();
    holder.join().unwrap();

    assert_eq!(single_status, StatusCode::OK, "{single}");
    assert_eq!(single["lifecycle"], "finalized");
    assert_eq!(batch_status, StatusCode::OK, "{batch}");
    assert_eq!(batch["statuses"][0]["lifecycle"], "finalized");
    assert_eq!(view_status, StatusCode::OK, "{view}");
    assert_eq!(view["status"]["lifecycle"], "finalized");
    assert_eq!(
        unknown_status,
        StatusCode::SERVICE_UNAVAILABLE,
        "whether the pool holds it only the engine knows"
    );
    let (status, _) = get(&router, &format!("/v1/transactions/{unknown}/status")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    drop(router);
    drop(node);
    drop(shared);
    let _ = std::fs::remove_dir_all(&path);
}

/// The install hands the address index who spent what, the same as the index reads from the
/// cut's transaction records and blocks otherwise.
#[tokio::test]
async fn the_install_hands_the_index_the_spenders_it_would_read_from_the_blocks() {
    let path = directory("api-held-spenders");
    let fixture = funded_manifest();
    let public_key = fixture.owner.public_key();
    let mut node = reopen_with_manifest(&path, &fixture.manifest).unwrap();
    node.advance().unwrap();
    mine_to(&mut node, 2, mldsa65_commitment(public_key.as_bytes()), 0);
    let mut paid = Vec::new();
    for _ in 0..REGISTRATION_WINDOW_PROBE {
        paid.extend(node.advance_detailed().unwrap().paid);
        if !paid.is_empty() {
            break;
        }
    }
    let reward = paid.pop().expect("the mined block is paid");
    let payment = signed_payment(&node, reward.outpoint, reward.amount, &fixture.owner);
    node.admit_transaction_bytes(&payment.canonical_bytes())
        .unwrap();
    let template = node
        .work_template(SpendLock::key_mldsa65([0x72; 40]).unwrap(), 1)
        .unwrap();
    let rules = node.chain().rules().genesis().execution_rules();
    let body =
        WorkBody::from_bytes(&hex::decode(template.body_hex).unwrap(), rules.work_body()).unwrap();
    mine_body(&mut node, template.registration_height, body);
    for _ in 0..REGISTRATION_WINDOW_PROBE {
        if node.advance_detailed().unwrap().fees.total_atoms > 0 {
            break;
        }
    }
    let chain = node.chain().clone();
    let height = chain.finalized_head().unwrap().height();
    let held = chain
        .store()
        .held_cut_spenders(height)
        .expect("the install held the cut's spenders");
    assert_eq!(held.get(&reward.outpoint), Some(&payment.transaction_id()));
    let read = indexer::transparent_spenders_at(&chain, height).unwrap();
    assert_eq!(*held, read);
    let feed = Feed::new(AddressNetwork::Development);
    let id = payment.transaction_id();
    for tracking in [false, true] {
        let outcomes = crate::api::feed_task::record_finalized(&chain, &feed, height, 1, tracking);
        if tracking {
            assert_eq!(
                outcomes,
                [(
                    id,
                    tenrai_client_api::MempoolRemovalReason::Finalized,
                    Some(height)
                )]
            );
        } else {
            assert!(outcomes.is_empty());
        }
        let recent = feed.recent_transactions(2);
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].transaction_id.hash(), id);
        assert_eq!(recent[0].finalized_height, Some(height));
    }
    drop(node);
    let _ = std::fs::remove_dir_all(path);
}
