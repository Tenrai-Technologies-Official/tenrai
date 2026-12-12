use super::*;
use std::time::{Duration, Instant};
use tenrai_primitives::SpendLock;

fn template_request(node: &NodeHost) -> Value {
    let network = node.rules().unwrap().network().address_network();
    let payout = Address::new(SpendLock::key_mldsa65([1; 40]).unwrap()).to_text(network);
    serde_json::json!({ "payout": payout, "max_transactions": 1 })
}

#[tokio::test]
async fn an_idle_mempool_is_reported_only_for_opted_in_active_templates() {
    let (_, mining, node, _, path) = api_routers_with_node(
        "api-template-idle-mempool",
        2,
        RpcLimits::default(),
        PublicApi::default(),
    );
    node.allow_unsynced_mining(true);
    let mut request = template_request(&node);
    let (status, legacy) = post(&mining, "/v1/mining/templates", request.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(legacy.get("mempool_empty").is_none());

    request["report_mempool_empty"] = serde_json::json!(true);
    let (status, active) = post(&mining, "/v1/mining/templates", request.clone()).await;
    assert_eq!(status, StatusCode::OK, "{active}");
    assert_eq!(active["mempool_empty"], true);
    assert_eq!(active["body_hex"], legacy["body_hex"]);

    request["max_transactions"] = serde_json::json!(0);
    let (status, filler) = post(&mining, "/v1/mining/templates", request).await;
    assert_eq!(status, StatusCode::OK, "{filler}");
    assert!(filler.get("mempool_empty").is_none());
    drop((mining, node));
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn a_payment_admitted_after_empty_work_is_included_on_the_same_anchor() {
    let (_, mining, node, _, path) = api_routers_with_node(
        "api-template-new-payment",
        1,
        RpcLimits::default(),
        PublicApi::default(),
    );
    node.allow_unsynced_mining(true);
    let request = template_request(&node);
    let (status, empty) = post(&mining, "/v1/mining/templates", request.clone()).await;
    assert_eq!(status, StatusCode::OK, "{empty}");
    let id = crate::api::tests::pending::admit_payment(&mut node.shared_engine().write().unwrap());
    let (status, filled) = post(&mining, "/v1/mining/templates", request).await;
    assert_eq!(status, StatusCode::OK, "{filled}");
    assert_eq!(empty["work_ref"], filled["work_ref"]);
    let rules = node.rules().unwrap();
    let profile = rules.at(filled["registration_height"].as_u64().unwrap());
    let bytes = hex::decode(filled["body_hex"].as_str().unwrap()).unwrap();
    let body = tenrai_traidag::WorkBody::from_bytes(&bytes, profile.execution_rules().work_body())
        .unwrap();
    assert_eq!(body.transactions().len(), 1);
    assert_eq!(body.transactions()[0].transaction_id(), id);
    drop((mining, node));
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn an_empty_template_from_a_busy_mempool_does_not_report_idle() {
    let (node, _, path) = crate::api::tests::pending::pooled("api-template-busy-mempool");
    node.allow_unsynced_mining(true);
    let signer = Arc::new(ResponseSigner::new(MlDsa65KeygenSeed::from_bytes([7; 32])));
    let (_, mining, _) = build_with_mining_control(
        node.clone(),
        signer,
        RpcLimits::default(),
        PublicApi::default(),
    )
    .unwrap();
    let mut request = template_request(&node);
    request["report_mempool_empty"] = serde_json::json!(true);
    let (status, leased) = post(&mining, "/v1/mining/templates", request.clone()).await;
    assert_eq!(status, StatusCode::OK, "{leased}");
    assert!(leased.get("mempool_empty").is_none());

    let (status, empty) = post(&mining, "/v1/mining/templates", request).await;
    assert_eq!(status, StatusCode::OK, "{empty}");
    assert!(empty.get("mempool_empty").is_none());
    assert!(empty["body_hex"].as_str().unwrap().len() < leased["body_hex"].as_str().unwrap().len());
    drop((mining, node));
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn a_template_does_not_queue_behind_block_submissions() {
    let path = directory("api-template-own-lane");
    let mut engine = engine(&path);
    for _ in 0..2 {
        engine.advance().unwrap();
    }
    let node = NodeHost::new(Arc::new(EngineLock::new(engine)));
    node.allow_unsynced_mining(true);
    let signer = Arc::new(ResponseSigner::new(MlDsa65KeygenSeed::from_bytes([7; 32])));
    let limits = RpcLimits {
        mining_slots: 1,
        ..RpcLimits::default()
    };
    let (state, _, _) = crate::api::build_state(node.clone(), signer, limits).unwrap();
    let submission = state
        .admission
        .try_acquire(crate::chain::api_limits::RpcLane::Mining)
        .unwrap();
    let request = serde_json::from_value(template_request(&node)).unwrap();
    let asked = Instant::now();
    let template = crate::api::pool_routes::mining_template(
        axum::extract::State(state.clone()),
        axum::Json(request),
    )
    .await;
    assert!(
        template.is_ok(),
        "the template waited for the submission lane"
    );
    assert!(asked.elapsed() < crate::chain::api_limits::LANE_WAIT);
    drop((submission, state, node));
    let _ = std::fs::remove_dir_all(path);
}

/// Holds the engine for writing on a thread of its own for `held`, as a cut install does.
fn hold_the_engine(node: &NodeHost, held: Duration) -> std::thread::JoinHandle<()> {
    let shared = node.shared_engine();
    let (taken, wait) = std::sync::mpsc::channel();
    let holder = std::thread::spawn(move || {
        let engine = shared.write().unwrap();
        taken.send(()).unwrap();
        std::thread::sleep(held);
        drop(engine);
    });
    wait.recv().unwrap();
    holder
}

#[test]
fn a_template_answers_while_the_sync_status_cannot_be_read() {
    let (_, mining, node, _, path) = api_routers_with_node(
        "api-template-sync-status",
        2,
        RpcLimits::default(),
        PublicApi::default(),
    );
    node.allow_unsynced_mining(true);
    let request = template_request(&node);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    // The template uses the cached head while sync status is locked.
    let (status, template) = node.with_busy_sync_status_for_test(|| {
        runtime.block_on(post(&mining, "/v1/mining/templates", request))
    });
    assert_eq!(status, StatusCode::OK, "{template}");
    assert!(template["body_hex"].is_string(), "{template}");
    drop((mining, node));
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_template_answers_while_an_install_holds_the_engine() {
    let (_, mining, node, _, path) = api_routers_with_node(
        "api-template-held-engine",
        2,
        RpcLimits::default(),
        PublicApi::default(),
    );
    node.allow_unsynced_mining(true);
    let request = template_request(&node);
    let holder = hold_the_engine(&node, Duration::from_millis(2_500));
    let asked = Instant::now();
    let (status, template) = post(&mining, "/v1/mining/templates", request).await;
    let waited = asked.elapsed();
    assert_eq!(status, StatusCode::OK, "{template}");
    assert!(
        waited < Duration::from_millis(500),
        "the template waited for the engine: {waited:?}"
    );
    holder.join().unwrap();
    drop((mining, node));
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_template_waits_for_an_installed_cut_to_reach_memory() {
    let (_, mining, node, _, path) = api_routers_with_node(
        "api-template-moving",
        2,
        RpcLimits::default(),
        PublicApi::default(),
    );
    node.allow_unsynced_mining(true);
    let request = template_request(&node);
    let book = node.template_book().unwrap();
    let before = book.base_for_test().unwrap().version;
    let moving = book.move_to_new_cut();
    let republish = {
        let node = node.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            let base = node.shared_engine().read().unwrap().template_base();
            moving.complete(base);
        })
    };
    let asked = Instant::now();
    let (status, template) = post(&mining, "/v1/mining/templates", request).await;
    let waited = asked.elapsed();
    republish.join().unwrap();
    assert_eq!(status, StatusCode::OK, "{template}");
    assert!(
        waited >= Duration::from_millis(250),
        "the template took the base of a cut on its way into memory: {waited:?}"
    );
    assert!(book.base_for_test().unwrap().version > before);
    drop((mining, node));
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_template_is_busy_while_a_cut_stays_on_its_way_into_memory() {
    let (_, mining, node, _, path) = api_routers_with_node(
        "api-template-stuck-move",
        2,
        RpcLimits::default(),
        PublicApi::default(),
    );
    node.allow_unsynced_mining(true);
    let request = template_request(&node);
    let moving = node.template_book().unwrap().move_to_new_cut();
    let asked = Instant::now();
    let (status, answer) = post(&mining, "/v1/mining/templates", request).await;
    let waited = asked.elapsed();
    drop(moving);
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    assert!(
        waited < Duration::from_millis(2_000),
        "a miner hears it is busy within the wait: {waited:?}"
    );
    drop((mining, node));
    let _ = std::fs::remove_dir_all(path);
}
