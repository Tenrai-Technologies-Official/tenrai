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
async fn a_template_waits_out_an_install_shorter_than_its_wait() {
    let (_, mining, node, _, path) = api_routers_with_node(
        "api-template-short-install",
        2,
        RpcLimits::default(),
        PublicApi::default(),
    );
    node.allow_unsynced_mining(true);
    let request = template_request(&node);
    let holder = hold_the_engine(&node, Duration::from_millis(600));
    let asked = Instant::now();
    let (status, template) = post(&mining, "/v1/mining/templates", request).await;
    let waited = asked.elapsed();
    holder.join().unwrap();
    assert_eq!(status, StatusCode::OK, "{template}");
    assert!(
        waited >= Duration::from_millis(300),
        "the template waited for the install: {waited:?}"
    );
    drop((mining, node));
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_template_is_busy_behind_an_install_longer_than_its_wait() {
    let (_, mining, node, _, path) = api_routers_with_node(
        "api-template-long-install",
        2,
        RpcLimits::default(),
        PublicApi::default(),
    );
    node.allow_unsynced_mining(true);
    let request = template_request(&node);
    let holder = hold_the_engine(&node, Duration::from_millis(2_500));
    let asked = Instant::now();
    let (status, answer) = post(&mining, "/v1/mining/templates", request).await;
    let waited = asked.elapsed();
    holder.join().unwrap();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    assert!(
        waited < Duration::from_millis(2_000),
        "a miner hears it is busy before the install ends: {waited:?}"
    );
    drop((mining, node));
    let _ = std::fs::remove_dir_all(path);
}
