use super::*;
use std::time::{Duration, Instant};
use tenrai_primitives::SpendLock;

fn template_request(node: &NodeHost) -> Value {
    let network = node.rules().unwrap().network().address_network();
    let payout = Address::new(SpendLock::key_mldsa65([1; 40]).unwrap()).to_text(network);
    serde_json::json!({ "payout": payout, "max_transactions": 1 })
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
