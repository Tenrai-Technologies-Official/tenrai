use super::{ADDRESS, Client, start_bridge_at};
use axum::{
    Json, Router,
    extract::State,
    routing::{get, post},
};
use serde_json::{Value, json};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    time::Duration,
};
use tenrai_primitives::{Address, Hash384, params::consensus::WORK_TRANSACTIONS};
use tenrai_traidag::{
    MLDSA65_SIGNATURE_BYTES, Network, OutPoint, ParentSet, TENQ_ALGORITHM_ID, TENQ_SPEC_REVISION,
    TransactionBody, TransactionType, TxOutput, WireTransaction, Witness, WorkBody, WorkHeader,
    consensus_profile::canonical::execution_rules,
};
use tokio::{net::TcpListener, time::timeout};

const CHAIN: Hash384 = Hash384([9; 48]);

#[derive(Default)]
struct Templates {
    pending: AtomicBool,
    issued: AtomicU8,
    leased: AtomicU8,
}

async fn template(State(state): State<Arc<Templates>>, Json(request): Json<Value>) -> Json<Value> {
    let reward = Address::parse(request["payout"].as_str().unwrap())
        .unwrap()
        .address
        .lock();
    let rules = execution_rules(
        Network::Development,
        CHAIN,
        Hash384([1; 48]),
        WORK_TRANSACTIONS,
    )
    .unwrap();
    let issue = state.issued.fetch_add(1, Ordering::SeqCst) + 1;
    let transactions = if request["max_transactions"] != 0 && state.pending.load(Ordering::Acquire)
    {
        let limits = rules.ledger().transaction_limits();
        let body = TransactionBody::new(
            rules.protocol_version(),
            CHAIN,
            rules.ledger().hash(),
            TransactionType::Payment,
            0,
            12,
            vec![OutPoint {
                transaction_id: Hash384([issue; 48]),
                output_index: 0,
            }],
            vec![TxOutput {
                amount: 1,
                lock: reward,
            }],
            None,
            limits,
        )
        .unwrap();
        state.leased.fetch_add(1, Ordering::Release);
        vec![
            WireTransaction::new(
                body,
                vec![Witness::referenced([1; MLDSA65_SIGNATURE_BYTES])],
                limits,
            )
            .unwrap(),
        ]
    } else {
        Vec::new()
    };
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        transactions,
        rules.work_body(),
    )
    .unwrap();
    Json(json!({
        "job_id": Hash384([issue; 48]).to_hex(), "chain_id": CHAIN.to_hex(),
        "pow_algorithm_id": TENQ_ALGORITHM_ID, "spec_revision": TENQ_SPEC_REVISION,
        "work_ref": Hash384([3; 48]).to_hex(), "target": hex::encode([u8::MAX; 32]),
        "registration_height": 1, "registration_window_end": 5,
        "parents_root": body.parents_root().to_hex(), "payload_root": body.payload_root().to_hex(),
        "payload_length": body.encode().len(), "payload_mass": rules.work_mass().payload_mass(&body).unwrap(),
        "reward_lock": hex::encode(reward.as_bytes()), "body_hex": hex::encode(body.encode()),
    }))
}

fn header(job: &Value) -> WorkHeader {
    WorkHeader::from_bytes(&hex::decode(job["header"].as_str().unwrap()).unwrap()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stratum_replaces_empty_work_and_prefers_a_leased_successor() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let node_url = format!("http://{}", listener.local_addr().unwrap());
    let state = Arc::new(Templates::default());
    let app = Router::new()
        .route("/v1/node/info", get(|| async { Json(json!({
            "api_version": 1, "network": "development", "chain_id": CHAIN.to_hex(),
            "protocol_version": 1, "params_hash": "11".repeat(48), "node_version": "test",
            "identity": "22".repeat(32), "storage_mode": "full", "history_floor": 0,
            "address_index_height": null, "started_at_millis": 0,
            "finalized": { "height": 0, "cut_id": "33".repeat(48), "state_root": "44".repeat(48),
                "validator_set_id": "55".repeat(48) },
        })) }))
        .route("/v1/mining/templates", post(template))
        .route("/v1/mining/candidates", post(|Json(request): Json<Value>| async move {
            let header = WorkHeader::from_bytes(&hex::decode(request["header_hex"].as_str().unwrap()).unwrap()).unwrap();
            Json(json!({"block_id": header.block_id().to_hex(), "status": "accepted"}))
        }))
        .with_state(Arc::clone(&state));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let listen = start_bridge_at(&node_url, "--listen", &[]);
    let mut client = Client::connect(&listen).await;
    let nonce = hex::encode(tenrai_mining::nonce::compose(
        &hex::decode(client.subscribe().await).unwrap(),
        0,
        0,
    ));
    let reply = client
        .request(
            2,
            "mining.authorize",
            json!([format!("{ADDRESS}.templates"), ""]),
        )
        .await;
    assert_eq!(reply["result"], true);
    let empty = header(&client.notification("mining.notify").await);
    state.pending.store(true, Ordering::Release);
    let first = timeout(Duration::from_secs(3), client.notification("mining.notify"))
        .await
        .unwrap();
    assert_eq!(header(&first).work_ref(), empty.work_ref());
    assert_ne!(header(&first).payload_root(), empty.payload_root());
    let accepted = client
        .request(
            3,
            "mining.submit",
            json!(["templates", first["job_id"], nonce]),
        )
        .await;
    assert_eq!(accepted["result"], true, "{accepted}");
    let active = timeout(Duration::from_secs(3), async {
        loop {
            let job = client.notification("mining.notify").await;
            if header(&job).payload_root() != empty.payload_root() {
                break job;
            }
        }
    })
    .await
    .unwrap();
    timeout(Duration::from_secs(2), async {
        while state.leased.load(Ordering::Acquire) < 3 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the bridge requests a successor before the active block is found");
    assert!(
        timeout(
            Duration::from_millis(100),
            client.notification("mining.notify")
        )
        .await
        .is_err()
    );
    let accepted = client
        .request(
            4,
            "mining.submit",
            json!(["templates", active["job_id"], nonce]),
        )
        .await;
    assert_eq!(accepted["result"], true, "{accepted}");
    let replacement = header(&client.notification("mining.notify").await);
    assert_eq!(replacement.work_ref(), empty.work_ref());
    assert_ne!(replacement.payload_root(), empty.payload_root());
    assert_ne!(replacement.payload_root(), header(&active).payload_root());
}
