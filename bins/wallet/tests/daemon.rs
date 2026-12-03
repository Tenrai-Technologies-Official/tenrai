#[allow(
    dead_code,
    reason = "This test target uses a subset of the shared wallet fixtures."
)]
mod support;

use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use std::{
    process::{Child, Command, Stdio},
    sync::atomic::Ordering,
    time::Duration,
};
use support::Scratch;
use tenrai_client_api::ApiErrorReason;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest, http::HeaderValue};

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The fake node serves the development network.
const NETWORK: [&str; 2] = ["--network", "development"];

fn run(arguments: &[String]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_tenrai-wallet"))
        .args(arguments)
        .args(NETWORK)
        .env("LOCALAPPDATA", support::profile())
        .env("HOME", support::profile())
        .env_remove("TENRAI_WALLET_PASSWORD")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn post(port: u16, token: Option<&str>, body: &Value) -> (u16, Value) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let body = body.to_string();
    let authorization = token
        .map(|token| format!("Authorization: Bearer {token}\r\n"))
        .unwrap_or_default();
    let request = format!(
        "POST /v1/rpc HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n{authorization}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let text = String::from_utf8(response).unwrap();
    let status = text[9..12].parse().unwrap();
    let (_, body) = text.split_once("\r\n\r\n").unwrap();
    (status, serde_json::from_str(body).unwrap_or(Value::Null))
}

async fn call(port: u16, token: &str, method: &str, params: Value) -> Value {
    let (status, reply) = post(
        port,
        Some(token),
        &json!({ "jsonrpc": "2.0", "id": 7, "method": method, "params": params }),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(reply["id"], 7);
    reply
}

async fn result(port: u16, token: &str, method: &str, params: Value) -> Value {
    let reply = call(port, token, method, params).await;
    assert!(reply["error"].is_null(), "{method}: {reply}");
    reply["result"].clone()
}

/// A funded wallet, a recipient on another account, and the address the fake node pays.
fn wallet(scratch: &Scratch) -> (String, String) {
    let mut init = vec!["init".to_owned(), "--output".to_owned(), "json".to_owned()];
    init.extend(scratch.vault());
    let first = run(&init)["first_address"]["address"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut recipient = vec![
        "address".to_owned(),
        "--output".to_owned(),
        "json".to_owned(),
        "--account".to_owned(),
        "4".to_owned(),
    ];
    recipient.extend(scratch.vault());
    let recipient = run(&recipient)["address"].as_str().unwrap().to_owned();
    (first, recipient)
}

/// Starts the daemon on the fake node and returns its port and token once it listens.
async fn daemon(scratch: &Scratch, fake: &support::Fake) -> (u16, String, Daemon) {
    let port = free_port();
    let mut arguments = vec!["daemon".to_owned()];
    arguments.extend(scratch.vault());
    arguments.extend([
        "--service".to_owned(),
        fake.url.clone(),
        "--listen".to_owned(),
        format!("127.0.0.1:{port}"),
    ]);
    let manifest = scratch.file("manifest.json");
    if manifest.exists() {
        arguments.extend([
            "--genesis-manifest".to_owned(),
            manifest.display().to_string(),
        ]);
    }
    let daemon = Daemon(
        Command::new(env!("CARGO_BIN_EXE_tenrai-wallet"))
            .args(&arguments)
            .args(NETWORK)
            .env("LOCALAPPDATA", support::profile())
            .env("HOME", support::profile())
            .env_remove("TENRAI_WALLET_PASSWORD")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let token_file = scratch.file("wallet.vault.token");
    let mut ready = false;
    for _ in 0..240 {
        if token_file.exists() && TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(ready, "the daemon did not start listening");
    let token = std::fs::read_to_string(&token_file).unwrap();
    (port, token.trim().to_owned(), daemon)
}

/// The signed original is sealed before the pending list, which only shows it: a send whose list
/// failed to save is unknown to its caller, not refused, and once the daemon is opened again it
/// goes out as that original while its coin pays nothing else.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_send_the_pending_list_could_not_hold_stays_its_sealed_original() {
    let scratch = Scratch::new("daemon-unsaved");
    let (first, recipient) = wallet(&scratch);
    let fake = support::start_real(10, &scratch, (first, 5_000_000_000)).await;
    let (port, token, unsure) = daemon(&scratch, &fake).await;

    // Place a directory at the staging path to make the write fail.
    let blocked = scratch.file("wallet.vault.pending.json.tmp");
    std::fs::create_dir(&blocked).unwrap();
    let unknown = call(
        port,
        &token,
        "send",
        json!({ "to": recipient, "amount": "1" }),
    )
    .await;
    assert_eq!(unknown["error"]["code"], -32002, "{unknown}");
    std::fs::remove_dir(&blocked).unwrap();
    assert!(fake.shared.submitted.lock().unwrap().is_empty());

    // A reopened daemon must unlock before spending again.
    let unsure_send = call(
        port,
        &token,
        "send",
        json!({ "to": recipient, "amount": "1" }),
    )
    .await;
    assert!(
        unsure_send["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("reopen the wallet")),
        "{unsure_send}"
    );
    assert!(fake.shared.submitted.lock().unwrap().is_empty());
    drop(unsure);
    let _ = std::fs::remove_file(scratch.file("wallet.vault.token"));
    let (port, token, _daemon) = daemon(&scratch, &fake).await;

    // Retry the sealed original once when the node reports it missing.
    result(port, &token, "rescan", json!({ "depth": 1 })).await;
    assert_eq!(fake.shared.submitted.lock().unwrap().len(), 1);
    let second = call(
        port,
        &token,
        "send",
        json!({ "to": recipient, "amount": "1" }),
    )
    .await;
    assert!(!second["error"].is_null(), "{second}");
    assert_eq!(fake.shared.submitted.lock().unwrap().len(), 1);
}

/// The service that names a conflict is one the wallet does not trust, and the signed original
/// may still go out through it: the send keeps its reservation, its outcome stays unknown until
/// the certified expiry of its signed interval, and no other payment is planned on its coin.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_conflict_the_node_names_keeps_the_send_reserved() {
    for (seed, reason) in [
        (11, ApiErrorReason::InputPooled),
        (12, ApiErrorReason::InputMissing),
    ] {
        let scratch = Scratch::new(&format!("daemon-conflict-{seed}"));
        let (first, recipient) = wallet(&scratch);
        let fake = support::start_real(seed, &scratch, (first, 5_000_000_000)).await;
        let (port, token, _daemon) = daemon(&scratch, &fake).await;
        let send = || {
            call(
                port,
                &token,
                "send",
                json!({ "to": recipient, "amount": "1" }),
            )
        };

        *fake.shared.conflict.lock().unwrap() = Some(reason);
        let refused = send().await;
        assert_eq!(refused["error"]["code"], -32002, "{reason:?}: {refused}");
        assert_eq!(
            result(port, &token, "status", json!({})).await["pending_sends"],
            1,
            "{reason:?}: the refused send keeps its reservation"
        );
        *fake.shared.conflict.lock().unwrap() = None;
        let second = send().await;
        assert!(
            second["error"]["message"]
                .as_str()
                .is_some_and(|message| message.contains("not final yet")),
            "{reason:?}: {second}"
        );
        assert!(
            fake.shared.submitted.lock().unwrap().is_empty(),
            "{reason:?}"
        );
    }
}

/// A review hands out the signed transaction, which its caller may broadcast: its inputs stay
/// reserved like those of a send.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_review_hands_out_signed_bytes_and_holds_their_inputs() {
    let scratch = Scratch::new("daemon-review");
    let (first, recipient) = wallet(&scratch);
    let fake = support::start_real(13, &scratch, (first, 5_000_000_000)).await;
    let (port, token, _daemon) = daemon(&scratch, &fake).await;

    let deducted = result(
        port,
        &token,
        "send",
        json!({ "to": recipient, "amount": "2", "dry_run": true, "subtract_fee": true }),
    )
    .await;
    assert_eq!(deducted["submitted"], false);
    assert!(deducted["fee"].as_str().unwrap().starts_with("0."));
    assert!(
        deducted["wire_hex"]
            .as_str()
            .is_some_and(|wire| !wire.is_empty() && hex::decode(wire).is_ok()),
        "{deducted}"
    );
    let atoms =
        |value: &Value| tenrai_primitives::parse_trai_amount(value.as_str().unwrap()).unwrap();
    assert_eq!(
        atoms(&deducted["amount"]) + atoms(&deducted["fee"]),
        200_000_000
    );
    assert!(fake.shared.submitted.lock().unwrap().is_empty());

    let again = call(
        port,
        &token,
        "send",
        json!({ "to": recipient, "amount": "1.5", "dry_run": true }),
    )
    .await;
    assert!(
        again["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("not final yet")),
        "{again}"
    );
    assert!(fake.shared.submitted.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bound_batch_defers_only_with_opt_in_and_sends_after_sync() {
    let scratch = Scratch::new("daemon-deferral");
    let (first, recipient) = wallet(&scratch);
    let fake = support::start_real(14, &scratch, (first, 5_000_000_000)).await;
    let (port, token, _daemon) = daemon(&scratch, &fake).await;
    let status = result(port, &token, "status", json!({})).await;
    assert_eq!(status["send_many_preflight_deferral"], true);
    assert_eq!(status["send_many_durable_preflight_deferral"], true);

    let mut payment = json!({
        "recipients": [{"address": recipient, "amount": "1"}],
        "fee": "minimum",
        "max_fee": "0.25",
        "request_id": "payout-deferred",
        "expected_request_archive_id": status["request_archive_id"],
        "expected_account": status["account"],
        "expected_chain_id": status["chain_id"],
        "recovery_only": false,
    });
    fake.shared.behind_reads.store(u64::MAX, Ordering::SeqCst);
    let legacy = call(port, &token, "send_many", payment.clone()).await;
    assert_eq!(legacy["error"]["code"], -32001, "{legacy}");
    assert!(legacy["result"].is_null(), "{legacy}");

    payment["request_id"] = json!("payout-opt-in");
    payment["allow_preflight_deferral"] = json!(true);
    let deferred = result(port, &token, "send_many", payment.clone()).await;
    assert_eq!(
        deferred,
        json!({
            "outcome": "deferred",
            "reason": "node_sync",
            "request_id": payment["request_id"],
            "request_archive_id": status["request_archive_id"],
            "account": status["account"],
            "chain_id": status["chain_id"],
        })
    );
    let mut recovery = payment.clone();
    recovery["recovery_only"] = json!(true);
    assert_eq!(
        result(port, &token, "send_many", recovery.clone()).await,
        deferred
    );
    let inspected = result(port, &token, "inspect_send_many", recovery.clone()).await;
    assert_eq!(inspected["state"], "empty");
    assert_eq!(inspected["signed_artifacts"], 0);
    for (request_id, archive_state) in [("payout-deferred", "empty"), ("payout-absent", "missing")]
    {
        recovery["request_id"] = json!(request_id);
        let refused = call(port, &token, "send_many", recovery.clone()).await;
        assert_eq!(refused["error"]["code"], -32002, "{refused}");
        assert_eq!(
            refused["error"]["data"]["reason"], "request_not_archived",
            "{refused}"
        );
        assert!(refused["result"].is_null(), "{refused}");
        let inspected = result(port, &token, "inspect_send_many", recovery.clone()).await;
        assert_eq!(inspected["state"], archive_state);
        assert_eq!(inspected["signed_artifacts"], 0);
    }
    let behind = result(port, &token, "status", json!({})).await;
    assert_eq!(behind["node_synced"], false);
    assert_eq!(behind["pending_sends"], 0);
    assert!(fake.shared.submitted.lock().unwrap().is_empty());

    fake.shared.behind_reads.store(0, Ordering::SeqCst);
    let sent = result(port, &token, "send_many", payment.clone()).await;
    assert_eq!(sent["submitted"], true);
    assert_eq!(sent["request_id"], payment["request_id"]);
    assert_eq!(fake.shared.submitted.lock().unwrap().len(), 1);
    let inspected = result(port, &token, "inspect_send_many", payment).await;
    assert_eq!(inspected["state"], "archived");
    assert_eq!(inspected["signed_artifacts"], 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fragmented_inputs_defer_only_the_original_unsigned_request() {
    let scratch = Scratch::new("daemon-compound-deferral");
    let (first, recipient) = wallet(&scratch);
    let max_inputs = support::manifest().transaction_limits.max_inputs;
    let mut collect_addresses = [
        "addresses",
        "--from",
        "1",
        "--count",
        &max_inputs.to_string(),
        "--output",
        "json",
    ]
    .map(str::to_owned)
    .to_vec();
    collect_addresses.extend(scratch.vault());
    let addresses = run(&collect_addresses);
    let mut funds = vec![(first, 100_000_000)];
    funds.extend(
        addresses["addresses"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| (row["address"].as_str().unwrap().to_owned(), 100_000_000)),
    );
    let fake = support::real::start_real_with_fundings(15, &scratch, &funds).await;
    let (port, token, _daemon) = daemon(&scratch, &fake).await;
    let status = result(port, &token, "status", json!({})).await;
    assert_eq!(status["outputs"], max_inputs + 1);
    let mut payment = json!({
        "recipients": [{"address": recipient, "amount": "8.5"}],
        "fee": "minimum",
        "request_id": "payout-fragmented",
        "expected_request_archive_id": status["request_archive_id"],
        "expected_account": status["account"],
        "expected_chain_id": status["chain_id"],
        "recovery_only": false,
    });
    let legacy = call(port, &token, "send_many", payment.clone()).await;
    assert_eq!(legacy["error"]["code"], -32000, "{legacy}");
    assert!(
        legacy["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("compound them first"))
    );

    payment["allow_preflight_deferral"] = json!(true);
    let expected = json!({
        "outcome": "deferred",
        "reason": "compound_needed",
        "request_id": payment["request_id"],
        "request_archive_id": status["request_archive_id"],
        "account": status["account"],
        "chain_id": status["chain_id"],
    });
    for _ in 0..2 {
        assert_eq!(
            result(port, &token, "send_many", payment.clone()).await,
            expected
        );
    }
    let mut changed = payment.clone();
    changed["recipients"][0]["amount"] = json!("8.4");
    let conflict = call(port, &token, "send_many", changed).await;
    assert_eq!(
        conflict["error"]["data"]["reason"],
        "request_intent_mismatch"
    );

    payment["recovery_only"] = json!(true);
    assert_eq!(
        result(port, &token, "send_many", payment.clone()).await,
        expected
    );
    let mut legacy_recovery = payment.clone();
    legacy_recovery["allow_preflight_deferral"] = json!(false);
    let refused = call(port, &token, "send_many", legacy_recovery).await;
    assert_eq!(refused["error"]["data"]["reason"], "request_not_archived");
    let inspected = result(port, &token, "inspect_send_many", payment).await;
    assert_eq!(inspected["state"], "empty");
    assert_eq!(inspected["signed_artifacts"], 0);
    assert!(fake.shared.submitted.lock().unwrap().is_empty());

    assert_eq!(status["compound_for_payout"], true);
    let mut compound = json!({"payout_amount": "8.5", "fee": "minimum"});
    let missing_limit = call(port, &token, "compound", compound.clone()).await;
    assert_eq!(missing_limit["error"]["code"], -32602, "{missing_limit}");
    compound["max_open_transactions"] = json!(1);
    let first = result(port, &token, "compound", compound.clone()).await;
    assert_eq!(first["transactions"].as_array().unwrap().len(), 1);
    let pending = result(port, &token, "compound", compound).await;
    assert_eq!(pending["transactions"], json!([]));
    assert_eq!(fake.shared.submitted.lock().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_daemon_answers_json_rpc_over_http_and_websocket() {
    let scratch = Scratch::new("daemon");
    let (first, recipient) = wallet(&scratch);
    let fake = support::start_real_paid(9, &scratch, (first.clone(), 5_000_000_000)).await;
    let (port, token, _daemon) = daemon(&scratch, &fake).await;
    let token = token.as_str();

    let (status, _) = post(
        port,
        None,
        &json!({ "jsonrpc": "2.0", "id": 1, "method": "status" }),
    )
    .await;
    assert_eq!(status, 401);
    let (status, _) = post(
        port,
        Some("wrong"),
        &json!({ "jsonrpc": "2.0", "id": 1, "method": "status" }),
    )
    .await;
    assert_eq!(status, 401);

    let status = result(port, token, "status", json!({})).await;
    assert_eq!(status["network"], "development");
    assert_eq!(status["account"], 0);
    assert_eq!(status["node_synced"], true);
    assert_eq!(status["node_behind_by"], 0);
    assert_eq!(status["pending_sends"], 0);
    assert_eq!(status["pending_compounds"], 0);
    assert_eq!(status["compound_open_limit"], true);
    let invalid_limit = call(port, token, "compound", json!({"max_open_transactions":0})).await;
    assert_eq!(invalid_limit["error"]["code"], -32602);
    let largest = result(port, token, "outputs", json!({ "largest": 1 })).await;
    assert_eq!(largest["count"], 1);
    assert_eq!(largest["outputs"][0]["amount"], "50.00000000");
    let none = call(port, token, "outputs", json!({ "largest": 0 })).await;
    assert_eq!(none["error"]["code"], -32602);

    fake.shared.behind_reads.store(u64::MAX, Ordering::SeqCst);
    let behind = result(port, token, "status", json!({})).await;
    assert_eq!(behind["node_synced"], false);
    assert_eq!(behind["node_behind_by"], 500);
    let refused = call(
        port,
        token,
        "send",
        json!({ "to": recipient, "amount": "1" }),
    )
    .await;
    assert_eq!(refused["error"]["code"], -32001, "{refused}");
    assert_eq!(refused["error"]["data"]["retryable"], true);
    assert!(
        refused["error"]["message"]
            .as_str()
            .unwrap()
            .contains("not synchronized"),
        "{refused}"
    );
    fake.shared.behind_reads.store(0, Ordering::SeqCst);
    assert!(fake.shared.submitted.lock().unwrap().is_empty());
    let balance = result(port, token, "balance", json!({ "funded": true })).await;
    assert_eq!(balance["balance"], "50.00000000");
    assert_eq!(balance["addresses"][0]["address"], first.as_str());

    let issued = result(port, token, "new_address", json!({ "label": "customer 1" })).await;
    assert_eq!(issued["index"], 1);
    assert_eq!(issued["label"], "customer 1");
    let next = result(port, token, "new_address", json!({})).await;
    assert_eq!(next["index"], 2);
    let mine = result(port, token, "validate_address", json!({ "address": first })).await;
    assert_eq!(mine["mine"], true);
    let foreign = result(
        port,
        token,
        "validate_address",
        json!({ "address": "dtrai1nope" }),
    )
    .await;
    assert_eq!(foreign["valid"], false);

    let payment = json!({ "to": recipient, "amount": "1.5", "payload_text": "order 9", "request_id": "payout-1" });
    let sent = result(port, token, "send", payment.clone()).await;
    assert_eq!(sent["submitted"], true);
    assert_eq!(sent["request_id"], "payout-1");
    let again = result(port, token, "send", payment).await;
    assert_eq!(again["duplicate"], true);
    assert_eq!(again["transaction"], sent["transaction"]);
    // The repeated request sends its sealed original again, never another transaction.
    let submitted = fake.shared.submitted.lock().unwrap().clone();
    assert_eq!(submitted.len(), 2);
    assert_eq!(submitted[0], submitted[1]);
    let pending = result(port, token, "pending", json!({})).await;
    assert_eq!(pending["pending"][0]["transaction"], sent["transaction"]);

    let funding = result(
        port,
        token,
        "transaction",
        json!({ "transaction": fake.funding().to_hex() }),
    )
    .await;
    assert_eq!(funding["lifecycle"], "finalized");
    assert_eq!(funding["work_confirmations"], support::WORK_CONFIRMATIONS);
    assert_eq!(funding["payload_text"], support::FUNDING_PAYLOAD);
    assert_eq!(funding["pending_send"], false);
    let received = result(port, token, "received", json!({ "since_height": 0 })).await;
    assert_eq!(
        received["received"][0]["payload_text"],
        support::FUNDING_PAYLOAD
    );
    assert_eq!(
        received["received"][0]["senders"][0],
        support::FUNDING_SENDER
    );

    let unknown = call(port, token, "mint", json!({})).await;
    assert_eq!(unknown["error"]["code"], -32601);
    let invalid = call(
        port,
        token,
        "send",
        json!({ "to": "nowhere", "amount": "1" }),
    )
    .await;
    assert_eq!(invalid["error"]["code"], -32602);
    let stray = call(port, token, "balance", json!({ "everything": true })).await;
    assert_eq!(stray["error"]["code"], -32602);

    let mut request = format!("ws://127.0.0.1:{port}/v1/ws")
        .into_client_request()
        .unwrap();
    request.headers_mut().insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    let (mut socket, _) = tokio_tungstenite::connect_async(request).await.unwrap();
    let mut send = async |frame: Value| {
        socket
            .send(Message::Text(frame.to_string().into()))
            .await
            .unwrap();
    };
    send(json!({ "jsonrpc": "2.0", "id": 1, "method": "subscribe", "params": { "events": ["address"] } })).await;
    send(json!({ "jsonrpc": "2.0", "id": 2, "method": "new_address", "params": { "label": "customer 3" } })).await;
    let mut subscription = None;
    let mut answered = false;
    let mut announced = None;
    while announced.is_none() || !answered {
        let Some(Ok(Message::Text(text))) =
            tokio::time::timeout(Duration::from_secs(30), socket.next())
                .await
                .unwrap()
        else {
            continue;
        };
        let frame: Value = serde_json::from_str(text.as_str()).unwrap();
        match (frame["id"].as_u64(), frame["method"].as_str()) {
            (Some(1), _) => subscription = frame["result"]["subscription"].as_u64(),
            (Some(2), _) => {
                assert_eq!(frame["result"]["index"], 3);
                answered = true;
            }
            (_, Some("event")) => {
                assert_eq!(frame["params"]["type"], "address");
                announced = Some(frame["params"].clone());
            }
            _ => {}
        }
    }
    let announced = announced.unwrap();
    assert_eq!(announced["subscription"].as_u64(), subscription);
    assert_eq!(announced["data"]["label"], "customer 3");
}
