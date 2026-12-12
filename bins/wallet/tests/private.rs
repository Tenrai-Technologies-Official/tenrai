//! Exercise wallet registration, ENTER, private send, EXIT and recovery from the
//! phrase against a real node. Check sealed-state recovery as well.
//! Set `TENRAI_TSP2_PROVER` to select the native prover executable.

#[path = "private/node_fixture.rs"]
mod private_support;
#[path = "support/scratch.rs"]
mod scratch;

use private_support::{Lie, LyingNode};
use scratch::Scratch;
use serde_json::{Value, json};
use std::{
    net::{SocketAddr, TcpListener},
    path::PathBuf,
    process::{Command, Output},
    sync::Arc,
    time::{Duration, Instant},
};
use tenrai_auth::{MlDsa65KeygenSeed, api_envelope::ResponseSigner};
use tenrai_node::EngineLock;
use tenrai_node::{
    CutEngine, NodeHost, RpcLimits, TraiDagChainStore, TraiDagManifest, development_seats,
    run_development_validator, serve_traidag_http_with_mining_control,
};
use tenrai_primitives::format_trai_amount;
use tenrai_traidag::tsp2::profile::Tsp2Profile;

#[path = "private/daemon.rs"]
mod daemon;
use daemon::*;
#[path = "private/registration.rs"]
mod registration;

const MANIFEST: &str = include_str!("../../../config/development.traidag.json");
/// Private rules are active from this new test genesis.
const ACTIVATION: u64 = 0;
const FUNDING: u128 = 10_000_000_000;
const SPONSOR_FUNDING: u128 = 1_000_000_000;
const ENTERED: u128 = 3_000_000_000;
const SENT: u128 = 500_000_000;

fn prover() -> String {
    std::env::var("TENRAI_TSP2_PROVER").unwrap_or_else(|_| {
        let name = if cfg!(windows) {
            "tenrai-tsp2-prove.exe"
        } else {
            "tenrai-tsp2-prove"
        };
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../crates/tsp2/prover/target/release")
            .join(name)
            .display()
            .to_string()
    })
}

/// One wallet file and the node it reads.
struct Wallet<'a> {
    scratch: &'a Scratch,
    file: String,
    service: String,
}

/// The commands that check what a node serves against the wallet's trust root.
fn checks_finality(command: &[&str]) -> bool {
    command.first() == Some(&"private")
        && matches!(
            command.get(1),
            Some(&"authorize" | &"register" | &"balance" | &"enter" | &"transfer" | &"exit")
        )
}

impl Wallet<'_> {
    fn vault(&self) -> Vec<String> {
        let password = self.scratch.file("password").display().to_string();
        vec![
            "--file".to_owned(),
            self.file.clone(),
            "--password-file".to_owned(),
            password,
        ]
    }

    async fn run(&self, command: &[&str], online: bool) -> Output {
        let profile = self.scratch.file("profile");
        let mut arguments: Vec<String> = command.iter().map(|part| (*part).to_owned()).collect();
        arguments.extend(self.vault());
        if online || checks_finality(command) {
            arguments.push("--genesis-manifest".to_owned());
            arguments.push(self.scratch.file("manifest.json").display().to_string());
        }
        if online {
            arguments.extend([
                "--service".to_owned(),
                self.service.clone(),
                "--fallback".to_owned(),
                "none".to_owned(),
            ]);
        }
        tokio::task::spawn_blocking(move || {
            Command::new(env!("CARGO_BIN_EXE_tenrai-wallet"))
                .args(&arguments)
                .args(["--network", "development", "--output", "json"])
                .env("LOCALAPPDATA", &profile)
                .env("HOME", &profile)
                .env_remove("TENRAI_WALLET_PASSWORD")
                .output()
                .unwrap()
        })
        .await
        .unwrap()
    }

    async fn succeeds(&self, command: &[&str], online: bool) -> Value {
        let output = self.run(command, online).await;
        assert!(
            output.status.success(),
            "{command:?} failed: {}{}",
            String::from_utf8_lossy(&output.stderr),
            String::from_utf8_lossy(&output.stdout)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }

    async fn refused(&self, command: &[&str]) -> String {
        let output = self.run(command, true).await;
        assert!(
            !output.status.success(),
            "{command:?} unexpectedly succeeded"
        );
        String::from_utf8_lossy(&output.stderr).into_owned()
    }

    fn through(&self, service: &str) -> Wallet<'_> {
        Wallet {
            scratch: self.scratch,
            file: self.file.clone(),
            service: service.to_owned(),
        }
    }

    /// The sealed state beside the wallet file; there is one per chain and account.
    fn state_file(&self) -> PathBuf {
        let name = PathBuf::from(&self.file);
        let prefix = format!("{}.private-", name.file_name().unwrap().to_string_lossy());
        std::fs::read_dir(name.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| {
                let file = path.file_name().unwrap().to_string_lossy().into_owned();
                file.starts_with(&prefix) && file.ends_with(".scan")
            })
            .expect("the wallet saved its private state")
    }

    async fn balance(&self) -> (String, Vec<(u64, String)>) {
        let balance = self.succeeds(&["private", "balance"], true).await;
        let notes = balance["notes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|note| {
                (
                    note["note"].as_u64().unwrap(),
                    note["value"].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        (
            balance["private_balance"].as_str().unwrap().to_owned(),
            notes,
        )
    }
}

/// The genesis of the test: ENTER coins and fee sponsors funded, private rules from genesis. The
/// wallets take it as the trust root of this test network.
fn funded(addresses: &[&str], sponsors: &[&str]) -> Vec<u8> {
    let mut document: Value = serde_json::from_str(MANIFEST).unwrap();
    let allocations = document["allocations"].as_array_mut().unwrap();
    let before = allocations
        .iter()
        .try_fold(0_u128, |sum, row| {
            sum.checked_add(u128::from(row["amount"].as_u64().unwrap()))
        })
        .unwrap();
    let debit = FUNDING
        .checked_mul(addresses.len() as u128)
        .unwrap()
        .checked_add(SPONSOR_FUNDING.checked_mul(sponsors.len() as u128).unwrap())
        .unwrap();
    let treasury = allocations
        .iter_mut()
        .max_by_key(|row| row["amount"].as_u64().unwrap())
        .unwrap();
    let remainder = u128::from(treasury["amount"].as_u64().unwrap())
        .checked_sub(debit)
        .unwrap();
    treasury["amount"] = json!(u64::try_from(remainder).unwrap());
    for (rows, amount) in [(addresses, FUNDING), (sponsors, SPONSOR_FUNDING)] {
        for address in rows {
            allocations
                .push(json!({ "address": address, "amount": u64::try_from(amount).unwrap() }));
        }
    }
    let after = allocations
        .iter()
        .try_fold(0_u128, |sum, row| {
            sum.checked_add(u128::from(row["amount"].as_u64().unwrap()))
        })
        .unwrap();
    assert_eq!(
        before, after,
        "public test sponsorship cannot mint a genesis allocation"
    );
    document["params"] = json!("development-private");
    document["upgrades"] = json!([]);
    serde_json::to_vec(&document).unwrap()
}

fn free_address() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs the production prover; three real proofs take about a minute"]
async fn a_wallet_enters_sends_exits_and_a_restored_one_finds_its_notes() {
    tenrai_transport::install_pinned_provider().unwrap();
    let scratch = Scratch::new("private");
    let public = free_address();
    let service = format!("http://{public}");
    let wallet = |name: &str| Wallet {
        scratch: &scratch,
        file: scratch.file(name).display().to_string(),
        service: service.clone(),
    };
    let (sender, receiver) = (wallet("sender.vault"), wallet("receiver.vault"));

    // The wallets come first, because their coins are in the genesis.
    let created = sender.succeeds(&["init"], false).await;
    let phrase = created["recovery_phrase"].as_str().unwrap().to_owned();
    let funded_address = created["first_address"]["address"]
        .as_str()
        .unwrap()
        .to_owned();
    let created = receiver.succeeds(&["init"], false).await;
    let receiver_address = created["first_address"]["address"]
        .as_str()
        .unwrap()
        .to_owned();

    let sponsor = wallet("registration-sponsor.vault");
    let created = sponsor.succeeds(&["init"], false).await;
    let sponsor_address = created["first_address"]["address"]
        .as_str()
        .unwrap()
        .to_owned();
    let manifest = funded(&[&funded_address], &[&sponsor_address]);
    std::fs::write(scratch.file("manifest.json"), &manifest).unwrap();
    let manifest = TraiDagManifest::from_json(&manifest).unwrap();
    let store = TraiDagChainStore::open(scratch.file("node"), &manifest).unwrap();
    let chain_id = store.rules().chain_id();
    let seats = development_seats(&store).unwrap();
    let node = NodeHost::new(Arc::new(EngineLock::new(
        CutEngine::new(store, seats).unwrap(),
    )));
    let signer = Arc::new(ResponseSigner::new(MlDsa65KeygenSeed::from_bytes([7; 32])));
    let validator = tokio::spawn(run_development_validator(node.clone()));
    let server = tokio::spawn(serve_traidag_http_with_mining_control(
        node.clone(),
        public,
        free_address(),
        signer,
        RpcLimits::default(),
    ));

    let endpoint = ["--service", service.as_str(), "--fallback", "none"];
    let status_command: Vec<&str> = ["private", "status"]
        .into_iter()
        .chain(endpoint.into_iter())
        .collect();
    let started = Instant::now();
    let status = loop {
        let output = tokio::task::spawn_blocking({
            let arguments: Vec<String> = status_command
                .iter()
                .map(|part| (*part).to_owned())
                .collect();
            let profile = scratch.file("profile");
            move || {
                Command::new(env!("CARGO_BIN_EXE_tenrai-wallet"))
                    .args(&arguments)
                    .args(["--network", "development", "--output", "json"])
                    .env("LOCALAPPDATA", &profile)
                    .env("HOME", &profile)
                    .output()
                    .unwrap()
            }
        })
        .await
        .unwrap();
        if output.status.success() {
            let status: Value = serde_json::from_slice(&output.stdout).unwrap();
            if status["active"] == true {
                break status;
            }
        }
        assert!(
            started.elapsed() < Duration::from_secs(120),
            "private transfers never started"
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
    };
    let profile = Tsp2Profile::release();
    let fee = profile.transfer_fee_atoms();
    assert_eq!(status["fee"].as_str().unwrap(), format_trai_amount(fee));
    assert_eq!(status["security_review"], "internally qualified");
    let private_status = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap()
        .get(format!("{service}/v1/private/status"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(
        private_status["protocol"]["security_qualification"],
        "internally_qualified"
    );
    assert_eq!(
        private_status["protocol"]["open_review_items"]
            .as_array()
            .unwrap()
            .len(),
        5,
        "internal qualification does not claim an independent security review"
    );

    // The ordinary CLI and daemon flows need no test-only review override.
    let prover = prover();
    let not_registered = sender
        .refused(&["private", "enter", "--amount", "30", "--prover", &prover])
        .await;
    assert!(
        not_registered.contains("private register"),
        "{not_registered}"
    );

    let sender_registration = registration::sponsored(&sponsor, &sender).await;
    let receiver_registration = registration::sponsored(&sponsor, &receiver).await;
    assert_eq!(registration::transparent(&sender).await, FUNDING);
    assert_eq!(registration::transparent(&receiver).await, 0);
    let automation_owner = wallet("automation-owner.vault");
    automation_owner.succeeds(&["init"], false).await;
    let automated_registration =
        registration::sponsored_daemon(&scratch, &sponsor, &automation_owner).await;
    let registration_fees = [
        &sender_registration,
        &receiver_registration,
        &automated_registration,
    ]
    .into_iter()
    .try_fold(0_u128, |sum, receipt| {
        sum.checked_add(registration::atoms(receipt, "fee"))
    })
    .unwrap();
    registration::wait_transparent(&sponsor, SPONSOR_FUNDING - registration_fees).await;
    let ids = [
        &sender_registration,
        &receiver_registration,
        &automated_registration,
    ]
    .into_iter()
    .map(|receipt| receipt["transaction_id"].as_str().unwrap())
    .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        ids.len(),
        3,
        "each registration has its own genuine funding spend"
    );
    assert_eq!(
        sender.balance().await.0,
        format_trai_amount(0),
        "no notes yet"
    );

    // ENTER: the note of the amount and a second note of what the coin holds beyond it.
    let entered = sender
        .succeeds(
            &[
                "private",
                "enter",
                "--request-id",
                "cli-enter-original",
                "--amount",
                "30",
                "--wait",
                "--prover",
                &prover,
            ],
            true,
        )
        .await;
    assert!(entered["cut"].as_u64().unwrap() > ACTIVATION);
    assert_eq!(entered["fee"].as_str().unwrap(), format_trai_amount(fee));
    assert_eq!(entered["request_id"], "cli-enter-original");
    assert_eq!(entered["state"], "finalized");
    let retried = sender
        .succeeds(
            &[
                "private",
                "retry",
                "--request-id",
                "cli-enter-original",
                "--wait",
            ],
            true,
        )
        .await;
    assert_eq!(retried["statement"], entered["statement"]);
    assert_eq!(retried["cut"], entered["cut"]);
    let pending = sender.succeeds(&["private", "pending"], true).await;
    assert_eq!(
        pending["active"], 0,
        "authenticated retry must not create a new payment"
    );
    let changed = sender
        .refused(&[
            "private",
            "enter",
            "--request-id",
            "cli-enter-original",
            "--amount",
            "31",
            "--prover",
            &prover,
        ])
        .await;
    assert!(changed.contains("immutable payment"), "{changed}");
    let (balance, notes) = sender.balance().await;
    assert_eq!(balance, format_trai_amount(FUNDING - fee));
    let mut values: Vec<&str> = notes.iter().map(|(_, value)| value.as_str()).collect();
    values.sort_unstable();
    let first = format_trai_amount(ENTERED);
    let second = format_trai_amount(FUNDING - fee - ENTERED);
    let mut expected = vec![first.as_str(), second.as_str()];
    expected.sort_unstable();
    assert_eq!(
        values, expected,
        "the amount and what the coin held beyond it"
    );

    // TRANSFER: the receiver finds its note with its own key, the sender keeps the change.
    let private_address = receiver.succeeds(&["private", "address"], true).await;
    let private_address = private_address["private_address"]
        .as_str()
        .unwrap()
        .to_owned();
    sender
        .succeeds(
            &[
                "private",
                "transfer",
                "--to",
                &private_address,
                "--amount",
                "5",
                "--wait",
                "--prover",
                &prover,
            ],
            true,
        )
        .await;
    let change = FUNDING - 2 * fee - SENT;
    let (balance, notes) = sender.balance().await;
    assert_eq!(balance, format_trai_amount(change));
    assert_eq!(
        notes.len(),
        1,
        "both notes were spent, the change is a new one"
    );
    let (balance, notes) = receiver.balance().await;
    assert_eq!(balance, format_trai_amount(SENT));
    assert_eq!(notes.len(), 1);
    let received_leaf = notes[0].0.to_string();

    // EXIT: the note becomes a transparent output, less the fee.
    let exited = receiver
        .succeeds(
            &[
                "private",
                "exit",
                "--to",
                &receiver_address,
                "--note",
                &received_leaf,
                "--wait",
                "--prover",
                &prover,
            ],
            true,
        )
        .await;
    assert_eq!(
        exited["paid"].as_str().unwrap(),
        format_trai_amount(SENT - fee)
    );
    assert_eq!(
        receiver.balance().await.0,
        format_trai_amount(0),
        "the note is spent"
    );
    let transparent = receiver.succeeds(&["balance"], true).await;
    assert_eq!(
        transparent["balance"].as_str().unwrap(),
        format_trai_amount(SENT - fee)
    );
    let again = receiver
        .refused(&[
            "private",
            "exit",
            "--to",
            &receiver_address,
            "--note",
            &received_leaf,
            "--prover",
            &prover,
        ])
        .await;
    assert!(again.contains("no unspent note"), "{again}");

    // A wallet restored from the recovery phrase finds what the sender holds, and spends it.
    let phrase_file = scratch.file("phrase.txt");
    std::fs::write(&phrase_file, format!("{phrase}\n")).unwrap();
    let restored = wallet("restored.vault");
    let phrase_path = phrase_file.display().to_string();
    restored
        .succeeds(&["import", "--mnemonic-file", &phrase_path], false)
        .await;
    let (balance, notes) = restored.balance().await;
    assert_eq!(
        balance,
        format_trai_amount(change),
        "the restored wallet finds its note"
    );
    assert_eq!(notes.len(), 1);
    assert_eq!(
        restored.succeeds(&["private", "address"], true).await["private_address"],
        sender.succeeds(&["private", "address"], true).await["private_address"]
    );
    let already = restored
        .succeeds(&["private", "register", "--max-fee", "1"], true)
        .await;
    assert_eq!(
        already["registered"], true,
        "the account is known from the record log"
    );
    let leaf = notes[0].0.to_string();
    let exited = restored
        .succeeds(
            &[
                "private",
                "exit",
                "--to",
                &funded_address,
                "--note",
                &leaf,
                "--wait",
                "--prover",
                &prover,
            ],
            true,
        )
        .await;
    assert_eq!(
        exited["paid"].as_str().unwrap(),
        format_trai_amount(change - fee)
    );
    assert_eq!(
        sender.balance().await.0,
        format_trai_amount(0),
        "the original sees it spent"
    );
    let transparent = sender.succeeds(&["balance"], true).await;
    assert_eq!(
        transparent["balance"].as_str().unwrap(),
        format_trai_amount(change - fee)
    );

    let liar = LyingNode::start(
        public,
        ResponseSigner::new(MlDsa65KeygenSeed::from_bytes([7; 32])),
        chain_id,
    )
    .await;
    what_a_lying_node_can_do(&scratch, &liar, &phrase_path, &service).await;
    what_happens_to_the_saved_state(&sender, &liar).await;
    let receiver_address = receiver.succeeds(&["private", "address"], true).await;
    let receiver_address = receiver_address["private_address"]
        .as_str()
        .unwrap()
        .to_owned();
    the_daemon_uses_the_same_notes(&scratch, &sender, &receiver_address, &service).await;

    validator.abort();
    server.abort();
    let _ = validator.await;
    let _ = server.await;
    drop(node);
}
