//! Paid registration has separate transparent sponsors, preserving the ENTER fixture coin.
use super::*;
use tenrai_primitives::parse_trai_amount;

const MAXIMUM_FEE: &str = "1";

pub(super) async fn transparent(wallet: &Wallet<'_>) -> u128 {
    let started = Instant::now();
    loop {
        let output = wallet.run(&["balance"], true).await;
        if output.status.success() {
            let balance: Value = serde_json::from_slice(&output.stdout).unwrap();
            return parse_trai_amount(balance["balance"].as_str().unwrap()).unwrap();
        }
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "transparent balance failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

pub(super) async fn wait_transparent(wallet: &Wallet<'_>, expected: u128) {
    let started = Instant::now();
    loop {
        let actual = transparent(wallet).await;
        if actual == expected {
            return;
        }
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "indexed balance {actual} did not reach {expected}"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

pub(super) fn atoms(document: &Value, field: &str) -> u128 {
    parse_trai_amount(document[field].as_str().unwrap()).unwrap()
}

pub(super) async fn sponsored(sponsor: &Wallet<'_>, owner: &Wallet<'_>) -> Value {
    let owner_before = transparent(owner).await;
    let sponsor_before = transparent(sponsor).await;
    let authorization = owner.succeeds(&["private", "authorize"], true).await;
    let authorization_hex = authorization["owner_authorization"].as_str().unwrap();
    let small = sponsor
        .refused(&[
            "private",
            "register",
            "--max-fee",
            "0.00000001",
            "--owner-authorization",
            authorization_hex,
        ])
        .await;
    assert!(
        small.contains("maximum") || small.contains("fee"),
        "{small}"
    );
    assert_eq!(transparent(sponsor).await, sponsor_before);
    let preview = sponsor
        .succeeds(
            &[
                "private",
                "register",
                "--max-fee",
                MAXIMUM_FEE,
                "--owner-authorization",
                authorization_hex,
                "--dry-run",
            ],
            true,
        )
        .await;
    assert_eq!(preview["dry_run"], true);
    assert!(
        preview["frame_hex"]
            .as_str()
            .is_some_and(|frame| !frame.is_empty())
    );
    assert_eq!(
        transparent(sponsor).await,
        sponsor_before,
        "a preview cannot spend funds"
    );
    let registered = sponsor
        .succeeds(
            &[
                "private",
                "register",
                "--max-fee",
                MAXIMUM_FEE,
                "--owner-authorization",
                authorization_hex,
                "--wait",
            ],
            true,
        )
        .await;
    assert_eq!(registered["registered"], true, "{registered}");
    assert_eq!(registered["execution_verified"], true, "{registered}");
    assert_eq!(
        registered["private_address"],
        authorization["private_address"]
    );
    assert!(registered["transaction_id"].as_str().is_some());
    assert!(registered["frame_id"].as_str().is_some());
    let fee = atoms(&registered, "fee");
    assert!(fee > 0 && fee <= parse_trai_amount(MAXIMUM_FEE).unwrap());
    assert_eq!(
        atoms(&registered, "change"),
        sponsor_before.checked_sub(fee).unwrap()
    );
    wait_transparent(sponsor, sponsor_before - fee).await;
    assert_eq!(
        transparent(owner).await,
        owner_before,
        "sponsorship cannot use the owner's ENTER coin"
    );
    registered
}

pub(super) struct RunningDaemon(pub(super) std::process::Child);
impl Drop for RunningDaemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A new unfunded owner is published by a separately funded daemon, with the same public fee
/// consent and genuine execution evidence required by the CLI. Repeating it cannot charge twice.
pub(super) async fn sponsored_daemon(
    scratch: &Scratch,
    sponsor: &Wallet<'_>,
    owner: &Wallet<'_>,
) -> Value {
    let owner_before = transparent(owner).await;
    assert_eq!(
        owner_before, 0,
        "the automated recipient needs no transparent funding"
    );
    let sponsor_before = transparent(sponsor).await;
    let authorization = owner.succeeds(&["private", "authorize"], true).await;
    let authorization_hex = authorization["owner_authorization"]
        .as_str()
        .unwrap()
        .to_owned();
    let port = free_address().port();
    let token_file = scratch.file("paid-daemon.token");
    let profile = scratch.file("profile");
    let _daemon = RunningDaemon(
        Command::new(env!("CARGO_BIN_EXE_tenrai-wallet"))
            .args(["daemon", "--listen", &format!("127.0.0.1:{port}")])
            .args(["--token-file", &token_file.display().to_string()])
            .args([
                "--genesis-manifest",
                &scratch.file("manifest.json").display().to_string(),
            ])
            .args(sponsor.vault())
            .args([
                "--service",
                sponsor.service.as_str(),
                "--fallback",
                "none",
                "--network",
                "development",
            ])
            .env("LOCALAPPDATA", &profile)
            .env("HOME", &profile)
            .env_remove("TENRAI_WALLET_PASSWORD")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    let http = reqwest::Client::new();
    let rpc = |method: &'static str, params: Value| {
        let call = http
            .post(format!("http://127.0.0.1:{port}/v1/rpc"))
            .bearer_auth(
                std::fs::read_to_string(&token_file)
                    .unwrap_or_default()
                    .trim()
                    .to_owned(),
            )
            .json(&json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}))
            .send();
        async move { call.await?.json::<Value>().await }
    };
    let started = Instant::now();
    loop {
        if let Ok(answer) = rpc("balance", json!({})).await
            && answer["result"].is_object()
        {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "the sponsored daemon never answered"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let balance = rpc("private_balance", json!({})).await.unwrap();
    assert_eq!(
        balance["result"]["private_balance"],
        format_trai_amount(0),
        "{balance}"
    );
    let refused = rpc(
        "private_register",
        json!({"owner_authorization":authorization_hex,"wait":true}),
    )
    .await
    .unwrap();
    assert!(
        refused["error"].is_object(),
        "a spending registration requires explicit max_fee: {refused}"
    );
    let preview = rpc(
        "private_register",
        json!({"owner_authorization":authorization_hex,
        "max_fee":MAXIMUM_FEE,"dry_run":true}),
    )
    .await
    .unwrap();
    assert_eq!(preview["result"]["dry_run"], true, "{preview}");
    let paid = rpc(
        "private_register",
        json!({"owner_authorization":authorization_hex,
        "max_fee":MAXIMUM_FEE,"wait":true}),
    )
    .await
    .unwrap();
    let registered = &paid["result"];
    assert_eq!(registered["registered"], true, "{paid}");
    assert_eq!(registered["execution_verified"], true, "{paid}");
    assert_eq!(
        registered["private_address"],
        authorization["private_address"]
    );
    let fee = atoms(registered, "fee");
    assert!(fee > 0 && fee <= parse_trai_amount(MAXIMUM_FEE).unwrap());
    assert_eq!(atoms(registered, "change"), sponsor_before - fee);
    let again = rpc(
        "private_register",
        json!({"owner_authorization":authorization_hex,
        "max_fee":MAXIMUM_FEE,"wait":true}),
    )
    .await
    .unwrap();
    assert_eq!(again["result"]["registered"], true, "{again}");
    assert!(
        again["result"]["transaction_id"].is_null(),
        "an existing record must not create another payment"
    );
    drop(_daemon);
    wait_transparent(sponsor, sponsor_before - fee).await;
    assert_eq!(transparent(owner).await, owner_before);
    registered.clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_cli_and_daemon_publish_paid_accounts_without_a_zk_prover() {
    tenrai_transport::install_pinned_provider().unwrap();
    let scratch = Scratch::new("paid-native-registration");
    let public = free_address();
    let service = format!("http://{public}");
    let wallet = |name: &str| Wallet {
        scratch: &scratch,
        file: scratch.file(name).display().to_string(),
        service: service.clone(),
    };
    let payer = wallet("payer.vault");
    let owner = wallet("owner.vault");
    let automated = wallet("automated-owner.vault");
    let created = payer.succeeds(&["init"], false).await;
    let address = created["first_address"]["address"].as_str().unwrap();
    owner.succeeds(&["init"], false).await;
    automated.succeeds(&["init"], false).await;
    let manifest = funded(&[], &[address]);
    std::fs::write(scratch.file("manifest.json"), &manifest).unwrap();
    let manifest = TraiDagManifest::from_json(&manifest).unwrap();
    let store = TraiDagChainStore::open(scratch.file("node"), &manifest).unwrap();
    let seats = development_seats(&store).unwrap();
    let node = NodeHost::new(Arc::new(EngineLock::new(
        CutEngine::new(store, seats).unwrap(),
    )));
    let validator = tokio::spawn(run_development_validator(node.clone()));
    let server = tokio::spawn(serve_traidag_http_with_mining_control(
        node.clone(),
        public,
        free_address(),
        Arc::new(ResponseSigner::new(MlDsa65KeygenSeed::from_bytes([7; 32]))),
        RpcLimits::default(),
    ));
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    let started = Instant::now();
    loop {
        if let Ok(response) = http
            .get(format!("{service}/v1/private/status"))
            .send()
            .await
            && let Ok(document) = response.json::<Value>().await
            && document["active"] == true
        {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(120),
            "private rules never became active"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    wait_transparent(&payer, SPONSOR_FUNDING).await;
    let first = sponsored(&payer, &owner).await;
    let second = sponsored_daemon(&scratch, &payer, &automated).await;
    let before_self = transparent(&payer).await;
    let own = payer
        .succeeds(
            &["private", "register", "--max-fee", MAXIMUM_FEE, "--wait"],
            true,
        )
        .await;
    assert_eq!(own["registered"], true, "{own}");
    assert_eq!(own["execution_verified"], true, "{own}");
    let fee = atoms(&own, "fee");
    assert!(fee > 0 && fee <= parse_trai_amount(MAXIMUM_FEE).unwrap());
    assert_eq!(atoms(&own, "change"), before_self - fee);
    let fees = [&first, &second, &own]
        .into_iter()
        .try_fold(0_u128, |sum, receipt| {
            sum.checked_add(atoms(receipt, "fee"))
        })
        .unwrap();
    wait_transparent(&payer, SPONSOR_FUNDING - fees).await;
    let again = payer
        .succeeds(
            &["private", "register", "--max-fee", MAXIMUM_FEE, "--wait"],
            true,
        )
        .await;
    assert_eq!(again["registered"], true, "{again}");
    assert!(again["transaction_id"].is_null());
    wait_transparent(&payer, SPONSOR_FUNDING - fees).await;
    assert_eq!(transparent(&owner).await, 0);
    assert_eq!(transparent(&automated).await, 0);
    let status = http
        .get(format!("{service}/v1/private/status"))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(status["notes"]["records"], 3);
    assert_eq!(status["notes"]["appended"], 0);
    validator.abort();
    server.abort();
    let _ = validator.await;
    let _ = server.await;
    drop(node);
}
