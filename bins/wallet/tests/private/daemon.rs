use super::*;

/// A wallet that has never read anything, restored from the phrase, reading through the liar. The
/// sender's spends are final by now, so a true answer is a balance of zero and a note it finds spent.
pub(super) async fn what_a_lying_node_can_do(
    scratch: &Scratch,
    liar: &LyingNode,
    phrase: &str,
    honest: &str,
) {
    let restored = |name: &str| Wallet {
        scratch,
        file: scratch.file(name).display().to_string(),
        service: liar.url.clone(),
    };
    let refused_with = |lie: Lie, name: &'static str, expected: &'static [&'static str]| {
        let wallet = restored(name);
        let liar = liar.clone();
        async move {
            wallet
                .succeeds(&["import", "--mnemonic-file", phrase], false)
                .await;
            liar.lie(lie.clone());
            let message = wallet.refused(&["private", "balance"]).await;
            assert!(
                expected.iter().any(|part| message.contains(part)),
                "{lie:?} ended with: {message}"
            );
            liar.lie(Lie::None);
            let (balance, notes) = wallet.balance().await;
            assert_eq!(balance, format_trai_amount(0), "after {lie:?}");
            assert!(notes.is_empty(), "after {lie:?}");
        }
    };

    refused_with(
        Lie::ChangedHead,
        "changed-head.vault",
        &["malformed head", "not the cut it proves final"],
    )
    .await;
    refused_with(
        Lie::ChangedState,
        "changed-state.vault",
        &["malformed state", "not the cut it proves final"],
    )
    .await;
    refused_with(
        Lie::ChangedFinalityProof,
        "changed-proof.vault",
        &["finality proof does not hold"],
    )
    .await;
    liar.clear_seen();
    refused_with(
        Lie::NoFinalityProof,
        "no-proof.vault",
        &["the service answered 404: this node holds no such thing"],
    )
    .await;
    assert!(!liar.seen("/v1/finality/cuts/").is_empty());
    refused_with(
        Lie::HiddenNote,
        "hidden-note.vault",
        &["the node omitted a recovery note page"],
    )
    .await;
    refused_with(
        Lie::ChangedCapsule,
        "changed-capsule.vault",
        &["does not commit to this capsule", "capsule is malformed"],
    )
    .await;
    refused_with(
        Lie::HiddenSpend,
        "hidden-spend.vault",
        &["not the ones its anchor commits"],
    )
    .await;

    // A cold restore checks the full key stream independently of update proofs.
    let wallet = restored("proof-only.vault");
    wallet
        .succeeds(&["import", "--mnemonic-file", phrase], false)
        .await;
    liar.clear_seen();
    liar.lie(Lie::HiddenSpendInProofOnly);
    let (balance, _) = wallet.balance().await;
    assert!(!liar.seen("/v1/private/nullifier-keys?").is_empty());
    assert_eq!(
        balance,
        format_trai_amount(0),
        "the rows show the spend the proof hid"
    );
    liar.lie(Lie::None);

    // Resume the interrupted read and compare its final result.
    let wallet = restored("interrupted.vault");
    wallet
        .succeeds(&["import", "--mnemonic-file", phrase], false)
        .await;
    liar.lie(Lie::NotesEndAt(2));
    liar.clear_seen();
    wallet.refused(&["private", "balance"]).await;
    assert!(
        wallet.state_file().is_file(),
        "the interrupted read saved what it had"
    );
    liar.lie(Lie::None);
    liar.clear_seen();
    let (balance, _) = wallet.balance().await;
    assert_eq!(balance, format_trai_amount(0));
    // Resume collection at the saved leaf, then replay the log to rebuild paths.
    let pages = liar.seen("/v1/private/notes?");
    assert_eq!(pages.len(), 2, "{pages:?}");
    assert!(
        pages[0].starts_with("/v1/private/notes?from=2&"),
        "{pages:?}"
    );
    assert!(
        pages[1].starts_with("/v1/private/notes?from=0&"),
        "{pages:?}"
    );

    // Reject a head below the wallet's verified floor, even with a valid proof.
    let wallet = restored("behind.vault");
    wallet
        .succeeds(&["import", "--mnemonic-file", phrase], false)
        .await;
    let http = reqwest::Client::new();
    let anchor = http
        .get(format!("{honest}/v1/private/anchor"))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap()
        .to_vec();
    let served: Value = serde_json::from_slice(&anchor).unwrap();
    let proof = http
        .get(format!(
            "{honest}/v1/finality/cuts/{}",
            served["height"].as_u64().unwrap()
        ))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap()
        .to_vec();
    tokio::time::sleep(Duration::from_secs(4)).await;
    wallet.balance().await;
    liar.lie(Lie::OlderAnchor { anchor, proof });
    let message = wallet.refused(&["private", "balance"]).await;
    assert!(message.contains("behind cut"), "{message}");
    liar.lie(Lie::None);

    let (balance, _) = wallet.through(honest).balance().await;
    assert_eq!(balance, format_trai_amount(0));
}

/// The state a wallet keeps: read once, read on, lost, damaged, put back and read again.
pub(super) async fn what_happens_to_the_saved_state(wallet: &Wallet<'_>, liar: &LyingNode) {
    let through_liar = wallet.through(&liar.url);
    let expected = through_liar.balance().await;
    let file = wallet.state_file();

    let sealed = std::fs::read(&file).unwrap();
    assert!(sealed.len() > 24 + 16, "missing encrypted scan data");
    assert!(
        !sealed.windows(8).any(|bytes| bytes == b"TRAISCAN"),
        "the paged wallet must seal the inner scan header"
    );

    // Reuse the authenticated cached prefix.
    tokio::time::sleep(Duration::from_secs(3)).await;
    liar.clear_seen();
    assert_eq!(through_liar.balance().await, expected);
    let updated = std::fs::read(&file).unwrap();
    assert_ne!(&sealed[..24], &updated[..24], "reused scan nonce");
    assert!(
        liar.seen("/v1/private/notes?from=0").is_empty(),
        "the notes it knows are not read again"
    );
    assert!(
        liar.seen("/v1/private/nullifier-keys?").is_empty(),
        "nor the spends"
    );

    // A full rescan must reproduce the same state.
    liar.clear_seen();
    let rescan = through_liar
        .succeeds(&["private", "balance", "--rescan"], true)
        .await;
    assert_eq!(rescan["private_balance"].as_str().unwrap(), expected.0);

    // Discard the damaged cache, warn and rebuild it.
    let mut damaged = std::fs::read(&file).unwrap();
    let middle = damaged.len() / 2;
    damaged[middle] ^= 1;
    std::fs::write(&file, &damaged).unwrap();
    let output = wallet.run(&["private", "balance"], true).await;
    assert!(output.status.success());
    let warned = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        warned.contains("private scan metadata is unusable"),
        "{warned}"
    );
    assert_eq!(wallet.balance().await, expected);

    // Rebuild the cache if its file is missing.
    std::fs::remove_file(&file).unwrap();
    assert_eq!(wallet.balance().await, expected);

    // Catch up from a restored older checkpoint.
    let older = std::fs::read(&file).unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(wallet.balance().await, expected);
    std::fs::write(&file, &older).unwrap();
    let output = wallet.run(&["private", "balance"], true).await;
    assert!(output.status.success());
    let warned = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        warned.contains("older than this wallet last wrote"),
        "{warned}"
    );
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        document["state_rolled_back_from"].as_u64().is_some(),
        "{document}"
    );
    assert_eq!(document["private_balance"].as_str().unwrap(), expected.0);
    assert_eq!(
        wallet.balance().await,
        expected,
        "the next run has nothing to warn about"
    );
    let output = wallet.run(&["private", "balance"], true).await;
    assert!(
        String::from_utf8_lossy(&output.stderr).is_empty()
            || !String::from_utf8_lossy(&output.stderr).contains("older")
    );
}

/// The daemon reads private notes by the same rules, over its own API, and spends them with the native
/// prover while its other methods stay in use.
pub(super) async fn the_daemon_uses_the_same_notes(
    scratch: &Scratch,
    wallet: &Wallet<'_>,
    receiver: &str,
    service: &str,
) {
    let expected = wallet.balance().await;
    let port = free_address().port();
    let token_file = scratch.file("daemon.token");
    let profile = scratch.file("profile");
    let child = Command::new(env!("CARGO_BIN_EXE_tenrai-wallet"))
        .args(["daemon", "--listen", &format!("127.0.0.1:{port}")])
        .args(["--token-file", &token_file.display().to_string()])
        .args([
            "--genesis-manifest",
            &scratch.file("manifest.json").display().to_string(),
        ])
        .args(["--prover", &prover()])
        .args(wallet.vault())
        .args([
            "--service",
            service,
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
        .unwrap();
    let _daemon = registration::RunningDaemon(child);
    let http = reqwest::Client::new();
    let started = Instant::now();
    loop {
        if let Ok(health) = http
            .get(format!("http://127.0.0.1:{port}/health"))
            .send()
            .await
            && health.status().is_success()
        {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "the daemon never answered"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let token = std::fs::read_to_string(&token_file).unwrap();
    let rpc = |method: &'static str, params: Value| {
        let call = http
            .post(format!("http://127.0.0.1:{port}/v1/rpc"))
            .bearer_auth(token.trim())
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
            .send();
        async move { call.await?.json::<Value>().await }
    };
    let answer = rpc("private_balance", json!({})).await.unwrap();
    let result = &answer["result"];
    assert_eq!(result["private_balance"], expected.0, "{answer}");
    assert_eq!(result["notes"].as_array().unwrap().len(), expected.1.len());

    let status = rpc("private_status", json!({})).await.unwrap();
    assert_eq!(status["result"]["active"], true, "{status}");
    let public_before = rpc("balance", json!({})).await.unwrap();
    let registered = rpc("private_register", json!({"max_fee":"1","wait":true}))
        .await
        .unwrap();
    assert_eq!(registered["result"]["registered"], true, "{registered}");
    assert!(
        registered["result"]["transaction_id"].is_null(),
        "the authenticated existing record is idempotent"
    );
    let public_after = rpc("balance", json!({})).await.unwrap();
    assert_eq!(
        public_before["result"]["balance"], public_after["result"]["balance"],
        "the existing private account must not pay another registration fee"
    );

    let entered = rpc(
        "private_enter",
        json!({"amount": "30", "wait": true, "request_id":"daemon-enter-original"}),
    )
    .await
    .unwrap();
    assert!(entered["result"]["cut"].as_u64().is_some(), "{entered}");
    let retried = rpc(
        "private_retry",
        json!({"request_id":"daemon-enter-original","wait":true}),
    )
    .await
    .unwrap();
    assert_eq!(
        retried["result"]["statement"],
        entered["result"]["statement"]
    );
    assert_eq!(retried["result"]["cut"], entered["result"]["cut"]);
    let pending = rpc("private_pending", json!({})).await.unwrap();
    assert_eq!(pending["result"]["active"], 0);
    let notes = rpc("private_balance", json!({})).await.unwrap();
    assert_eq!(
        notes["result"]["notes"].as_array().unwrap().len(),
        expected.1.len() + 2,
        "{notes}"
    );

    // A pending proof must leave the daemon free to serve another method.
    let transfer = rpc(
        "private_transfer",
        json!({"to": receiver, "amount": "5", "wait": true}),
    );
    let (sent, balance) = tokio::join!(transfer, async {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let asked = Instant::now();
        let answer = rpc("balance", json!({})).await.unwrap();
        (answer, asked.elapsed())
    });
    let sent = sent.unwrap();
    assert!(sent["result"]["cut"].as_u64().is_some(), "{sent}");
    assert!(balance.0["result"].is_object(), "{}", balance.0);
    assert!(
        balance.1 < Duration::from_secs(5),
        "balance took {:?} during a proof",
        balance.1
    );

    let notes = rpc("private_balance", json!({})).await.unwrap();
    let leaf = notes["result"]["notes"][0]["note"].as_u64().unwrap();
    let plain = wallet.succeeds(&["address"], false).await;
    let to = plain["address"]
        .as_str()
        .or(plain["first_address"]["address"].as_str())
        .unwrap_or_default()
        .to_owned();
    let exited = rpc(
        "private_exit",
        json!({"to": to, "notes": [leaf], "wait": true}),
    )
    .await
    .unwrap();
    assert!(exited["result"]["cut"].as_u64().is_some(), "{exited}");
    let refused = rpc("private_exit", json!({"to": to, "notes": [leaf]}))
        .await
        .unwrap();
    assert!(
        refused["error"].is_object(),
        "a spent note went out again: {refused}"
    );
}
