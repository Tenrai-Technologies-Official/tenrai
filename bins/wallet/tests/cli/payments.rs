use super::*;

pub(super) fn overlay_endpoint_hex(marker: u8) -> String {
    let mut peer_id = vec![0, 32];
    peer_id.extend([marker; 32]);
    let endpoint = ValidatorOverlayEndpoint::new(
        vec![marker; 32],
        peer_id,
        vec![
            ValidatorOverlayRoute::tcp(ValidatorOverlayHost::ipv4([198, 51, 100, marker]), 4_200)
                .unwrap(),
        ],
    )
    .unwrap();
    hex::encode(endpoint.canonical_bytes())
}

pub(super) async fn address_mode(scratch: &Scratch, mode: &str) {
    let file = scratch.file("wallet.vault").display().to_string();
    let set = json_arguments(
        [
            "address-mode",
            "--output",
            "json",
            "--file",
            file.as_str(),
            mode,
        ]
        .map(str::to_owned)
        .to_vec(),
    )
    .await;
    assert_eq!(text(&set["address_mode"]), mode);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wallet_finds_its_funds_sends_and_holds_the_inputs_back() {
    let scratch = Scratch::new("send");
    let first = created(&scratch).await;
    address_mode(&scratch, "fresh").await;
    let fake = support::start_real(1, &scratch, (first.clone(), 5_000_000_000)).await;
    let service = ["--service", fake.url.as_str()];

    let balance = json("balance", &scratch, &service).await;
    assert_eq!(text(&balance["balance"]), "50.00000000");
    assert_eq!(text(&balance["available"]), "50.00000000");
    assert_eq!(text(&balance["unconfirmed_incoming"]), "0.00000000");
    assert!(
        Path::new(&format!(
            "{}.nodes.json",
            scratch.file("wallet.vault").display()
        ))
        .exists()
    );

    assert_eq!(json("receive", &scratch, &service).await["index"], 1);
    let second = json("address", &scratch, &["--index", "1"]).await;
    fake.shared.pending.lock().unwrap().push(PendingPayment {
        address: text(&second["address"]).to_owned(),
        transaction_id: Hash384Hex::new(Hash384([0x77; 48])),
        outputs: vec![PendingOutput {
            output_index: 0,
            amount: AtomAmount::new(100_000_000),
        }],
    });
    let fresh = json("receive", &scratch, &service).await;
    assert_eq!(fresh["index"], 2);
    let balance = json("balance", &scratch, &service).await;
    assert_eq!(text(&balance["balance"]), "50.00000000");
    assert_eq!(text(&balance["unconfirmed_incoming"]), "1.00000000");
    assert_eq!(text(&balance["unconfirmed"][0]["status"]), "unconfirmed");

    let recipient = text(
        &json(
            "address",
            &scratch,
            &["--index", "7", "--branch", "change", "--account", "3"],
        )
        .await["address"],
    )
    .to_owned();
    let mut send = service.to_vec();
    send.extend([
        "--to",
        recipient.as_str(),
        "--amount",
        "1.5",
        "--payload-text",
        "invoice 42",
    ]);
    let mut dry = send.clone();
    dry.push("--dry-run");
    let review = json("send", &scratch, &dry).await;
    assert_eq!(review["submitted"], false);
    assert_eq!(text(&review["payload"]), "text (10 bytes): invoice 42");
    assert_eq!(review["outputs"].as_array().unwrap().len(), 2);
    assert!(fake.shared.submitted.lock().unwrap().is_empty());

    let sent = json("send", &scratch, &send).await;
    assert_eq!(sent["submitted"], true);
    assert_eq!(fake.shared.submitted.lock().unwrap().len(), 1);
    let change = sent["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|output| output["mine"] == true)
        .unwrap();
    assert_ne!(text(&change["address"]), first);

    let balance = json("balance", &scratch, &service).await;
    assert_eq!(text(&balance["balance"]), "50.00000000");
    assert_eq!(text(&balance["available"]), "0.00000000");
    assert_eq!(text(&balance["reserved_by_pending_sends"]), "50.00000000");
    assert_eq!(text(&balance["returning_change"]), text(&change["amount"]));

    let history = json("history", &scratch, &service).await;
    let rows = history["transactions"].as_array().unwrap();
    assert_eq!(text(&rows[0]["status"]), "unconfirmed");
    assert_eq!(text(&rows[1]["status"]), "pending");
    assert_eq!(text(&rows[1]["transaction"]), text(&sent["transaction"]));
    assert_eq!(text(&rows[2]["status"]), "final");
    assert_eq!(text(&rows[2]["amount"]), "+50.00000000");

    let refused = failure("send", &scratch, &send).await;
    let waiting = format!(
        "wait in your payment {}, which is not final yet",
        text(&sent["transaction"])
    );
    assert!(refused.contains(&waiting), "{refused}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_single_address_wallet_receives_and_takes_change_on_its_main_address() {
    let scratch = Scratch::new("single");
    let first = created(&scratch).await;
    let fake = support::start_real(1, &scratch, (first.clone(), 5_000_000_000)).await;
    let service = ["--service", fake.url.as_str()];

    let receive = json("receive", &scratch, &service).await;
    assert_eq!(receive["index"], 0);
    assert_eq!(text(&receive["address"]), first);

    let recipient =
        text(&json("address", &scratch, &["--index", "3", "--account", "4"]).await["address"])
            .to_owned();
    let mut send = service.to_vec();
    send.extend(["--to", recipient.as_str(), "--amount", "1.5", "--dry-run"]);
    let review = json("send", &scratch, &send).await;
    let change = review["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|output| output["mine"] == true)
        .unwrap();
    assert_eq!(text(&change["address"]), first);

    let refused = failure("compound", &scratch, &service).await;
    assert!(
        refused.contains("no address holds more than 1 spendable output"),
        "{refused}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_batch_payment_is_one_signed_transaction_with_change() {
    let scratch = Scratch::new("batch-payment");
    let first = created(&scratch).await;
    address_mode(&scratch, "fresh").await;
    let fake = support::start_real(7, &scratch, (first.clone(), 5_000_000_000)).await;
    let first_recipient = text(
        &json(
            "address",
            &scratch,
            &["--index", "7", "--branch", "change", "--account", "3"],
        )
        .await["address"],
    )
    .to_owned();
    let second_recipient = text(
        &json(
            "address",
            &scratch,
            &["--index", "8", "--branch", "change", "--account", "3"],
        )
        .await["address"],
    )
    .to_owned();
    let first_spec = format!("{first_recipient}=1.25");
    let second_spec = format!("{second_recipient}=2.5=Invoice 7 = paid");
    let options = [
        "--service",
        fake.url.as_str(),
        "--recipient",
        first_spec.as_str(),
        "--recipient",
        second_spec.as_str(),
    ];

    let mut dry = options.to_vec();
    dry.push("--dry-run");
    let review = json("send-many", &scratch, &dry).await;
    assert_eq!(text(&review["kind"]), "batch_payment");
    assert_eq!(text(&review["amount"]), "3.75000000");
    assert_eq!(review["outputs"].as_array().unwrap().len(), 3);
    assert_eq!(
        review["outputs"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|output| output["mine"] == false)
            .count(),
        2
    );
    let change = review["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|output| output["mine"] == true)
        .unwrap();
    assert_ne!(text(&change["address"]), first);
    assert_eq!(text(&review["outputs"][1]["address"]), second_recipient);
    assert_eq!(
        text(&review["payload"]),
        "one per recipient (24 bytes); output 1: text (16 bytes): Invoice 7 = paid"
    );
    let mut both = dry.clone();
    both.extend(["--payload-text", "for all"]);
    let refused = failure("send-many", &scratch, &both).await;
    assert!(refused.contains("not both"), "{refused}");
    assert!(fake.shared.submitted.lock().unwrap().is_empty());

    let sent = json("send-many", &scratch, &options).await;
    assert_eq!(sent["submitted"], true);
    assert_eq!(fake.shared.submitted.lock().unwrap().len(), 1);

    let refused = failure("send-many", &scratch, &options).await;
    let waiting = format!(
        "wait in your payment {}, which is not final yet",
        text(&sent["transaction"])
    );
    assert!(refused.contains(&waiting), "{refused}");
    assert_eq!(fake.shared.submitted.lock().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_send_the_node_answered_busy_goes_out_again_unchanged() {
    let scratch = Scratch::new("resend");
    let first = created(&scratch).await;
    let fake = support::start_real(9, &scratch, (first, 5_000_000_000)).await;
    let service = ["--service", fake.url.as_str()];
    let recipient = text(
        &json(
            "address",
            &scratch,
            &["--index", "7", "--branch", "change", "--account", "3"],
        )
        .await["address"],
    )
    .to_owned();
    fake.shared.busy_submissions.store(5, Ordering::SeqCst);
    let mut send = service.to_vec();
    send.extend(["--to", recipient.as_str(), "--amount", "1"]);
    let unknown = failure("send", &scratch, &send).await;
    assert!(unknown.contains("outcome is unknown"), "{unknown}");
    assert!(fake.shared.submitted.lock().unwrap().is_empty());
    let pending: Value = serde_json::from_str(
        &std::fs::read_to_string(format!(
            "{}.pending.json",
            scratch.file("wallet.vault").display()
        ))
        .unwrap(),
    )
    .unwrap();
    let id = text(&pending["pending"][0]["transaction_id"]).to_owned();
    let wire = std::fs::read(format!(
        "{}.pending/{id}.tx",
        scratch.file("wallet.vault").display()
    ))
    .unwrap();

    json("balance", &scratch, &service).await;
    let submitted = fake.shared.submitted.lock().unwrap().clone();
    assert_eq!(submitted.len(), 1);
    assert_eq!(submitted[0], wire);

    json("balance", &scratch, &service).await;
    assert_eq!(fake.shared.submitted.lock().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn validator_registration_carries_owner_and_possession_signatures() {
    let scratch = Scratch::new("validator-register");
    let first = created(&scratch).await;
    let fake = support::start_real(8, &scratch, (first, 5_000_000_000)).await;
    let endpoint = overlay_endpoint_hex(41);
    let review = json(
        "validator-register",
        &scratch,
        &[
            "--service",
            fake.url.as_str(),
            "--amount",
            "10",
            "--consensus-key-index",
            "2147483647",
            "--overlay-endpoint-hex",
            endpoint.as_str(),
            "--dry-run",
        ],
    )
    .await;
    assert_eq!(text(&review["kind"]), "validator_register");
    assert_eq!(review["submitted"], false);
    assert!(
        review.get("wire_hex").is_none(),
        "a preview hands out no signed bytes: {review}"
    );
    assert!(fake.shared.submitted.lock().unwrap().is_empty());
    let sent = json(
        "validator-register",
        &scratch,
        &[
            "--service",
            fake.url.as_str(),
            "--amount",
            "10",
            "--consensus-key-index",
            "2147483647",
            "--overlay-endpoint-hex",
            endpoint.as_str(),
        ],
    )
    .await;
    assert_eq!(sent["submitted"], true, "{sent}");
    let bytes = fake.shared.submitted.lock().unwrap()[0].clone();
    let transaction =
        WireTransaction::from_bytes(&bytes, support::manifest().wire_limits().unwrap()).unwrap();
    let Some(NativeOperation::Register {
        endpoint: registered_endpoint,
        ..
    }) = transaction.body().operation()
    else {
        panic!("not a validator registration");
    };
    assert_eq!(hex::encode(registered_endpoint.canonical_bytes()), endpoint);
    assert_eq!(
        transaction.witnesses().len(),
        transaction.body().inputs().len() + 2
    );
    assert_eq!(verify_operation_authorizations(&transaction, None), Ok(()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn validator_key_export_encrypts_the_reserved_wallet_key() {
    let scratch = Scratch::new("validator-key-export");
    let _ = created(&scratch).await;
    let key = scratch.file("validator.key");
    let password = scratch.file("validator-key-password");
    std::fs::write(&password, b"validator key password\n").unwrap();
    let key_text = key.display().to_string();
    let password_text = password.display().to_string();
    let exported = json(
        "validator-key-export",
        &scratch,
        &[
            "--consensus-key-index",
            "2147483647",
            "--validator-key-file",
            key_text.as_str(),
            "--validator-key-password-file",
            password_text.as_str(),
        ],
    )
    .await;

    let stored = std::fs::read(&key).unwrap();
    assert!(stored.len() > 32);
    let seed = tenrai_auth::read_validator_key(&key, b"validator key password").unwrap();
    assert_eq!(
        text(&exported["consensus_public_key"]),
        hex::encode(seed.public_key().as_bytes())
    );
    assert_eq!(exported["consensus_key_index"], 2_147_483_647_u64);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exported_validator_keys_read_back_to_their_public_key_and_fee_address() {
    let scratch = Scratch::new("validator-key-check");
    let _ = created(&scratch).await;
    let (key, fee) = (scratch.file("validator.key"), scratch.file("fee.key"));
    let (password, wrong) = (scratch.file("key-password"), scratch.file("wrong-password"));
    std::fs::write(&password, b"key password\n").unwrap();
    std::fs::write(&wrong, b"another password\n").unwrap();
    let key = key.display().to_string();
    let fee = fee.display().to_string();
    let password = password.display().to_string();
    let wrong = wrong.display().to_string();
    let validator = [
        "--validator-key-file",
        key.as_str(),
        "--validator-key-password-file",
        password.as_str(),
    ];
    let exported = json("validator-key-export", &scratch, &validator).await;
    let checked = json("validator-key-check", &scratch, &validator).await;
    assert_eq!(
        checked["consensus_public_key"],
        exported["consensus_public_key"]
    );
    let heartbeat = [
        "--heartbeat-fee-key-file",
        fee.as_str(),
        "--heartbeat-fee-key-password-file",
        password.as_str(),
    ];
    let funded = json("validator-heartbeat-fee-key-export", &scratch, &heartbeat).await;
    let paying = json("validator-heartbeat-fee-key-check", &scratch, &heartbeat).await;
    assert_eq!(
        paying["heartbeat_fee_address"],
        funded["heartbeat_fee_address"]
    );
    assert_eq!(paying["fee_public_key"], funded["fee_public_key"]);
    // A wrong password or a key of the other kind is refused.
    failure(
        "validator-key-check",
        &scratch,
        &[
            "--validator-key-file",
            key.as_str(),
            "--validator-key-password-file",
            wrong.as_str(),
        ],
    )
    .await;
    failure(
        "validator-key-check",
        &scratch,
        &[
            "--validator-key-file",
            fee.as_str(),
            "--validator-key-password-file",
            password.as_str(),
        ],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_exported_wallet_file_restores_the_same_wallet() {
    let scratch = Scratch::new("vault-export");
    let first = created(&scratch).await;
    let copy = scratch.file("copy.vault");
    let copy_text = copy.display().to_string();
    let exported = json("export-vault", &scratch, &["--out", copy_text.as_str()]).await;
    assert!(std::fs::read(&copy).unwrap().starts_with(b"TRAISEED1"));

    let other = Scratch::new("vault-import");
    let imported = json("import", &other, &["--from-vault", copy_text.as_str()]).await;
    assert_eq!(
        imported["recovery_fingerprint"],
        exported["recovery_fingerprint"]
    );
    assert_eq!(text(&imported["first_address"]["address"]), first);
    let refused = failure("import", &other, &["--from-vault", copy_text.as_str()]).await;
    assert!(refused.contains("already exists"), "{refused}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pinned_service_that_changes_its_key_is_refused() {
    let scratch = Scratch::new("pin");
    let trust = scratch.file("trust.json");
    let trust = trust.display().to_string();
    let honest = support::start(2, None).await;
    let info = json(
        "info",
        &scratch,
        &[
            "--service",
            honest.url.as_str(),
            "--trust-file",
            trust.as_str(),
        ],
    )
    .await;
    assert_eq!(text(&info["identity"]), honest.identity());

    let impostor = support::start(3, None).await;
    let stored = std::fs::read_to_string(&trust)
        .unwrap()
        .replace(&honest.url, &impostor.url);
    std::fs::write(&trust, stored).unwrap();
    let error = failure(
        "info",
        &scratch,
        &[
            "--service",
            impostor.url.as_str(),
            "--trust-file",
            trust.as_str(),
        ],
    )
    .await;
    assert!(error.contains("now signs as"), "{error}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_identity_given_up_front_must_match() {
    let scratch = Scratch::new("identity");
    let fake = support::start(4, None).await;
    let wrong = "ab".repeat(32);
    let error = failure(
        "info",
        &scratch,
        &["--service", fake.url.as_str(), "--identity", wrong.as_str()],
    )
    .await;
    assert!(error.contains("now signs as"), "{error}");
    let right = fake.identity();
    let info = json(
        "info",
        &scratch,
        &["--service", fake.url.as_str(), "--identity", right.as_str()],
    )
    .await;
    assert_eq!(text(&info["network"]), "development");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_changed_after_signing_is_refused() {
    let scratch = Scratch::new("forged");
    let fake = support::start(5, None).await;
    fake.shared.forge.store(true, Ordering::Relaxed);
    let error = failure("info", &scratch, &["--service", fake.url.as_str()]).await;
    assert!(error.contains("signature is invalid"), "{error}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_gateway_signs_with_its_own_key_and_describes_its_node() {
    let scratch = Scratch::new("gateway");
    let gateway = support::gateway(6, [0x44; 32]).await;
    let info = json("info", &scratch, &["--service", gateway.url.as_str()]).await;
    assert_eq!(text(&info["identity"]), gateway.identity());
    assert_eq!(text(&info["node_identity"]), "44".repeat(32));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_that_cannot_be_reached_gives_way_to_the_fallback() {
    let scratch = Scratch::new("fallback");
    let fake = support::start(10, None).await;
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let down = format!("http://{closed}");
    let output = wallet(arguments(
        "info",
        &scratch,
        &["--service", down.as_str(), "--fallback", fake.url.as_str()],
    ))
    .await;
    let notes = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{notes}");
    let info: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(text(&info["service"]), fake.url.trim_end_matches('/'));
    assert!(notes.contains("could not be reached"), "{notes}");

    let error = failure("info", &scratch, &["--service", down.as_str()]).await;
    assert!(error.contains("could not be reached"), "{error}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn payments_carry_their_payload_senders_and_confirmations() {
    let scratch = Scratch::new("details");
    let first = created(&scratch).await;
    let fake = support::start_real_paid(12, &scratch, (first.clone(), 5_000_000_000)).await;
    let service = ["--service", fake.url.as_str()];

    let received = json("received", &scratch, &service).await;
    let payment = &received["received"][0];
    assert_eq!(text(&payment["transaction"]), fake.funding().to_hex());
    assert_eq!(text(&payment["payload_text"]), support::FUNDING_PAYLOAD);
    assert_eq!(
        text(&payment["payload_hex"]),
        hex::encode(support::FUNDING_PAYLOAD)
    );
    assert_eq!(payment["senders"][0], support::FUNDING_SENDER);
    assert_eq!(payment["payload_read"], true);
    assert_eq!(
        payment["confirmations"],
        support::HEIGHT - support::FUNDED_AT + 1
    );
    assert_eq!(payment["work_confirmations"], support::WORK_CONFIRMATIONS);

    let history = json("history", &scratch, &service).await;
    let paid = history["transactions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["kind"] == "received")
        .unwrap();
    assert_eq!(text(&paid["payload_text"]), support::FUNDING_PAYLOAD);

    let id = fake.funding().to_hex();
    let status = json(
        "status",
        &scratch,
        &["--service", fake.url.as_str(), "--transaction", id.as_str()],
    )
    .await;
    assert_eq!(text(&status["lifecycle"]), "finalized");
    assert_eq!(
        status["confirmations"],
        support::HEIGHT - support::FUNDED_AT + 1
    );
    assert_eq!(status["work_confirmations"], support::WORK_CONFIRMATIONS);
    assert_eq!(text(&status["payload_text"]), support::FUNDING_PAYLOAD);
    assert_eq!(status["senders"][0], support::FUNDING_SENDER);
    assert_eq!(text(&status["outputs"][0]["address"]), first);

    fake.shared.hide_transactions.store(true, Ordering::Relaxed);
    let unread = json("received", &scratch, &service).await;
    assert_eq!(unread["received"][0]["payload_read"], false);
    assert!(unread["received"][0]["payload_hex"].is_null());
}
